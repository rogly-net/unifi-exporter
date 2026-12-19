"""Leader election with a Kubernetes Lease, so that of several poller replicas only one reports.

Every replica keeps polling, so a standby is warm and takes over within one lease period; only the leader serves the
series. A replica that is shut down gives the lease up, so a rolling update does not leave a gap.
"""
import datetime
import logging
import threading
import time

import requests

log = logging.getLogger("lease")

SERVICE_ACCOUNT = "/var/run/secrets/kubernetes.io/serviceaccount"
API = "https://kubernetes.default.svc"


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse(text):
    for form in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.datetime.strptime(text, form).replace(tzinfo=datetime.timezone.utc)
        except (TypeError, ValueError):
            continue
    return None


class Lease:
    def __init__(self, name, identity, namespace, session, base=API, duration=15, clock=utcnow, monotonic=time.monotonic,
                 token_file=None):
        self.name, self.identity, self.namespace = name, identity, namespace
        self.session, self.base, self.duration = session, base, duration
        self.clock, self.monotonic, self.token_file = clock, monotonic, token_file
        self.deadline = duration * 2 / 3  # a leader that cannot renew for this long stops acting as one
        self.leader = threading.Event()
        self.renewed = None

    @property
    def collection(self):
        return f"{self.base}/apis/coordination.k8s.io/v1/namespaces/{self.namespace}/leases"

    def headers(self):
        if not self.token_file:
            return {}
        with open(self.token_file) as handle:  # the token is rotated, so it is read each time
            return {"Authorization": "Bearer " + handle.read().strip()}

    def request(self, method, url, **kwargs):
        return self.session.request(method, url, headers=self.headers(), timeout=5, **kwargs)

    def won(self):
        self.renewed = self.monotonic()
        if not self.leader.is_set():
            log.info("%s is now the leader", self.identity)
        self.leader.set()
        return True

    def lost(self):
        if self.leader.is_set():
            log.info("%s is no longer the leader", self.identity)
        self.leader.clear()
        return False

    def step(self):
        """One try at holding the lease. Returns whether this replica holds it afterwards."""
        try:
            return self.attempt()
        except requests.RequestException as error:
            log.warning("could not reach the Kubernetes API: %s", type(error).__name__)
            if self.leader.is_set() and self.monotonic() - self.renewed > self.deadline:
                return self.lost()
            return self.leader.is_set()

    def attempt(self):
        now = self.clock()
        response = self.request("GET", f"{self.collection}/{self.name}")
        if response.status_code == 404:
            body = {"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                    "metadata": {"name": self.name, "namespace": self.namespace},
                    "spec": {"holderIdentity": self.identity, "leaseDurationSeconds": self.duration,
                             "acquireTime": stamp(now), "renewTime": stamp(now), "leaseTransitions": 0}}
            created = self.request("POST", self.collection, json=body)
            return self.won() if created.status_code in (200, 201) else self.lost()
        response.raise_for_status()
        lease = response.json()
        spec = lease.setdefault("spec", {})
        renewed = parse(spec.get("renewTime"))
        duration = spec.get("leaseDurationSeconds") or self.duration
        expired = renewed is None or now > renewed + datetime.timedelta(seconds=duration)
        holder = spec.get("holderIdentity")
        if holder == self.identity:
            spec["renewTime"] = stamp(now)
        elif not holder or expired:
            spec.update(holderIdentity=self.identity, leaseDurationSeconds=self.duration, acquireTime=stamp(now),
                        renewTime=stamp(now), leaseTransitions=(spec.get("leaseTransitions") or 0) + 1)
        else:
            return self.lost()
        updated = self.request("PUT", f"{self.collection}/{self.name}", json=lease)  # carries the resourceVersion
        if updated.status_code == 200:
            return self.won()
        if updated.status_code != 409:  # 409: somebody else got there first
            updated.raise_for_status()
        return self.lost()

    def release(self):
        """Gives the lease up on the way out, so another replica need not wait for it to expire."""
        if not self.leader.is_set():
            return
        self.leader.clear()
        try:
            response = self.request("GET", f"{self.collection}/{self.name}")
            lease = response.json()
            if lease.get("spec", {}).get("holderIdentity") == self.identity:
                lease["spec"].update(holderIdentity=None, leaseDurationSeconds=1)
                self.request("PUT", f"{self.collection}/{self.name}", json=lease)
                log.info("%s gave up the lease", self.identity)
        except (requests.RequestException, ValueError) as error:
            log.warning("could not give up the lease: %s", type(error).__name__)

    def run(self, stop, every=5):
        while not stop.is_set():
            self.step()
            stop.wait(every)
        self.release()
