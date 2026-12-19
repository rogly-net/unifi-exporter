"""Leader election between poller replicas, against a fake Kubernetes API that keeps a Lease as the real one does."""
import copy
import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

START = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)


class Clock:
    def __init__(self):
        self.now = START
        self.mono = 0.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += datetime.timedelta(seconds=seconds)
        self.mono += seconds


class FakeKubernetes(BaseHTTPRequestHandler):
    leases, version, down = {}, [0], [False]

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def name(self):
        return self.path.rstrip("/").split("/")[-1]

    def do_GET(self):  # noqa: N802
        if FakeKubernetes.down[0]:
            return self.reply(503, {})
        lease = FakeKubernetes.leases.get(self.name())
        self.reply(200 if lease else 404, copy.deepcopy(lease) if lease else {"kind": "Status"})

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        name = body["metadata"]["name"]
        if name in FakeKubernetes.leases:
            return self.reply(409, {})
        FakeKubernetes.version[0] += 1
        body["metadata"]["resourceVersion"] = str(FakeKubernetes.version[0])
        FakeKubernetes.leases[name] = body
        self.reply(201, body)

    def do_PUT(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        current = FakeKubernetes.leases[self.name()]
        if body["metadata"].get("resourceVersion") != current["metadata"]["resourceVersion"]:
            return self.reply(409, {})  # somebody updated it since it was read
        FakeKubernetes.version[0] += 1
        body["metadata"]["resourceVersion"] = str(FakeKubernetes.version[0])
        FakeKubernetes.leases[self.name()] = body
        self.reply(200, body)

    def log_message(self, *args):
        pass


@pytest.fixture
def cluster(monkeypatch):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parent.parent / "container"))
    from src import lease

    FakeKubernetes.leases, FakeKubernetes.version, FakeKubernetes.down = {}, [0], [False]
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeKubernetes)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    clock = Clock()

    def replica(identity, **kwargs):
        return lease.Lease("poller", identity, "observability", requests.Session(),
                           base=f"http://127.0.0.1:{server.server_port}", clock=clock, monotonic=lambda: clock.mono,
                           **kwargs)

    yield replica, clock, FakeKubernetes
    server.shutdown()


def test_the_first_replica_leads_and_the_second_stands_by(cluster):
    replica, clock, fake = cluster
    first, second = replica("a"), replica("b")
    assert first.step() and first.leader.is_set()
    assert not second.step() and not second.leader.is_set()
    assert fake.leases["poller"]["spec"]["holderIdentity"] == "a"
    clock.advance(5)
    assert first.step() and not second.step()  # renewing keeps the lease
    assert fake.leases["poller"]["spec"]["leaseTransitions"] == 0


def test_a_replica_that_stops_renewing_loses_the_lease(cluster):
    replica, clock, fake = cluster
    first, second = replica("a"), replica("b")
    first.step()
    clock.advance(14)
    assert not second.step()  # not yet expired
    clock.advance(2)  # 16 s without a renewal
    assert second.step() and second.leader.is_set()
    assert fake.leases["poller"]["spec"]["holderIdentity"] == "b"
    assert fake.leases["poller"]["spec"]["leaseTransitions"] == 1
    assert not first.step() and not first.leader.is_set()  # the old leader finds out and stands down


def test_a_replica_that_leaves_hands_the_lease_over_at_once(cluster):
    replica, clock, _ = cluster
    first, second = replica("a"), replica("b")
    first.step()
    assert not second.step()
    first.release()
    assert not first.leader.is_set()
    assert second.step() and second.leader.is_set()  # no waiting for it to expire


def test_two_replicas_racing_for_an_expired_lease_get_one_winner(cluster):
    replica, clock, fake = cluster
    first, second, third = replica("a"), replica("b"), replica("c")
    first.step()
    clock.advance(20)
    # Both read the expired lease before either writes; only the first write can succeed.
    stale = second.request("GET", f"{second.collection}/poller")
    assert third.step()
    real = second.request
    second.request = lambda method, url, **kwargs: stale if method == "GET" else real(method, url, **kwargs)
    assert not second.step()  # its update carries an old resourceVersion, so the API refuses it
    assert fake.leases["poller"]["spec"]["holderIdentity"] == "c"


def test_a_leader_keeps_acting_through_a_short_outage_but_not_a_long_one(cluster):
    replica, clock, fake = cluster
    leader = replica("a")
    leader.step()
    fake.down[0] = True
    clock.advance(4)
    assert leader.step() and leader.leader.is_set()  # a blip: still the leader
    clock.advance(8)  # 12 s since the last renewal, past the 10 s deadline
    assert not leader.step() and not leader.leader.is_set()  # it stops reporting before another replica can start


def test_a_standby_reports_nothing_and_the_leader_reports_everything(cluster):
    from prometheus_client import CollectorRegistry

    from src import unifi_api

    replica, _, _ = cluster
    standby, leader = replica("b"), replica("a")
    leader.step()
    standby.step()
    samples = unifi_api.Samples()
    samples.add("unifi_clients", "x", {"network": "n"}, 3)
    seen = {}
    for who, lease in (("leader", leader), ("standby", standby)):
        registry = CollectorRegistry()
        collector = unifi_api.SnapshotCollector(lease.leader)
        registry.register(collector)
        collector.update("clients", samples)
        seen[who] = registry.get_sample_value("unifi_clients", {"network": "n"})
    assert seen == {"leader": 3, "standby": None}
