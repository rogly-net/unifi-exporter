"""Polls the UniFi Network API and serves what it learns as Prometheus metrics.

Runs beside the syslog exporter, from the same image: `python -u poller.py`.

Environment:
    UNIFI_URL         Console address, e.g. https://192.0.2.1 (required)
    UNIFI_API_KEY     API key created in the console under Integrations (required)
    UNIFI_SITE        Site name, "default" unless you renamed it
    UNIFI_VERIFY_TLS  "false" to accept the console's self-signed certificate (default true)
    UNIFI_CA_FILE     Certificate to trust instead of the system's, if the console uses a private CA
    POLL_INTERVAL     Seconds between polls of devices, clients and health (default 30)
    CLIENT_METRICS    "false" to leave out the per-client series (default true)
    DPI_PERIOD        Window of the traffic statistics: HOUR, DAY, WEEK or MONTH (default DAY)
    METRICS_PORT      Where the metrics are served (default 9091)
    LOG_LEVEL         Log level: DEBUG, INFO, WARNING, ERROR or CRITICAL, or the exporter's "informational" (default INFO).
                      The image sets it to "informational" for the exporter, so both spellings work
    LEASE_NAME        Name of a Kubernetes Lease. With it, several replicas can run and only the one holding the
                      lease reports; needs POD_NAME and permission to get, create and update leases
    LEASE_SECONDS     How long a lease lasts without being renewed (default 15)
"""
import logging
import os
import signal
import socket
import sys
import threading
import time

import requests
import urllib3
from prometheus_client import CollectorRegistry, Counter, Gauge, start_http_server

from src import lease as leases
from src import unifi_api

log = logging.getLogger("poller")

NETWORK = "/proxy/network"


def truthy(value, default=True):
    if value is None or value == "":
        return default
    return str(value).strip().lower() in ("1", "true", "yes", "on")


class Poller:
    def __init__(self, url, key, site="default", verify=True, per_client=True, period="DAY", interval=30,
                 registry=None, session=None, leader=None, replica=None):
        self.replica = replica or socket.gethostname()  # tells the replicas' own status metrics apart
        self.url = url.rstrip("/")
        self.site = site
        self.verify = verify
        self.per_client = per_client
        self.period = period
        self.session = session or requests.Session()
        self.session.headers["X-API-KEY"] = key  # the key goes nowhere else: not logged, not in a metric
        self.registry = registry or CollectorRegistry()
        self.collector = unifi_api.SnapshotCollector(leader)
        self.registry.register(self.collector)
        # The pod label is dropped from scraped series (see the chart's PodMonitor) so that the reporting replica's series
        # look the same whichever pod it is; these status metrics carry the replica themselves so they stay apart.
        Gauge("unifi_poller_leader", "1 on the replica that reports the metrics, 0 on a standby", ["replica"],
              registry=self.registry).labels(self.replica).set_function(lambda: 1 if leader is None or leader.is_set() else 0)
        self.up = Gauge("unifi_api_up", "1 when the last poll of a source worked", ["source", "replica"],
                        registry=self.registry)
        self.last_success = Gauge("unifi_api_last_success_timestamp_seconds", "When a source was last polled well",
                                  ["source", "replica"], registry=self.registry)
        self.duration = Gauge("unifi_api_poll_duration_seconds", "How long the last poll of a source took",
                              ["source", "replica"], registry=self.registry)
        self.errors = Counter("unifi_api_poll_errors", "Polls that failed, by source", ["source", "replica"],
                              registry=self.registry)
        self.networks = {}
        self.device_names = {}
        self.speedtests = {}  # the last speed test seen on each connection
        self.applications = {}
        self.categories = {}
        # name: (seconds between polls, function)
        self.sources = {
            "catalog": (86400, self.catalog),
            "networks": (300, self.network_list),
            "health": (interval, self.health),
            "devices": (interval, self.device_list),
            "clients": (interval, self.client_list),
            "neighbors": (300, self.neighbor_list),
            "traffic": (max(interval, 60), self.traffic),
        }

    def get(self, path, params=None):
        response = self.session.get(self.url + path, params=params, timeout=(5, 30), verify=self.verify)
        response.raise_for_status()
        return response.json()

    def classic(self, endpoint):
        return self.get(f"{NETWORK}/api/s/{self.site}/{endpoint}")

    def network_list(self):
        self.networks = self.classic("rest/networkconf")  # only names, VLANs and the WAN balancing settings are read from it
        return unifi_api.wan_policy(self.networks)

    def health(self):
        return unifi_api.health(self.classic("stat/health"))

    def device_list(self):
        response = self.classic("stat/device")
        self.device_names = {d.get("mac"): d.get("name") or d.get("mac") for d in unifi_api.data(response)}
        return unifi_api.devices(response, self.networks, self.speedtests)

    def client_list(self):
        return unifi_api.clients(self.classic("stat/sta"), self.device_names, self.networks, self.per_client)

    def neighbor_list(self):
        return unifi_api.neighbors(self.classic("stat/rogueap"))

    def traffic(self):
        response = self.get(f"{NETWORK}/v2/api/site/{self.site}/traffic-flow-latest-statistics",
                            {"period": self.period, "top": 20})
        return unifi_api.traffic_statistics(response, self.applications, self.categories, self.per_client)

    def catalog(self):
        """The names behind the application and category numbers in the traffic statistics."""
        self.categories = {c["id"]: c["name"] for c in self.listing("dpi/categories")}
        self.applications = {a["id"]: a["name"] for a in self.listing("dpi/applications")}
        return unifi_api.Samples()

    def listing(self, endpoint):
        items, offset = [], 0
        while True:
            page = self.get(f"{NETWORK}/integration/v1/{endpoint}", {"limit": 200, "offset": offset})
            batch = page.get("data", [])
            items += batch
            offset += len(batch)
            if not batch or offset >= page.get("totalCount", 0):
                return items

    def poll(self, name):
        """Polls one source. A failure is counted and logged and the source keeps its last samples."""
        started = time.monotonic()
        try:
            samples = self.sources[name][1]()
        except Exception as error:  # noqa: BLE001 - one source failing must not stop the others
            self.errors.labels(name, self.replica).inc()
            self.up.labels(name, self.replica).set(0)
            log.warning("poll of %s failed: %s: %s", name, type(error).__name__, error)
            return False
        self.collector.update(name, samples)
        self.up.labels(name, self.replica).set(1)
        self.last_success.labels(name, self.replica).set(time.time())
        self.duration.labels(name, self.replica).set(time.monotonic() - started)
        return True

    def poll_all(self):
        for name in self.sources:
            self.poll(name)

    def run(self, stop):
        due = {name: 0.0 for name in self.sources}
        while not stop.is_set():
            now = time.monotonic()
            for name, (every, _) in self.sources.items():
                if due[name] <= now:
                    self.poll(name)
                    due[name] = time.monotonic() + every
            stop.wait(1)


LOG_LEVELS = {"debug": "DEBUG", "info": "INFO", "informational": "INFO", "warn": "WARNING", "warning": "WARNING",
              "error": "ERROR", "critical": "CRITICAL"}


def log_level(name):
    """The logging level for a LOG_LEVEL setting; the image's own default is the exporter's "informational"."""
    return LOG_LEVELS.get((name or "").strip().lower(), "INFO")


def main():
    logging.basicConfig(level=log_level(os.getenv("LOG_LEVEL")), format="%(asctime)s %(levelname)s %(message)s")
    url, key = os.getenv("UNIFI_URL"), os.getenv("UNIFI_API_KEY")
    if not url or not key:
        sys.exit("UNIFI_URL and UNIFI_API_KEY must be set")
    verify = os.getenv("UNIFI_CA_FILE") or truthy(os.getenv("UNIFI_VERIFY_TLS"))
    if verify is False:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        log.info("TLS certificate checks are off for %s", url)
    lease = None
    if os.getenv("LEASE_NAME"):  # several replicas: only the one holding the lease reports
        with open(f"{leases.SERVICE_ACCOUNT}/namespace") as handle:
            namespace = handle.read().strip()
        session = requests.Session()
        session.verify = f"{leases.SERVICE_ACCOUNT}/ca.crt"
        lease = leases.Lease(os.environ["LEASE_NAME"], os.getenv("POD_NAME") or socket.gethostname(), namespace,
                             session, token_file=f"{leases.SERVICE_ACCOUNT}/token",
                             duration=int(os.getenv("LEASE_SECONDS", "15")))
    poller = Poller(url, key, os.getenv("UNIFI_SITE", "default"), verify, truthy(os.getenv("CLIENT_METRICS")),
                    os.getenv("DPI_PERIOD", "DAY").upper(), float(os.getenv("POLL_INTERVAL", "30")),
                    leader=lease.leader if lease else None, replica=os.getenv("POD_NAME"))
    port = int(os.getenv("METRICS_PORT", "9091"))
    start_http_server(port, registry=poller.registry)
    log.info("serving metrics on :%s, polling %s every %ss", port, url, os.getenv("POLL_INTERVAL", "30"))
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    if lease:
        threading.Thread(target=lease.run, args=(stop,), daemon=True).start()
    poller.run(stop)
    if lease:
        lease.release()  # also done by the lease thread; whichever gets there first


if __name__ == "__main__":
    main()
