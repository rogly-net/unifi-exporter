"""The UniFi API poller: payloads in, Prometheus metrics out. The data here is made up; its shape follows the API."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from prometheus_client import CollectorRegistry, generate_latest

SECRET = "SECRET-VALUE-DO-NOT-EXPOSE"


@pytest.fixture
def api(monkeypatch):
    """The poller's modules, imported from the source tree."""
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parent.parent / "container"))
    import poller
    from src import unifi_api

    return poller, unifi_api


NETWORKS = {"data": [
    {"_id": "n1", "name": "Cluster", "purpose": "corporate", "vlan": 10},
    {"_id": "n2", "name": "Fibre", "purpose": "wan", "wan_networkgroup": "WAN"},
    {"_id": "n3", "name": "Backup", "purpose": "wan", "wan_networkgroup": "WAN2"},
]}


def gateway():
    return {
        "name": "Gateway", "type": "udm", "model": "UDMPRO", "mac": "00:00:5e:00:53:01", "ip": "192.0.2.1",
        "version": "5.0.0", "state": 1, "uptime": 1000, "upgradable": False, "num_sta": 0,
        "system-stats": {"cpu": "12.5", "mem": "50", "uptime": "1000"},
        "sys_stats": {"loadavg_1": "0.5", "loadavg_5": "0.4", "loadavg_15": "0.3", "mem_total": 4000, "mem_used": 2000},
        "temperatures": [{"name": "CPU", "type": "cpu", "value": 61}],
        "x_authkey": SECRET, "x_ssh_hostkey_fingerprint": SECRET,
        "wan1": {"up": True, "speed": 1000, "latency": 5, "availability": 100, "rx_bytes": 10, "tx_bytes": 20,
                 "rx_bytes-r": 1, "tx_bytes-r": 2},
        "wan2": {"up": False, "speed": 0},
        "network_table": [{"name": "Cluster", "vlan": 10, "num_sta": 3, "active_dhcp_lease_count": 2, "rx_bytes": 5,
                           "tx_bytes": 6}],
    }


def switch():
    return {
        "name": "Switch", "type": "usw", "model": "US48PRO", "mac": "00:00:5e:00:53:02", "state": 1, "uptime": 50,
        "total_max_power": 600, "fan_level": 63, "overheating": False,
        "port_table": [
            {"port_idx": 1, "name": "Port 1", "up": True, "speed": 1000, "poe_enable": True, "poe_power": "6.50",
             "poe_voltage": "53.1", "poe_current": "120", "rx_bytes": 100, "tx_bytes": 200, "rx_bytes-r": 3},
            {"port_idx": 2, "name": "Port 2", "up": False, "speed": 0, "poe_enable": False},
        ],
    }


def access_point():
    return {
        "name": "Hall AP", "type": "uap", "model": "U7PROMAX", "mac": "00:00:5e:00:53:03", "state": 1,
        "x_passphrase": SECRET,
        "radio_table_stats": [{"radio": "na", "channel": 36, "bw": 80, "tx_power": 20, "cu_total": 30, "cu_interf": 5,
                               "satisfaction": 95, "tx_retries_pct": 4.0, "num_sta": 7}],
        "vap_table": [{"essid": "Home", "radio": "na", "num_sta": 7, "avg_client_signal": -55, "satisfaction": 90,
                       "rx_bytes": 1, "tx_bytes": 2}],
    }


CLIENTS = {"data": [
    {"name": "Laptop", "mac": "00:00:5e:00:53:10", "is_wired": False, "network": "Cluster", "essid": "Home",
     "radio": "na", "ap_mac": "00:00:5e:00:53:03", "signal": -50, "noise": -95, "satisfaction": 99, "rx_rate": 866000,
     "tx_rate": 433000, "wifi_tx_retries_percentage": 2.5, "uptime": 60, "rx_bytes": 1, "tx_bytes": 2},
    {"hostname": "phone", "mac": "00:00:5e:00:53:11", "is_wired": False, "is_guest": True, "network": "Guest",
     "ap_mac": "00:00:5e:00:53:03", "signal": -70},
    {"name": "Laptop", "mac": "00:00:5e:00:53:12", "is_wired": True, "network_id": "n1", "rx_bytes": 9},
]}


def value(registry, metric, **labels):
    return registry.get_sample_value(metric, labels or None)


def test_numbers_come_from_strings_and_nothing_else(api):
    _, unifi_api = api
    assert unifi_api.num("12.5") == 12.5
    assert unifi_api.num("37%") == 37
    assert unifi_api.num(None) is None and unifi_api.num("n/a") is None and unifi_api.num([1]) is None
    assert unifi_api.num(float("nan")) is None
    assert unifi_api.seconds(1_700_000_000_000) == 1_700_000_000
    assert unifi_api.seconds(1_700_000_000) == 1_700_000_000


def test_devices_report_health_ports_radios_and_internet(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("devices", unifi_api.devices({"data": [gateway(), switch(), access_point()]}, NETWORKS))

    assert value(registry, "unifi_device_up", device="Gateway") == 1
    assert value(registry, "unifi_device_cpu_ratio", device="Gateway") == 0.125
    assert value(registry, "unifi_device_memory_used_bytes", device="Gateway") == 2000
    assert value(registry, "unifi_device_temperature_celsius", device="Gateway", sensor="CPU") == 61
    assert value(registry, "unifi_device_load", device="Gateway", minutes="5") == 0.4
    # WANs are named after the connection in the console, not wan1 and wan2
    assert value(registry, "unifi_wan_up", wan="Fibre") == 1
    assert value(registry, "unifi_wan_up", wan="Backup") == 0
    assert value(registry, "unifi_wan_receive_bytes_total", wan="Fibre") == 10
    assert value(registry, "unifi_network_clients", network="Cluster", vlan="10") == 3
    assert value(registry, "unifi_port_poe_power_watts", device="Switch", port="1", name="Port 1") == 6.5
    assert value(registry, "unifi_device_poe_power_watts", device="Switch") == 6.5
    assert value(registry, "unifi_device_poe_budget_watts", device="Switch") == 600
    assert value(registry, "unifi_port_up", device="Switch", port="2", name="Port 2") == 0
    assert value(registry, "unifi_port_receive_bytes_total", device="Switch", port="1", name="Port 1") == 100
    assert value(registry, "unifi_radio_utilization_ratio", device="Hall AP", radio="na") == 0.3
    assert value(registry, "unifi_radio_channel", device="Hall AP", radio="na") == 36
    assert value(registry, "unifi_ssid_clients", device="Hall AP", ssid="Home", radio="na") == 7
    assert value(registry, "unifi_device_info", device="Hall AP", model="U7PROMAX", type="uap", version="",
                 ip="", mac="00:00:5e:00:53:03") == 1


def test_clients_are_counted_and_each_one_is_reported(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    names = {"00:00:5e:00:53:03": "Hall AP"}
    collector.update("clients", unifi_api.clients(CLIENTS, names, NETWORKS, True))

    assert value(registry, "unifi_clients", network="Cluster", connection="wireless", guest="false") == 1
    assert value(registry, "unifi_clients", network="Guest", connection="wireless", guest="true") == 1
    assert value(registry, "unifi_clients", network="Cluster", connection="wired", guest="false") == 1  # by network_id
    wifi = dict(client="Laptop", mac="00:00:5e:00:53:10", network="Cluster", connection="wireless", ap="Hall AP",
                ssid="Home", radio="na")
    assert value(registry, "unifi_client_signal_dbm", **wifi) == -50
    assert value(registry, "unifi_client_satisfaction_ratio", **wifi) == 0.99
    assert value(registry, "unifi_client_tx_retries_ratio", **wifi) == 0.025
    assert value(registry, "unifi_client_receive_rate_bps", **wifi) == 866000000
    # two clients called Laptop are still two series
    assert value(registry, "unifi_client_receive_bytes_total", client="Laptop", mac="00:00:5e:00:53:12",
                 network="Cluster", connection="wired") == 9
    # a client without a name falls back to its hostname; wired clients have no signal
    assert value(registry, "unifi_client_signal_dbm", client="phone", mac="00:00:5e:00:53:11", network="Guest",
                 connection="wireless", ap="Hall AP", ssid="", radio="") == -70
    assert "unifi_client_signal_dbm" not in {m.name for m in registry.collect() if any(
        s.labels.get("mac") == "00:00:5e:00:53:12" for s in m.samples)}


def test_client_series_can_be_left_out(api):
    _, unifi_api = api
    samples = unifi_api.clients(CLIENTS, {}, NETWORKS, False)
    assert set(samples.families) == {"unifi_clients"}


def test_health_and_speed_test(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("health", unifi_api.health({"data": [
        {"subsystem": "wan", "status": "ok", "num_adopted": 1},
        {"subsystem": "vpn", "status": "unknown"},
        {"subsystem": "wlan", "status": "error"},
        {"subsystem": "www", "status": "ok", "latency": 7, "drops": 0, "uptime": 99},
    ]}))
    assert value(registry, "unifi_subsystem_up", subsystem="wan") == 1
    assert value(registry, "unifi_subsystem_up", subsystem="wlan") == 0
    assert value(registry, "unifi_subsystem_up", subsystem="vpn") is None  # unknown is not a state to alert on
    assert value(registry, "unifi_internet_latency_ms") == 7


def test_wan_load_balancing_settings_are_reported_per_connection(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("networks", unifi_api.wan_policy({"data": [
        {"name": "Fibre", "purpose": "wan", "wan_load_balance_type": "weighted", "wan_load_balance_weight": 50, "wan_failover_priority": 1},
        {"name": "Cable", "purpose": "wan", "wan_load_balance_type": "weighted", "wan_load_balance_weight": 30, "wan_failover_priority": 2},
        {"name": "Mobile", "purpose": "wan", "wan_load_balance_type": "failover-only", "wan_load_balance_weight": 50, "wan_failover_priority": 3},
        {"name": "Cluster", "purpose": "corporate", "wan_load_balance_weight": 99, "x_passphrase": "not-a-real-secret"},
    ]}))
    assert value(registry, "unifi_wan_load_balance_weight", wan="Fibre") == 50
    assert value(registry, "unifi_wan_load_balance_weight", wan="Cable") == 30
    # a failover-only connection has a weight in the settings that the gateway does not use
    assert value(registry, "unifi_wan_load_balance_weight", wan="Mobile") is None
    assert value(registry, "unifi_wan_load_balance_mode", wan="Mobile", mode="failover-only") == 1
    assert value(registry, "unifi_wan_failover_priority", wan="Mobile") == 3
    assert value(registry, "unifi_wan_load_balance_mode", wan="Cluster", mode="failover-only") is None  # not a WAN
    assert "not-a-real-secret" not in generate_latest(registry).decode()


def speed_tested_gateway(**test):
    gw = gateway()
    gw["wan1"]["ifname"], gw["wan2"]["ifname"] = "eth9", "eth8"
    gw["wan3"] = {"up": True, "ifname": "gre1"}
    gw["speedtest-status"] = {"rundate": 1_700_000_000, "interface_name": "eth9", "xput_download": 940.5,
                              "xput_upload": 880.2, "latency": 4, "server": {"city": "Anywhere"}, **test}
    return gw


def test_speed_tests_are_kept_for_each_connection(api):
    """The gateway only remembers its latest speed test, so the poller keeps the last one seen for each connection."""
    _, unifi_api = api
    kept = {}
    networks = {"data": [{"name": "Fibre", "purpose": "wan", "wan_networkgroup": "WAN"},
                         {"name": "Mobile", "purpose": "wan", "wan_networkgroup": "WAN3"}]}
    first = unifi_api.devices({"data": [speed_tested_gateway()]}, networks, kept)
    second = unifi_api.devices({"data": [speed_tested_gateway(interface_name="gre1", rundate=1_700_000_500, xput_download=44.0,
                                                              xput_upload=0.0, latency=50)]}, networks, kept)
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("devices", second)
    assert value(registry, "unifi_speedtest_download_mbps", wan="Fibre") == 940.5  # still there after the newer test elsewhere
    assert value(registry, "unifi_speedtest_upload_mbps", wan="Fibre") == 880.2
    assert value(registry, "unifi_speedtest_download_mbps", wan="Mobile") == 44.0
    assert value(registry, "unifi_speedtest_upload_mbps", wan="Mobile") is None  # a failed upload reports 0, which is not a speed
    assert value(registry, "unifi_speedtest_ping_ms", wan="Mobile") == 50
    assert value(registry, "unifi_speedtest_last_run_timestamp_seconds", wan="Mobile") == 1_700_000_500
    assert first is not second


def test_a_speed_test_on_a_vlan_of_a_port_is_named_for_the_connection(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    networks = {"data": [{"name": "Fibre", "purpose": "wan", "wan_networkgroup": "WAN"}]}
    collector.update("devices", unifi_api.devices({"data": [speed_tested_gateway(interface_name="eth9.3242")]}, networks))
    assert value(registry, "unifi_speedtest_download_mbps", wan="Fibre") == 940.5
    assert registry.get_sample_value("unifi_speedtest_download_mbps", {"wan": "eth9.3242"}) is None
    # a port whose name only starts the same way is not the same port
    collector.update("devices", unifi_api.devices({"data": [speed_tested_gateway(interface_name="eth90")]}, networks))
    assert registry.get_sample_value("unifi_speedtest_download_mbps", {"wan": "eth90"}) == 940.5


def test_any_number_of_internet_ports_are_found_and_named(api):
    """Nothing is fixed to three ports or to these names: the ports come from the device, the names from the network settings."""
    _, unifi_api = api
    gw = speed_tested_gateway(interface_name="bond0.77")
    gw["wan4"] = {"up": True, "speed": 100, "ifname": "bond0"}
    gw["wan10"] = {"up": True, "ifname": "eth5"}
    gw["wan_magic_subscription"] = {"not": "a port"}
    networks = {"data": [{"name": "Office Line", "purpose": "wan", "wan_networkgroup": "WAN4"},
                         {"name": "Tenth", "purpose": "wan", "wan_networkgroup": "WAN10"}]}
    assert [k for k, _ in unifi_api.wan_ports(gw)] == ["wan1", "wan2", "wan3", "wan4", "wan10"]
    assert dict(unifi_api.wan_ports(gw))["wan4"] == "WAN4"
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("devices", unifi_api.devices({"data": [gw]}, networks))
    assert value(registry, "unifi_wan_up", wan="Office Line") == 1
    assert value(registry, "unifi_wan_up", wan="Tenth") == 1
    assert value(registry, "unifi_speedtest_download_mbps", wan="Office Line") == 940.5  # the test ran on a VLAN of that port


def test_a_gateway_that_never_ran_a_speed_test_reports_no_speed_test(api):
    """The API gives zeros for a speed test that never ran; as metrics they would read as a run in 1970 at 0 Mbps."""
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("devices", unifi_api.devices({"data": [speed_tested_gateway(rundate=0, xput_download=0.0, xput_upload=0.0, latency=0)]},
                                                  NETWORKS))
    assert value(registry, "unifi_wan_up", wan="Fibre") == 1  # the rest of the gateway is still reported
    for metric in ("download_mbps", "upload_mbps", "ping_ms", "last_run_timestamp_seconds"):
        assert registry.get_sample_value(f"unifi_speedtest_{metric}", {"wan": "eth9"}) is None
        assert registry.get_sample_value(f"unifi_speedtest_{metric}", {"wan": "Fibre"}) is None


def test_traffic_statistics_use_application_names(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    statistics = {
        "timestamp_from": 1_700_000_000_000, "timestamp_to": 1_700_086_400_000,
        "top_all_traffic_by_application": [
            {"application_id": 84, "category_id": 13, "bytes": 9_500_000_000},
            {"application_id": 7, "category_id": 3, "bytes": 5},  # not in the catalog
        ],
        "all_count_by_region": {"US": 100, "DE": 3},
        "allowed_count_by_risk": {"low": 100}, "blocked_count_by_risk": {"low": 2, "medium": 1},
        "top_blocked_count_by_policy": [{"count": 3, "policy_name": "Block ads", "policy_type": "ips"}],
        "top_all_count_by_client": [{"count": 9, "client_name": "Laptop", "client_mac": "00:00:5e:00:53:10"}],
    }
    collector.update("traffic", unifi_api.traffic_statistics(
        statistics, {13 * 65536 + 84: "Apple Services"}, {13: "Web services", 3: "File sharing"}, True))
    assert value(registry, "unifi_dpi_window_seconds") == 86400
    assert value(registry, "unifi_dpi_application_bytes", application="Apple Services", category="Web services") == 9.5e9
    assert value(registry, "unifi_dpi_application_bytes", application="application 7", category="File sharing") == 5
    assert value(registry, "unifi_flows_by_country", country="DE") == 3
    assert value(registry, "unifi_flows_blocked", risk="medium") == 1
    assert value(registry, "unifi_flows_blocked_by_policy", policy="Block ads", type="ips") == 3
    assert value(registry, "unifi_dpi_client_flows", client="Laptop", mac="00:00:5e:00:53:10") == 9


def test_neighbours_are_counted_without_their_names(api):
    _, unifi_api = api
    samples = unifi_api.neighbors({"data": [
        {"band": "ng", "channel": 6, "signal": -80, "essid": SECRET, "bssid": SECRET},
        {"band": "ng", "channel": 6, "signal": -60},
        {"band": "na", "channel": 36, "signal": -90},
    ]})
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("neighbors", samples)
    assert value(registry, "unifi_neighbor_access_points", band="ng", channel="6") == 2
    assert value(registry, "unifi_neighbor_strongest_signal_dbm", band="ng", channel="6") == -60
    assert SECRET not in generate_latest(registry).decode()


def test_secrets_in_the_responses_never_reach_the_metrics(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("devices", unifi_api.devices({"data": [gateway(), switch(), access_point()]}, NETWORKS))
    collector.update("clients", unifi_api.clients(CLIENTS, {}, NETWORKS, True))
    assert SECRET not in generate_latest(registry).decode()


def test_a_device_that_goes_away_stops_being_reported(api):
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    collector.update("devices", unifi_api.devices({"data": [gateway(), switch()]}, NETWORKS))
    assert value(registry, "unifi_device_up", device="Switch") == 1
    collector.update("devices", unifi_api.devices({"data": [gateway()]}, NETWORKS))
    assert value(registry, "unifi_device_up", device="Switch") is None
    assert value(registry, "unifi_device_up", device="Gateway") == 1


def test_no_series_appears_twice(api):
    """Prometheus rejects a scrape that has the same series twice, so a repeat must replace, not add."""
    _, unifi_api = api
    registry = CollectorRegistry()
    collector = unifi_api.SnapshotCollector()
    registry.register(collector)
    twin = access_point()
    collector.update("devices", unifi_api.devices({"data": [gateway(), switch(), switch(), access_point(), twin]},
                                                  NETWORKS))
    collector.update("clients", unifi_api.clients({"data": CLIENTS["data"] * 2}, {}, NETWORKS, True))
    seen = [(s.name, tuple(sorted(s.labels.items()))) for m in registry.collect() for s in m.samples]
    assert len(seen) == len(set(seen))


class FakeConsole(BaseHTTPRequestHandler):
    routes, seen = {}, []

    def do_GET(self):  # noqa: N802
        FakeConsole.seen.append((self.path, self.headers.get("X-API-KEY")))
        path = self.path.split("?")[0]
        body = FakeConsole.routes.get(path)
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(body if body is not None else {"error": "nope"}).encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def console():
    base = "/proxy/network"
    FakeConsole.seen = []
    FakeConsole.routes = {
        f"{base}/api/s/default/rest/networkconf": NETWORKS,
        f"{base}/api/s/default/stat/health": {"data": [{"subsystem": "wan", "status": "ok"}]},
        f"{base}/api/s/default/stat/device": {"data": [gateway(), switch(), access_point()]},
        f"{base}/api/s/default/stat/sta": CLIENTS,
        f"{base}/api/s/default/stat/rogueap": {"data": [{"band": "ng", "channel": 1, "signal": -70}]},
        f"{base}/v2/api/site/default/traffic-flow-latest-statistics": {
            "top_all_traffic_by_application": [{"application_id": 84, "category_id": 13, "bytes": 10}]},
        f"{base}/integration/v1/dpi/categories": {"data": [{"id": 13, "name": "Web services"}], "totalCount": 1},
        f"{base}/integration/v1/dpi/applications": {"data": [{"id": 13 * 65536 + 84, "name": "Apple Services"}],
                                                    "totalCount": 1},
    }
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeConsole)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}", FakeConsole
    server.shutdown()


def test_polls_every_source_with_the_key_and_names_applications(api, console):
    poller, _ = api
    url, fake = console
    instance = poller.Poller(url, "the-key", replica="test")
    instance.poll_all()
    registry = instance.registry
    for source in ("catalog", "networks", "health", "devices", "clients", "neighbors", "traffic"):
        assert value(registry, "unifi_api_up", source=source, replica="test") == 1, source
    assert {key for _, key in fake.seen} == {"the-key"}
    assert value(registry, "unifi_wan_up", wan="Fibre") == 1  # the networks were fetched before the devices
    assert value(registry, "unifi_client_signal_dbm", client="Laptop", mac="00:00:5e:00:53:10", network="Cluster",
                 connection="wireless", ap="Hall AP", ssid="Home", radio="na") == -50  # AP names from the devices
    assert value(registry, "unifi_dpi_application_bytes", application="Apple Services",
                 category="Web services") == 10
    assert "the-key" not in generate_latest(registry).decode()
    assert SECRET not in generate_latest(registry).decode()


def test_one_source_failing_leaves_the_rest_and_keeps_old_samples(api, console):
    poller, _ = api
    url, fake = console
    instance = poller.Poller(url, "the-key", replica="test")
    instance.poll_all()
    del fake.routes["/proxy/network/api/s/default/stat/rogueap"]
    del fake.routes["/proxy/network/api/s/default/stat/device"]
    instance.poll_all()
    registry = instance.registry
    assert value(registry, "unifi_api_up", source="neighbors", replica="test") == 0
    assert value(registry, "unifi_api_up", source="devices", replica="test") == 0
    assert value(registry, "unifi_api_up", source="health", replica="test") == 1
    assert value(registry, "unifi_api_poll_errors_total", source="neighbors", replica="test") == 1
    assert value(registry, "unifi_neighbor_access_points", band="ng", channel="1") == 1  # last good value stays
    assert value(registry, "unifi_device_up", device="Gateway") == 1


def test_the_poller_says_whether_it_is_the_one_reporting(api, console):
    poller, _ = api
    url, _ = console
    standby = threading.Event()
    instance = poller.Poller(url, "the-key", leader=standby, replica="test")
    instance.poll_all()
    assert value(instance.registry, "unifi_poller_leader", replica="test") == 0
    assert value(instance.registry, "unifi_api_up", source="health", replica="test") == 1  # it still polls, ready to take over
    assert value(instance.registry, "unifi_wan_up", wan="Fibre") is None
    standby.set()
    assert value(instance.registry, "unifi_poller_leader", replica="test") == 1
    assert value(instance.registry, "unifi_wan_up", wan="Fibre") == 1


def test_the_replicas_status_series_stay_apart_when_the_pod_label_is_dropped(api, console):
    """The chart drops the pod label from scraped series, so what tells two replicas apart must be in the series."""
    poller, _ = api
    url, _ = console
    first = poller.Poller(url, "the-key", leader=threading.Event(), replica="a")
    second = poller.Poller(url, "the-key", replica="b")
    first.poll_all()
    second.poll_all()
    seen = []
    for instance in (first, second):
        seen += [(s.name, tuple(sorted((k, v) for k, v in s.labels.items() if k != "pod")))
                 for m in instance.registry.collect() for s in m.samples if s.name.startswith(("unifi_api", "unifi_poller"))]
    assert len(seen) == len(set(seen))
    # whichever replica reports, a data series has the same labels, so a failover continues the series
    wan_first = [dict(s.labels) for m in first.registry.collect() for s in m.samples if s.name == "unifi_wan_up"]
    wan_second = [dict(s.labels) for m in second.registry.collect() for s in m.samples if s.name == "unifi_wan_up"]
    assert wan_first == [] and wan_second and all("replica" not in labels for labels in wan_second)


def test_the_poller_will_not_start_without_a_key(api, monkeypatch):
    poller, _ = api
    monkeypatch.delenv("UNIFI_API_KEY", raising=False)
    monkeypatch.setenv("UNIFI_URL", "https://192.0.2.1")
    with pytest.raises(SystemExit):
        poller.main()


@pytest.mark.parametrize("setting, expected", [
    ("informational", "INFO"), ("INFORMATIONAL", "INFO"), ("info", "INFO"), ("debug", "DEBUG"), ("warning", "WARNING"),
    ("error", "ERROR"), ("critical", "CRITICAL"), ("", "INFO"), (None, "INFO"), ("nonsense", "INFO"),
])
def test_log_level_accepts_the_exporters_spelling(api, setting, expected):
    """The image sets LOG_LEVEL=informational, which Python's logging refuses; the poller must start with it."""
    poller, _ = api
    import logging

    assert logging.getLevelName(poller.log_level(setting)) == getattr(logging, expected)
