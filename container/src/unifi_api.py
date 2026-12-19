"""Turns UniFi Network API responses into Prometheus samples.

Everything here is a pure function of the response data, so it can be tested without a console. Only fields named
in this file are read; the responses also carry secrets (Wi-Fi passphrases, device auth keys) which never leave
the function that was handed them.
"""
import math
import re
import threading

from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily


def num(value):
    """A float from a number or a numeric string such as "12.5" or "37%", or None."""
    if isinstance(value, bool):
        return float(value)
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value.strip().rstrip("%"))
        except ValueError:
            return None
    else:
        return None
    return None if math.isnan(number) or math.isinf(number) else number


def seconds(timestamp):
    """A timestamp in seconds, whether the API gave seconds or milliseconds."""
    value = num(timestamp)
    return value / 1000 if value and value > 1e11 else value


class Samples:
    """The samples of one poll, grouped by metric name."""

    def __init__(self):
        self.families = {}

    def add(self, name, doc, labels, value):
        """Adds one sample. A name ending in _total is a counter, anything else a gauge."""
        number = num(value)
        if number is None:
            return
        family = self.families.setdefault(name, {"doc": doc, "names": tuple(labels), "rows": {}})
        family["rows"][tuple(str(labels[n]) for n in family["names"])] = number  # a repeat of a series replaces it

    def __len__(self):
        return sum(len(f["rows"]) for f in self.families.values())


class SnapshotCollector:
    """Serves the latest samples of each source, so a device that disappears stops being reported."""

    def __init__(self, leader=None):
        self.sections = {}
        self.lock = threading.Lock()
        self.leader = leader  # an Event; without one this is always the reporting replica

    def update(self, source, samples):
        with self.lock:
            self.sections[source] = samples

    def collect(self):
        if self.leader is not None and not self.leader.is_set():
            return  # a standby keeps its samples ready but reports nothing, so the series are never doubled
        with self.lock:
            sections = list(self.sections.values())
        merged = {}
        for samples in sections:
            for name, family in samples.families.items():
                target = merged.setdefault(name, {"doc": family["doc"], "names": family["names"], "rows": {}})
                target["rows"].update(family["rows"])
        for name, family in merged.items():
            if name.endswith("_total"):
                metric = CounterMetricFamily(name[: -len("_total")], family["doc"], labels=family["names"])
            else:
                metric = GaugeMetricFamily(name, family["doc"], labels=family["names"])
            for values, number in family["rows"].items():
                metric.add_metric(values, number)
            yield metric


def data(response):
    """The list inside a classic API response ({"meta": ..., "data": [...]})."""
    if isinstance(response, dict):
        response = response.get("data", [])
    return response if isinstance(response, list) else []


def network_names(networks):
    """Maps network ids to names, and WAN groups (WAN, WAN2, ...) to the name of that internet connection."""
    by_id, wans = {}, {}
    for network in data(networks):
        by_id[network.get("_id")] = network.get("name") or "unnamed"
        if network.get("purpose") == "wan" and network.get("wan_networkgroup"):
            wans[network["wan_networkgroup"]] = network.get("name") or "unnamed"
    return by_id, wans


def wan_policy(networks):
    """How the gateway is set to share traffic between its internet connections: the mode, the weight of a weighted one
    and the failover priority. Only these named fields are read from the network settings."""
    out = Samples()
    for network in data(networks):
        if network.get("purpose") != "wan":
            continue
        labels = {"wan": network.get("name") or "unnamed"}
        mode = network.get("wan_load_balance_type") or "failover-only"
        out.add("unifi_wan_load_balance_mode", "1 for the load balancing mode an internet connection is set to",
                {**labels, "mode": mode}, 1)
        if mode == "weighted":  # a failover-only connection has a weight in the settings, but it is not used
            out.add("unifi_wan_load_balance_weight", "Weight of a connection in weighted load balancing", labels,
                    network.get("wan_load_balance_weight"))
        out.add("unifi_wan_failover_priority", "Failover priority of an internet connection, 1 is used first", labels,
                network.get("wan_failover_priority"))
    return out


def health(response):
    """Site-wide health: whether each subsystem is OK, the internet connection and the last speed test."""
    out = Samples()
    for item in data(response):
        name = item.get("subsystem")
        status = item.get("status")
        if name and status and status != "unknown":
            out.add("unifi_subsystem_up", "1 when the site health of a subsystem is ok", {"subsystem": name},
                    1 if status == "ok" else 0)
        for state in ("adopted", "disconnected", "pending"):
            out.add("unifi_subsystem_devices", "Devices of a subsystem, by state",
                    {"subsystem": name, "state": state}, item.get(f"num_{state}"))
        if name == "www":
            out.add("unifi_internet_latency_ms", "Latency to the internet as measured by the gateway", {},
                    item.get("latency"))
            out.add("unifi_internet_drops", "Internet probe drops reported by the gateway", {}, item.get("drops"))
            out.add("unifi_internet_uptime_seconds", "Internet connection uptime", {}, item.get("uptime"))
    return out


COUNTERS = (  # (API field, metric suffix, help)
    ("rx_bytes", "receive_bytes_total", "Bytes received"),
    ("tx_bytes", "transmit_bytes_total", "Bytes sent"),
    ("rx_packets", "receive_packets_total", "Packets received"),
    ("tx_packets", "transmit_packets_total", "Packets sent"),
    ("rx_errors", "receive_errors_total", "Receive errors"),
    ("tx_errors", "transmit_errors_total", "Transmit errors"),
    ("rx_dropped", "receive_dropped_total", "Received packets dropped"),
    ("tx_dropped", "transmit_dropped_total", "Sent packets dropped"),
)
RATES = (
    ("rx_bytes-r", "receive_bytes_per_second", "Current receive rate"),
    ("tx_bytes-r", "transmit_bytes_per_second", "Current transmit rate"),
)


def traffic(out, prefix, what, labels, item, fields=COUNTERS):
    """Adds the byte, packet, error and rate counters that an interface, port or network has."""
    for field, suffix, doc in fields + RATES:
        out.add(f"unifi_{prefix}_{suffix}", f"{doc} by a {what}", labels, item.get(field))


def wan_ports(device):
    """The gateway's internet ports, from whichever wan1, wan2, ... it reports, each with the network group the console
    gives it (WAN, WAN2, WAN3, ...), which is how a port is tied to the name of its connection."""
    numbered = sorted((int(key[3:]), key) for key in device if re.fullmatch(r"wan\d+", key) and isinstance(device[key], dict))
    return [(key, "WAN" if number == 1 else f"WAN{number}") for number, key in numbered]


def devices(response, networks, speedtests=None):
    """Per-device health, internet connections, switch ports, radios, Wi-Fi networks and LAN networks.

    The gateway only remembers its latest speed test, whichever connection it ran on. speedtests is a dict the caller
    keeps between polls: the last result seen for each connection, so that a test on one connection does not hide the
    others."""
    out = Samples()
    speedtests = {} if speedtests is None else speedtests
    _, wans = network_names(networks)
    for device in data(response):
        name = device.get("name") or device.get("mac") or "unnamed"
        kind = device.get("type") or "unknown"
        who = {"device": name}
        out.add("unifi_device_info", "1 for each adopted device, with its model, type and firmware",
                {"device": name, "model": device.get("model") or "", "type": kind,
                 "version": device.get("version") or "", "ip": device.get("ip") or "",
                 "mac": device.get("mac") or ""}, 1)
        out.add("unifi_device_up", "1 when the console reports the device as connected", who,
                1 if device.get("state") == 1 else 0)
        out.add("unifi_device_uptime_seconds", "Device uptime", who, device.get("uptime"))
        out.add("unifi_device_upgradable", "1 when a firmware update is available", who,
                1 if device.get("upgradable") else 0)
        out.add("unifi_device_clients", "Clients connected to the device", who, device.get("num_sta"))
        out.add("unifi_device_satisfaction_ratio", "Satisfaction score of the device", who,
                None if num(device.get("satisfaction")) is None else num(device["satisfaction"]) / 100)
        stats = device.get("system-stats") or {}
        out.add("unifi_device_cpu_ratio", "CPU use", who,
                None if num(stats.get("cpu")) is None else num(stats["cpu"]) / 100)
        out.add("unifi_device_memory_ratio", "Memory use", who,
                None if num(stats.get("mem")) is None else num(stats["mem"]) / 100)
        system = device.get("sys_stats") or {}
        out.add("unifi_device_memory_used_bytes", "Memory in use", who, system.get("mem_used"))
        out.add("unifi_device_memory_total_bytes", "Memory installed", who, system.get("mem_total"))
        for minutes in ("1", "5", "15"):
            out.add("unifi_device_load", "Load average, by window in minutes", {"device": name, "minutes": minutes},
                    system.get(f"loadavg_{minutes}"))
        for sensor in device.get("temperatures") or []:
            out.add("unifi_device_temperature_celsius", "Temperature, by sensor",
                    {"device": name, "sensor": sensor.get("name") or sensor.get("type") or "sensor"},
                    sensor.get("value"))
        out.add("unifi_device_temperature_celsius", "Temperature, by sensor", {"device": name, "sensor": "general"},
                device.get("general_temperature"))
        out.add("unifi_device_fan_level", "Fan speed level of a switch", who, device.get("fan_level"))
        out.add("unifi_device_overheating", "1 when a switch reports overheating", who,
                None if "overheating" not in device else (1 if device["overheating"] else 0))
        out.add("unifi_device_poe_budget_watts", "PoE power available on a switch", who,
                device.get("total_max_power"))

        poe_total = 0.0
        for port in device.get("port_table") or []:
            labels = {"device": name, "port": port.get("port_idx"), "name": port.get("name") or ""}
            out.add("unifi_port_up", "1 when the port has a link", labels, 1 if port.get("up") else 0)
            out.add("unifi_port_speed_mbps", "Negotiated link speed", labels, port.get("speed") if port.get("up") else 0)
            out.add("unifi_port_link_down_count_total", "Times the link went down", labels,
                    port.get("link_down_count"))
            traffic(out, "port", "port", labels, port)
            if port.get("poe_enable") or num(port.get("poe_power")):
                power = num(port.get("poe_power")) or 0.0
                poe_total += power
                out.add("unifi_port_poe_power_watts", "Power a port gives to its device", labels, power)
                out.add("unifi_port_poe_voltage", "PoE voltage of a port", labels, port.get("poe_voltage"))
                out.add("unifi_port_poe_current_milliamps", "PoE current of a port", labels, port.get("poe_current"))
        if any(port.get("poe_enable") for port in device.get("port_table") or []):
            out.add("unifi_device_poe_power_watts", "Total PoE power given out by a device", who, poe_total)

        for radio in device.get("radio_table_stats") or []:
            labels = {"device": name, "radio": radio.get("radio") or radio.get("name") or ""}
            out.add("unifi_radio_channel", "Channel in use", labels, radio.get("channel"))
            out.add("unifi_radio_bandwidth_mhz", "Channel width", labels, radio.get("bw"))
            out.add("unifi_radio_tx_power_dbm", "Transmit power", labels, radio.get("tx_power"))
            for field, metric, doc in (("cu_total", "utilization_ratio", "Share of airtime in use"),
                                       ("cu_self_rx", "receive_utilization_ratio", "Airtime this radio spends receiving"),
                                       ("cu_self_tx", "transmit_utilization_ratio", "Airtime this radio spends sending"),
                                       ("cu_interf", "interference_ratio", "Airtime lost to interference")):
                out.add(f"unifi_radio_{metric}", doc, labels,
                        None if num(radio.get(field)) is None else num(radio[field]) / 100)
            out.add("unifi_radio_satisfaction_ratio", "Satisfaction score of the radio", labels,
                    None if num(radio.get("satisfaction")) is None else num(radio["satisfaction"]) / 100)
            out.add("unifi_radio_tx_retries_ratio", "Share of transmissions that were retries", labels,
                    None if num(radio.get("tx_retries_pct")) is None else num(radio["tx_retries_pct"]) / 100)
            out.add("unifi_radio_clients", "Clients on the radio", labels, radio.get("num_sta"))
        for vap in device.get("vap_table") or []:
            labels = {"device": name, "ssid": vap.get("essid") or "", "radio": vap.get("radio") or ""}
            out.add("unifi_ssid_clients", "Clients on a Wi-Fi network, per access point and radio", labels,
                    vap.get("num_sta"))
            out.add("unifi_ssid_average_signal_dbm", "Average client signal on a Wi-Fi network", labels,
                    vap.get("avg_client_signal"))
            out.add("unifi_ssid_satisfaction_ratio", "Satisfaction of a Wi-Fi network",
                    labels, None if num(vap.get("satisfaction")) is None else num(vap["satisfaction"]) / 100)
            traffic(out, "ssid", "Wi-Fi network", labels, vap, COUNTERS[:2] + COUNTERS[4:5] + COUNTERS[5:6])

        if kind in ("udm", "ugw", "uxg"):
            for key, group in wan_ports(device):
                wan = device[key]
                labels = {"wan": wans.get(group, key)}
                out.add("unifi_wan_up", "1 when the internet connection has a link", labels, 1 if wan.get("up") else 0)
                out.add("unifi_wan_speed_mbps", "Negotiated link speed of the connection", labels, wan.get("speed"))
                out.add("unifi_wan_latency_ms", "Latency of the connection", labels, wan.get("latency"))
                out.add("unifi_wan_availability_ratio", "Availability of the connection", labels,
                        None if num(wan.get("availability")) is None else num(wan["availability"]) / 100)
                traffic(out, "wan", "internet connection", labels, wan)
            test = device.get("speedtest-status")
            if isinstance(test, dict) and (num(test.get("rundate")) or 0) > 0:  # zeros mean it never ran
                port = test.get("interface_name") or str(test.get("source_interface") or "").replace("if!", "")
                # the test may run on a VLAN of the port (eth9.3242 for the port eth9), as with a provider that needs a VLAN tag
                name = next((wans.get(group, key) for key, group in wan_ports(device)
                             if (device.get(key) or {}).get("ifname")
                             and (port == device[key]["ifname"] or port.startswith(device[key]["ifname"] + "."))), None)
                speedtests[name or port or "unknown"] = {
                    "download": num(test.get("xput_download")),
                    "upload": num(test.get("xput_upload")) or None,  # a failed upload reports 0, which is not a speed
                    "ping": num(test.get("latency")), "when": seconds(test.get("rundate"))}
            for network in device.get("network_table") or []:
                labels = {"network": network.get("name") or "unnamed", "vlan": network.get("vlan") or ""}
                out.add("unifi_network_clients", "Clients on a network", labels, network.get("num_sta"))
                out.add("unifi_network_dhcp_leases", "DHCP leases in use on a network", labels,
                        network.get("active_dhcp_lease_count"))
                traffic(out, "network", "network", labels, network, COUNTERS[:4])
    for wan, result in speedtests.items():
        labels = {"wan": wan}
        out.add("unifi_speedtest_download_mbps", "Download speed of the last speed test on a connection", labels, result["download"])
        out.add("unifi_speedtest_upload_mbps", "Upload speed of the last speed test on a connection", labels, result["upload"])
        out.add("unifi_speedtest_ping_ms", "Ping time of the last speed test on a connection", labels, result["ping"])
        out.add("unifi_speedtest_last_run_timestamp_seconds", "When the last speed test ran on a connection", labels, result["when"])
    return out


def clients(response, apps, networks, per_client):
    """How many clients there are, by network and kind; and, if asked for, the signal and traffic of each one."""
    out = Samples()
    by_id, _ = network_names(networks)
    ap_names = {mac: name for mac, name in apps.items()}
    counts = {}
    for client in data(response):
        network = client.get("network") or by_id.get(client.get("network_id")) or "unknown"
        wired = bool(client.get("is_wired"))
        key = (network, "wired" if wired else "wireless", "true" if client.get("is_guest") else "false")
        counts[key] = counts.get(key, 0) + 1
        if not per_client:
            continue
        name = client.get("name") or client.get("hostname") or client.get("mac") or "unknown"
        labels = {"client": name, "mac": client.get("mac") or "", "network": network,
                  "connection": "wired" if wired else "wireless"}
        out.add("unifi_client_uptime_seconds", "How long the client has been connected", labels, client.get("uptime"))
        out.add("unifi_client_receive_bytes_total", "Bytes the client received", labels, client.get("rx_bytes"))
        out.add("unifi_client_transmit_bytes_total", "Bytes the client sent", labels, client.get("tx_bytes"))
        out.add("unifi_client_receive_bytes_per_second", "Current receive rate of the client", labels,
                client.get("rx_bytes-r"))
        out.add("unifi_client_transmit_bytes_per_second", "Current transmit rate of the client", labels,
                client.get("tx_bytes-r"))
        if wired:
            continue
        wifi = dict(labels, ap=ap_names.get(client.get("ap_mac"), "unknown"), ssid=client.get("essid") or "",
                    radio=client.get("radio") or "")
        out.add("unifi_client_signal_dbm", "Signal strength of a Wi-Fi client", wifi, client.get("signal"))
        out.add("unifi_client_noise_dbm", "Noise floor seen by a Wi-Fi client", wifi, client.get("noise"))
        out.add("unifi_client_satisfaction_ratio", "Experience score of a Wi-Fi client", wifi,
                None if num(client.get("satisfaction")) is None else num(client["satisfaction"]) / 100)
        out.add("unifi_client_tx_retries_ratio", "Share of a client's transmissions that were retries", wifi,
                None if num(client.get("wifi_tx_retries_percentage")) is None
                else num(client["wifi_tx_retries_percentage"]) / 100)
        out.add("unifi_client_receive_rate_bps", "Link rate towards a Wi-Fi client, bits per second", wifi,
                None if num(client.get("rx_rate")) is None else num(client["rx_rate"]) * 1000)
        out.add("unifi_client_transmit_rate_bps", "Link rate from a Wi-Fi client, bits per second", wifi,
                None if num(client.get("tx_rate")) is None else num(client["tx_rate"]) * 1000)
    for (network, connection, guest), count in counts.items():
        out.add("unifi_clients", "Clients connected, by network and kind",
                {"network": network, "connection": connection, "guest": guest}, count)
    return out


def neighbors(response):
    """The access points of other networks that ours can hear, by band and channel. Names are not kept."""
    out = Samples()
    seen = {}
    for item in data(response):
        key = (item.get("band") or "unknown", item.get("channel"))
        count, best = seen.get(key, (0, None))
        signal = num(item.get("signal"))
        if signal is not None and (best is None or signal > best):
            best = signal
        seen[key] = (count + 1, best)
    for (band, channel), (count, best) in seen.items():
        labels = {"band": band, "channel": channel}
        out.add("unifi_neighbor_access_points", "Other access points heard, by band and channel", labels, count)
        out.add("unifi_neighbor_strongest_signal_dbm", "Strongest neighbouring access point, by band and channel",
                labels, best)
    return out


def traffic_statistics(response, applications, categories, per_client):
    """Per-application traffic, flows by country and blocked traffic from the console's traffic statistics.

    These are totals over the window the console reports (a day by default), not counters: they go up and down as
    the window moves.
    """
    out = Samples()
    if not isinstance(response, dict):
        return out
    start, end = seconds(response.get("timestamp_from")), seconds(response.get("timestamp_to"))
    if start and end:
        out.add("unifi_dpi_window_seconds", "Length of the window the traffic statistics cover", {}, end - start)
    for item in response.get("top_all_traffic_by_application") or []:
        app, category = num(item.get("application_id")), num(item.get("category_id"))
        if app is None or category is None:
            continue
        name = applications.get(int(category) * 65536 + int(app), f"application {int(app)}")
        out.add("unifi_dpi_application_bytes", "Traffic of an application in the window",
                {"application": name, "category": categories.get(int(category), f"category {int(category)}")},
                item.get("bytes"))
    for region, count in (response.get("all_count_by_region") or {}).items():
        out.add("unifi_flows_by_country", "Flows in the window, by country", {"country": region}, count)
    for risk, count in (response.get("allowed_count_by_risk") or {}).items():
        out.add("unifi_flows_allowed", "Flows allowed in the window, by risk", {"risk": risk}, count)
    for risk, count in (response.get("blocked_count_by_risk") or {}).items():
        out.add("unifi_flows_blocked", "Flows blocked in the window, by risk", {"risk": risk}, count)
    for region, count in (response.get("blocked_count_by_region") or {}).items():
        out.add("unifi_flows_blocked_by_country", "Flows blocked in the window, by country", {"country": region}, count)
    for item in response.get("top_blocked_count_by_policy") or []:
        out.add("unifi_flows_blocked_by_policy", "Flows blocked in the window, by policy",
                {"policy": item.get("policy_name") or "unnamed", "type": item.get("policy_type") or ""},
                item.get("count"))
    if per_client:
        for item in response.get("top_all_count_by_client") or []:
            out.add("unifi_dpi_client_flows", "Flows in the window of the busiest clients",
                    {"client": item.get("client_name") or item.get("client_mac") or "unknown",
                     "mac": item.get("client_mac") or ""}, item.get("count"))
    return out
