"""A stand-in for a UniFi Network console that serves invented data, so the API poller can be run for screenshots.

Only the endpoints the poller reads exist. Counters grow with time and rates drift, so graphs have a shape.
usage: python console.py [PORT]
"""
import json
import math
import random
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from synthetic import CLIENT_NAMES, COUNTRIES, DEVICES, NETWORKS, SSIDS, WANS, WIRED_NAMES, mac

START = time.time()
AP_MACS = {name: mac(0x10 + i) for i, name in enumerate(DEVICES["aps"])}


def wobble(seed, period=600.0, amount=0.5):
    """A number around 1 that drifts smoothly with time."""
    return 1 + amount * math.sin(time.time() / period * 2 * math.pi + seed)


def grown(rate, seed, base=0):
    """A byte counter that has been growing at about rate bytes a second since the console started."""
    return int(base + rate * (time.time() - START) * 1.0 + rate * 50 * math.sin(time.time() / 900 + seed))


def networks():
    out = [{"_id": "net-%d" % vlan, "name": name, "purpose": "corporate", "vlan": vlan, "ip_subnet": "10.%d.0.1/16" % sub}
           for name, vlan, sub, _ in NETWORKS]
    for name, group, _, mode, weight, priority, _ in WANS:
        out.append({"_id": "wan-" + group, "name": name, "purpose": "wan", "wan_networkgroup": group, "wan_type": "dhcp",
                    "wan_load_balance_type": mode, "wan_load_balance_weight": weight, "wan_failover_priority": priority})
    return out


def health():
    return [{"subsystem": "wan", "status": "ok", "num_adopted": 1, "num_disconnected": 0, "num_pending": 0},
            {"subsystem": "lan", "status": "ok", "num_adopted": 3, "num_disconnected": 0, "num_pending": 0},
            {"subsystem": "wlan", "status": "ok", "num_adopted": 4, "num_disconnected": 0, "num_pending": 0},
            {"subsystem": "vpn", "status": "unknown"},
            {"subsystem": "www", "status": "ok", "latency": 7 + int(3 * wobble(1)), "drops": 0, "uptime": int(time.time() - START) + 172800}]


def wan_port(index, name, group, ifname, mode, weight, priority, speed):
    heavy = {0: 4.0e6, 1: 3.6e6, 2: 1.5e4}[index]  # the first two share the load, the backup is idle
    rate = heavy * wobble(index)
    return {"up": True, "ifname": ifname, "name": ifname, "type": "ethernet" if index < 2 else "wireless_5g", "speed": speed,
            "latency": [6, 9, 38][index] + int(2 * wobble(index + 5)), "availability": [100, 99.9, 99][index],
            "rx_bytes": grown(rate, index), "tx_bytes": grown(rate * 0.25, index + 1),
            "rx_packets": grown(rate / 900, index), "tx_packets": grown(rate / 3000, index),
            "rx_errors": index, "tx_errors": 0, "rx_dropped": index * 2, "tx_dropped": 0,
            "rx_bytes-r": int(rate), "tx_bytes-r": int(rate * 0.25)}


def ports(count, poe, seed, uplinks=2):
    out = []
    rng = random.Random(seed)
    for number in range(1, count + 1):
        up = rng.random() < 0.7 or number > count - uplinks
        fast = number > count - uplinks
        rate = rng.choice([2e3, 8e3, 5e4, 3e5, 1.2e6]) * wobble(number) if up else 0
        port = {"port_idx": number, "name": "Port %d" % number if not fast else "Uplink %d" % (number - count + uplinks), "up": up,
                "speed": (10000 if fast else rng.choice([1000, 1000, 1000, 100, 2500])) if up else 0,
                "link_down_count": rng.choice([0, 0, 0, 1, 2, 5]), "poe_enable": bool(poe and not fast and rng.random() < 0.55),
                "rx_bytes": grown(rate, number), "tx_bytes": grown(rate * 1.3, number + 2), "rx_packets": grown(rate / 800, number),
                "tx_packets": grown(rate / 800, number + 1), "rx_errors": rng.choice([0, 0, 0, 3]), "tx_errors": 0,
                "rx_dropped": rng.choice([0, 0, 4, 12]), "tx_dropped": rng.choice([0, 0, 0, 2]),
                "rx_bytes-r": int(rate), "tx_bytes-r": int(rate * 1.3)}
        if port["poe_enable"] and up:
            port.update(poe_power="%.2f" % (rng.choice([2.5, 4.1, 6.8, 9.5, 12.9]) * wobble(number, amount=0.1)), poe_voltage="53.4", poe_current="120")
        out.append(port)
    return out


def radios(seed):
    rng = random.Random(seed)
    out = []
    for radio, channel, width, power in (("ng", rng.choice([1, 6, 11]), 20, 17), ("na", rng.choice([36, 44, 149, 157]), 80, 23), ("6e", 37, 160, 18)):
        busy = {"ng": 38, "na": 18, "6e": 6}[radio] * wobble(seed + len(radio), amount=0.3)
        out.append({"radio": radio, "channel": channel, "bw": width, "tx_power": power, "cu_total": int(busy), "cu_self_rx": int(busy * 0.4),
                    "cu_self_tx": int(busy * 0.3), "cu_interf": int(busy * (0.4 if radio == "ng" else 0.15)),
                    "satisfaction": rng.choice([92, 95, 98, 100]), "tx_retries_pct": {"ng": 9.0, "na": 4.0, "6e": 2.0}[radio] * wobble(seed),
                    "num_sta": rng.randint(2, 6) if radio != "6e" else rng.randint(0, 2)})
    return out


def vaps(seed):
    out = []
    rng = random.Random(seed)
    for essid, _ in SSIDS:
        for radio in ("ng", "na"):
            rate = rng.choice([1e4, 4e4, 2e5]) * wobble(seed)
            out.append({"essid": essid, "radio": radio, "num_sta": rng.randint(0, 3), "avg_client_signal": -rng.randint(48, 72),
                        "satisfaction": rng.choice([90, 96, 100]), "rx_bytes": grown(rate, seed), "tx_bytes": grown(rate * 2, seed),
                        "rx_errors": rng.choice([0, 0, 2]), "tx_errors": rng.choice([0, 1])})
    return out


def devices():
    gateway = {"name": DEVICES["gateway"], "type": "udm", "model": "UDMPRO", "mac": mac(1), "ip": "10.0.0.1", "version": "5.0.12",
               "state": 1, "uptime": int(time.time() - START) + 3456000, "upgradable": False, "num_sta": 54, "satisfaction": 99,
               "system-stats": {"cpu": "%.1f" % (14 * wobble(2)), "mem": "52.4", "uptime": "3456000"},
               "sys_stats": {"loadavg_1": "%.2f" % (0.6 * wobble(3)), "loadavg_5": "0.55", "loadavg_15": "0.48", "mem_total": 4_000_000_000, "mem_used": 2_100_000_000},
               "temperatures": [{"name": "CPU", "type": "cpu", "value": 63}, {"name": "Board", "type": "board", "value": 54}],
               "fan_level": 41, "overheating": False}
    for index, wan in enumerate(WANS):
        gateway["wan%d" % (index + 1)] = wan_port(index, *wan)
    # the console keeps only the latest speed test: one per connection in turn, the first on a VLAN of its port as with a provider
    # that tags its traffic, and the last with a failed upload
    step = min(int((time.time() - START) // 90), 2)
    interface, down, up, latency = [("eth9.100", 912.4, 884.1, 7), ("eth8", 861.0, 921.7, 9), ("gre1", 46.2, 0.0, 41)][step]
    gateway["speedtest-status"] = {"rundate": int(START) + step * 90, "interface_name": interface, "xput_download": down, "xput_upload": up, "latency": latency}
    gateway["network_table"] = [{"name": name, "vlan": vlan, "num_sta": [5, 21, 9, 15, 4][i], "active_dhcp_lease_count": [4, 18, 7, 13, 3][i],
                                 "rx_bytes": grown(2e5 * (5 - i), i), "tx_bytes": grown(4e5 * (5 - i), i + 1),
                                 "rx_packets": grown(300 * (5 - i), i), "tx_packets": grown(500 * (5 - i), i), "rx_bytes-r": int(2e5 * (5 - i)),
                                 "tx_bytes-r": int(4e5 * (5 - i))} for i, (name, vlan, _, _) in enumerate(NETWORKS)]
    out = [gateway]
    for index, name in enumerate(DEVICES["switches"]):
        count = 26 if index == 0 else 10
        out.append({"name": name, "type": "usw", "model": "USW48PRO" if index == 0 else "USWLITE8POE", "mac": mac(5 + index), "ip": "10.0.0.%d" % (5 + index),
                    "version": "7.1.26", "state": 1, "uptime": 2_000_000 + index * 99999, "upgradable": False, "num_sta": 14 if index == 0 else 4,
                    "satisfaction": 100, "system-stats": {"cpu": "%.1f" % (9 * wobble(index)), "mem": "41.0"},
                    "sys_stats": {"loadavg_1": "0.21", "loadavg_5": "0.2", "loadavg_15": "0.18", "mem_total": 1_000_000_000, "mem_used": 400_000_000},
                    "general_temperature": 49 + index * 3, "fan_level": 35 + index * 24, "overheating": False, "total_max_power": 400 if index == 0 else 52,
                    "port_table": ports(count, True, 40 + index)})
    for index, name in enumerate(DEVICES["aps"]):
        out.append({"name": name, "type": "uap", "model": "U7PROMAX", "mac": AP_MACS[name], "ip": "10.0.0.%d" % (20 + index), "version": "8.2.9",
                    "state": 1, "uptime": 900_000 + index * 77777, "upgradable": index == 2, "num_sta": 9 + index * 3, "satisfaction": [97, 99, 94, 98][index],
                    "system-stats": {"cpu": "%.1f" % (11 * wobble(index + 3)), "mem": "47.5"}, "general_temperature": 52 + index,
                    "sys_stats": {"loadavg_1": "0.3", "loadavg_5": "0.25", "loadavg_15": "0.2", "mem_total": 1_000_000_000, "mem_used": 470_000_000},
                    "radio_table_stats": radios(index + 1), "vap_table": vaps(index + 1)})
    return out


def clients():
    rng = random.Random(7)
    out = []
    ap_names = list(AP_MACS)
    for index, name in enumerate(CLIENT_NAMES):
        guest = name.startswith("Guest")
        ssid, network = SSIDS[2] if guest else (SSIDS[1] if rng.random() < 0.4 else SSIDS[0])
        radio = "ng" if network == "IoT" else rng.choice(["na", "na", "6e", "ng"])
        rate = rng.choice([200, 2e3, 2e4, 2e5, 1.5e6]) * wobble(index)
        out.append({"name": name, "hostname": name.lower().replace(" ", "-"), "mac": mac(0x40 + index), "network": network, "is_wired": False, "is_guest": guest,
                    "essid": ssid, "ap_mac": AP_MACS[rng.choice(ap_names)], "radio": radio,
                    "signal": -rng.randint(45, 80) if radio != "6e" else -rng.randint(50, 66), "noise": -96, "satisfaction": rng.choice([55, 78, 92, 96, 100, 100]),
                    "wifi_tx_retries_percentage": round(rng.choice([1.0, 3.0, 6.0, 14.0, 24.0]), 1),
                    "rx_rate": {"ng": 144000, "na": 866000, "6e": 1201000}[radio], "tx_rate": {"ng": 130000, "na": 780000, "6e": 1080000}[radio],
                    "uptime": rng.randint(300, 1_500_000), "rx_bytes": grown(rate, index, 5_000_000), "tx_bytes": grown(rate * 0.3, index, 1_000_000),
                    "rx_bytes-r": int(rate), "tx_bytes-r": int(rate * 0.3)})
    for index, name in enumerate(WIRED_NAMES):
        rate = rng.choice([5e3, 6e4, 4e5, 3e6]) * wobble(index + 50)
        out.append({"name": name, "mac": mac(0x80 + index), "network": rng.choice(["Management", "Servers", "Home"]), "is_wired": True, "is_guest": False,
                    "uptime": rng.randint(86400, 3_000_000), "rx_bytes": grown(rate, index, 90_000_000), "tx_bytes": grown(rate * 0.6, index, 50_000_000),
                    "rx_bytes-r": int(rate), "tx_bytes-r": int(rate * 0.6)})
    return out


def neighbours():
    rng = random.Random(11)
    out = []
    for channel, count in ((1, 50), (6, 88), (11, 52), (2, 18), (3, 24), (4, 6), (7, 5), (9, 4)):
        out += [{"band": "ng", "channel": channel, "signal": -rng.randint(48 if channel in (6, 1) else 60, 93)} for _ in range(count)]
    for channel, count in ((36, 14), (40, 30), (44, 12), (48, 8), (52, 6), (149, 33), (153, 10), (157, 9), (161, 7), (165, 3)):
        out += [{"band": "na", "channel": channel, "signal": -rng.randint(55, 92)} for _ in range(count)]
    out += [{"band": "6e", "channel": 37, "signal": -81}, {"band": "6e", "channel": 69, "signal": -88}]
    return out


APPS = [  # category id, category, application id, name, share of the traffic
    (1, "Streaming", 1, "Netflix", 14), (1, "Streaming", 2, "YouTube", 12), (1, "Streaming", 3, "Disney+", 3), (1, "Streaming", 4, "Spotify", 2),
    (2, "Web", 1, "SSL/TLS", 320), (2, "Web", 2, "HTTP", 6), (3, "Cloud", 1, "iCloud", 9), (3, "Cloud", 2, "Dropbox", 4), (3, "Cloud", 3, "Google Services", 11),
    (4, "Software Updates", 1, "Apple Software Updates", 7), (4, "Software Updates", 2, "Windows Update", 5), (5, "Gaming", 1, "Steam", 8),
    (5, "Gaming", 2, "Xbox Live", 3), (6, "Business", 1, "Microsoft 365", 6), (6, "Business", 2, "Zoom", 5), (6, "Business", 3, "Slack", 1.5),
    (7, "Developer", 1, "GitHub", 4), (7, "Developer", 2, "Docker Hub", 3), (8, "Social", 1, "Instagram", 4), (8, "Social", 2, "TikTok", 3),
]


def statistics():
    total = 3.5e11
    shares = sum(a[4] for a in APPS)
    now = int(time.time() * 1000)
    countries = {c[0]: int(40000 * w) for c, w in zip(COUNTRIES, [60, 6, 4, 9, 8, 1, 2, 5, 3, 3, 3, 1, 1, 1, 1, 1, 2, 2, 1, 1])}
    return {"timestamp_from": now - 86400000, "timestamp_to": now,
            "top_all_traffic_by_application": [{"application_id": a[2], "category_id": a[0], "bytes": int(total * a[4] / shares)} for a in APPS],
            "all_count_by_region": countries,
            "allowed_count_by_risk": {"low": 4_200_000, "medium": 61_000, "high": 1800},
            "blocked_count_by_risk": {"low": 22_000, "medium": 9_400, "high": 3_100},
            "blocked_count_by_region": {c[0]: c[9] * 410 for c in COUNTRIES},
            "top_blocked_count_by_policy": [{"policy_name": "Block All Traffic", "policy_type": "FIREWALL", "count": 31000},
                                            {"policy_name": "Block Guest to Internal", "policy_type": "FIREWALL", "count": 4200},
                                            {"policy_name": "Intrusion Prevention", "policy_type": "IPS", "count": 2800},
                                            {"policy_name": "Block IoT to Servers", "policy_type": "FIREWALL", "count": 900}],
            "top_all_count_by_client": [{"client_name": n, "client_mac": mac(0x40 + i), "count": int(900000 / (i + 1.4))} for i, n in enumerate(CLIENT_NAMES[:12])]}


def catalog(kind):
    if kind == "categories":
        return [{"id": a[0], "name": a[1]} for a in {a[0]: a for a in APPS}.values()]
    return [{"id": a[0] * 65536 + a[2], "name": a[3]} for a in APPS]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body):
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        url = urlparse(self.path)
        path, query = url.path, parse_qs(url.query)
        classic = {"stat/health": health, "stat/device": devices, "stat/sta": clients, "stat/rogueap": neighbours, "rest/networkconf": networks}
        for endpoint, make in classic.items():
            if path.endswith("/api/s/default/" + endpoint):
                return self.reply({"meta": {"rc": "ok"}, "data": make()})
        if path.endswith("/traffic-flow-latest-statistics"):
            return self.reply(statistics())
        for kind in ("categories", "applications"):
            if path.endswith("/dpi/" + kind):
                items, offset, limit = catalog(kind), int(query.get("offset", [0])[0]), int(query.get("limit", [200])[0])
                return self.reply({"data": items[offset:offset + limit], "totalCount": len(items), "offset": offset, "limit": limit})
        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 8080), Handler).serve_forever()
