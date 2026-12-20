"""Sends invented syslog lines to the exporter, in the formats a UniFi gateway, switches and access points use.

usage: python syslog_traffic.py HOST PORT [LINES_PER_SECOND]
"""
import json
import random
import socket
import sys
import time

from synthetic import (CLIENT_NAMES, COUNTRIES, DEVICES, DESTINATION_WEIGHTS, NETWORKS, RULES, SOURCE_WEIGHTS, SSIDS, WANS, WIRED_NAMES,
                       mac, private_address, public_address)

rng = random.Random()
GATEWAY = "Gateway"
WAN_PORTS = [w[2] for w in WANS[:2]]
SERVICES = [(443, 70), (80, 10), (53, 8), (22, 3), (3389, 2), (8080, 2), (25, 1), (23, 2), (445, 1), (5060, 1)]
BRIDGES = {"Home": "br10", "Servers": "br20", "IoT": "br30", "Guest": "br40", "Management": "br0"}
ZONES = {"Home": "LAN", "Servers": "LAN", "IoT": "LAN", "Management": "LAN", "Guest": "GUEST"}


def stamp():
    return time.strftime("%b %d %H:%M:%S")


def flow(zones, action, source, destination, inbound=None, outbound=None, protocol="TCP", port=443, rule="Allow All Traffic", sport=None):
    inside = "IN=%s OUT=%s" % (inbound or "", outbound or "")
    base = '<13>%s %s %s [%s-%s-2147483647] DESCR="[%s]%s" %s MAC=00:00:5e:00:53:01:00:00:5e:00:53:02:08:00 SRC=%s DST=%s LEN=%d TOS=00 PREC=0x00 TTL=%d ID=%d DF PROTO=%s SPT=%d DPT=%d' % (
        stamp(), GATEWAY, GATEWAY, zones, "A" if action == "permit" else "D", zones, rule, inside, source, destination, rng.randint(52, 1400),
        rng.randint(40, 120), rng.randint(1, 65000), protocol, sport or rng.randint(1024, 65000), port)
    return base + (" SEQ=1001 ACK=2002 WINDOW=501 SYN URGP=0" if protocol == "TCP" else "") + " MARK=0x21960000"


def outbound_flow():
    network = rng.choices(NETWORKS, [1, 6, 4, 6, 2])[0][0]
    destination, _ = public_address(rng, DESTINATION_WEIGHTS)
    port = rng.choices([p for p, _ in SERVICES], [w for _, w in SERVICES])[0]
    zone = ZONES[network]
    return flow("%s_WAN" % zone, "permit", private_address(rng, [n[2] for n in NETWORKS if n[0] == network][0]), destination,
                BRIDGES[network], rng.choice(WAN_PORTS), "UDP" if port in (53, 5060) else "TCP", port)


def internal_flow():
    source, target = rng.sample(["Home", "Servers", "IoT", "Management"], 2)
    deny = rng.random() < 0.18
    zone_a, zone_b = ZONES[source], ZONES[target]
    return flow("%s_%s" % (zone_a, zone_b if zone_a != zone_b else "LOCAL"), "deny" if deny else "permit",
                private_address(rng, [n[2] for n in NETWORKS if n[0] == source][0]), private_address(rng, [n[2] for n in NETWORKS if n[0] == target][0]),
                BRIDGES[source], BRIDGES[target], rng.choice(["TCP", "UDP"]), rng.choice([443, 53, 5353, 1883, 8123, 445]),
                "Block All Traffic" if deny else "Allow All Traffic")


def blocked_inbound():
    source, _ = public_address(rng, SOURCE_WEIGHTS, few=True)
    port = rng.choices([p for p, _ in SERVICES], [4, 1, 0, 12, 10, 3, 4, 8, 6, 3])[0]
    return flow(rng.choice(["WAN_LOCAL", "WAN_LOCAL", "WAN_LAN"]), "deny", source, private_address(rng, 10), rng.choice(WAN_PORTS), None, "TCP", port,
                "Block All Traffic")


def allowed_inbound():
    source, _ = public_address(rng, SOURCE_WEIGHTS, few=True)
    return flow("WAN_LAN", "permit", source, private_address(rng, 20), rng.choice(WAN_PORTS), "br20", "TCP", rng.choice([443, 8080]), "Allow Port Forward")


def port_forward():
    source, _ = public_address(rng, SOURCE_WEIGHTS, few=True)
    index = rng.choices(range(len(RULES)), [8, 3, 2, 3])[0]
    port = [443, 27015, 3389, 2222][index]
    return '<13>%s %s [PREROUTING-DNAT-%d] DESCR="PortForward DNAT [%s]" IN=%s OUT= MAC=00:00:5e:00:53:01:00:00:5e:00:53:02:08:00 SRC=%s DST=10.20.0.20 LEN=60 TOS=00 PREC=0x00 TTL=47 ID=%d DF PROTO=TCP SPT=%d DPT=%d SEQ=3180768850 ACK=0 WINDOW=64800 SYN URGP=0 MARK=0x21960000' % (
        stamp(), GATEWAY, index + 1, RULES[index], rng.choice(WAN_PORTS), source, rng.randint(1, 65000), rng.randint(1024, 65000), port)


def cef(number, name, severity, fields, host=GATEWAY, version="11.2.51"):
    body = " ".join("%s=%s" % pair for pair in fields)
    return "%s %s CEF:0|Ubiquiti|UniFi Network|%s|%d|%s|%d|%s" % (stamp(), host, version, number, name, severity, body)


def client_event():
    name = rng.choice(CLIENT_NAMES)
    ap, other = rng.sample(DEVICES["aps"], 2)
    ssid = rng.choice(SSIDS)[0]
    band, channel = rng.choice([("na", 149), ("na", 44), ("ng", 6), ("ng", 11), ("6e", 37)])
    rssi = -rng.randint(48, 78)
    kind = rng.choices(["connect", "disconnect", "roam", "wired", "wired_off"], [34, 30, 12, 8, 6])[0]
    common = [("UNIFIcategory", "Client Devices"), ("UNIFIclientAlias", name), ("UNIFIclientMac", mac(0x40 + CLIENT_NAMES.index(name)))]
    if kind == "connect":
        return cef(400, "WiFi Client Connected", 1, common + [("UNIFIconnectedToDeviceName", ap), ("UNIFIwifiName", ssid.replace(" ", "\\ ") if False else ssid),
                                                              ("UNIFIwifiBand", band), ("UNIFIwifiChannel", channel), ("UNIFIwifiRssi", rssi),
                                                              ("msg", "%s connected to %s." % (name, ap))])
    if kind == "disconnect":
        return cef(401, "WiFi Client Disconnected", 2, common + [("UNIFIlastConnectedToDeviceName", ap), ("UNIFIwifiName", ssid), ("UNIFIwifiBand", band),
                                                                 ("UNIFIwifiChannel", channel), ("UNIFIduration", "%dm %ds" % (rng.randint(1, 90), rng.randint(0, 59))),
                                                                 ("msg", "%s disconnected from %s." % (name, ap))])
    if kind == "roam":
        return cef(402, "WiFi Client Roamed", 1, common + [("UNIFIconnectedToDeviceName", other), ("UNIFIlastConnectedToDeviceName", ap), ("UNIFIwifiBand", band),
                                                           ("UNIFIwifiChannel", channel), ("UNIFIWiFiRssi", rssi), ("msg", "%s roamed from %s to %s." % (name, ap, other))])
    wired = rng.choice(WIRED_NAMES)
    port = rng.randint(1, 24)
    if kind == "wired":
        return cef(403, "Wired Client Connected", 1, [("UNIFIcategory", "Client Devices"), ("UNIFIhost", GATEWAY), ("UNIFIconnectedToDeviceName", "Core Switch"),
                                                      ("UNIFIconnectedToDevicePort", port), ("UNIFIclientAlias", wired), ("UNIFIlinkSpeed", "1 GbE"),
                                                      ("msg", "%s connected to Core Switch on port %d." % (wired, port))])
    return cef(404, "Wired Client Disconnected", 1, [("UNIFIcategory", "Client Devices"), ("UNIFIhost", GATEWAY), ("UNIFIlastConnectedToDeviceName", "Core Switch"),
                                                      ("UNIFIclientAlias", wired), ("msg", "%s disconnected from Core Switch on port %d." % (wired, port))])


def other_event():
    kind = rng.choices(["threat", "config", "admin", "internet", "channel", "update", "console"], [38, 8, 14, 2, 6, 3, 10])[0]
    source, _ = public_address(rng, SOURCE_WEIGHTS, few=True)
    if kind == "threat":
        signature = rng.choice(["ET SCAN Nmap Scripting Engine", "ET POLICY Suspicious inbound to MSSQL", "GPL SNMP public access udp", "ET DROP Dshield Block Listed Source"])
        return cef(201, "Threat Detected and Blocked", 7, [("proto", "TCP"), ("src", source), ("spt", rng.randint(1024, 65000)), ("dst", "10.10.0.5"), ("dpt", 443),
                                                          ("act", "blocked"), ("UNIFIcategory", "Security"), ("UNIFIrisk", rng.choice(["high", "medium"])),
                                                          ("UNIFIipsSignature", signature), ("msg", "A network intrusion attempt has been blocked.")], version="9.4.19")
    if kind == "config":
        admin = rng.choice(["Admin One", "Admin Two"])
        area, entry = rng.choice([("Networks", "Guest"), ("Firewall", "Allow Port Forward"), ("WiFi", "Example Home"), ("Devices", "Living Room AP")])
        return cef(546, "Config Modified", 5, [("UNIFIcategory", "Audit"), ("UNIFIadmin", admin), ("UNIFIaccessMethod", "web"), ("UNIFIsettingsSection", area),
                                              ("UNIFIsettingsEntry", entry), ("UNIFIsettingsChanges", "enabled: false -> true"), ("cnt", 1), ("src", "10.10.0.30"),
                                              ("msg", "%s changed the %s setting." % (admin, entry))])
    if kind == "admin":
        admin = rng.choice(["Admin One", "Admin Two"])
        return cef(544, "Admin Accessed UniFi Network", 1, [("UNIFIcategory", "System"), ("UNIFIsubCategory", "Admin"), ("UNIFIhost", GATEWAY),
                                                            ("UNIFIaccessMethod", rng.choice(["web", "app"])), ("UNIFIadmin", admin), ("src", "10.10.0.30"),
                                                            ("msg", "%s accessed UniFi Network." % admin)])
    if kind == "console":
        return cef(1000, "Admin Accessed UniFi OS", 1, [("UNIFIhost", GATEWAY), ("UNIFIadmin", "Admin One"), ("UNIFIaccessMethod", "web"), ("msg", "Admin One accessed UniFi OS.")],
                   version="6.1.11")
    if kind == "internet":
        return cef(600, rng.choice(["Temporary Internet Disconnection", "Internet Down"]), 3, [("UNIFIcategory", "Internet and WAN"), ("msg", "The internet connection dropped briefly.")])
    if kind == "channel":
        ap = rng.choice(DEVICES["aps"])
        return cef(610, "AP Channel Change", 1, [("UNIFIcategory", "UniFi Devices"), ("UNIFIconnectedToDeviceName", ap), ("msg", "%s changed channel." % ap)])
    return cef(620, "Device Updated", 1, [("UNIFIcategory", "Software Updates"), ("msg", "A device was updated.")])


def dhcp():
    kind = rng.choices(["DHCPREQUEST", "DHCPACK", "DHCPDISCOVER", "DHCPOFFER"], [30, 30, 4, 4])[0]
    index = rng.randrange(len(CLIENT_NAMES))
    network = rng.choice(["Home", "IoT", "Servers"])
    sub = [n[2] for n in NETWORKS if n[0] == network][0]
    address = private_address(rng, sub)
    name = CLIENT_NAMES[index].lower().replace(" ", "-")
    tail = {"DHCPREQUEST": "%s %s" % (address, mac(0x40 + index)), "DHCPACK": "%s %s %s" % (address, mac(0x40 + index), name),
            "DHCPDISCOVER": mac(0x40 + index), "DHCPOFFER": "%s %s" % (address, mac(0x40 + index))}[kind]
    return "<30>%s %s %s dnsmasq-dhcp[200]: %s(%s) %s" % (stamp(), GATEWAY, GATEWAY, kind, BRIDGES[network], tail)


def dns_filter():
    kind, category = rng.choice([("dnsAdBlock", "ADVERTISEMENT"), ("dnsAdBlock", "ADVERTISEMENT"), ("dnsAdBlock", "TRACKER"), ("dnsMalwareBlock", "MALWARE"),
                                 ("dnsAdBlock", "ADULT")])
    domain = rng.choice(["ads.example.com", "tracker.example.net", "telemetry.example.org", "metrics.sample.io", "pixel.demo.co", "cdn-ads.example.com", "malware.example.xyz"])
    index = rng.randrange(len(CLIENT_NAMES))
    body = {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "unix_milli_timestamp": int(time.time() * 1000), "type": kind, "category": category, "domain": domain,
            "ip": private_address(rng), "mac": mac(0x40 + index), "src_ip": private_address(rng), "src_port": rng.randint(1024, 65000), "dst_ip": "10.10.0.1", "dst_port": 53,
            "protocol": "udp"}
    return "<30>%s %s %s coredns[100]: %s" % (stamp(), GATEWAY, GATEWAY, json.dumps(body))


def device_log():
    host = rng.choice(DEVICES["switches"] + DEVICES["aps"] + [GATEWAY]).replace(" ", "-")
    service, text, severity = rng.choices([
        ("mcad", "mcad[549]: link up", 6), ("mcad", "mcad[549]: link down", 5), ("hostapd", "hostapd[8009]: wifi0ap0: STA %s WPA: group key handshake completed" % mac(0x40 + rng.randrange(30)), 6),
        ("hostapd", "hostapd[8009]: wifi1ap2: STA %s IEEE 802.11: disassociated" % mac(0x40 + rng.randrange(30)), 4),
        ("kernel", "kernel: [ 1234.5] ath11k: low signal on station %s" % mac(0x40 + rng.randrange(30)), 4), ("dropbear", "dropbear[300]: Bad password attempt for 'root' from 10.0.0.250", 3),
        ("switchdrvr", "switchdrvr[700]: port %d error counter exceeded" % rng.randint(1, 24), 3), ("ubios-udapi-server", "ubios-udapi-server[400]: wan failover check ok", 6),
        ("mcad", "mcad[549]: could not reach controller, retrying", 2)], [30, 8, 24, 10, 8, 3, 3, 12, 2])[0]
    return "<%d>%s %s %s,USW-8.0.8+17876: %s: %s" % (3 * 8 + severity if service in ("mcad", "dropbear", "switchdrvr", "ubios-udapi-server") else 8 + severity, stamp(), host,
                                                    mac(0x30 + rng.randrange(8)).replace(":", ""), service, text)


GENERATORS = [(outbound_flow, 40), (internal_flow, 12), (blocked_inbound, 14), (allowed_inbound, 1), (port_forward, 3), (client_event, 5), (other_event, 2), (dhcp, 7),
              (dns_filter, 4), (device_log, 7)]


def lines():
    while True:
        yield rng.choices([g for g, _ in GENERATORS], [w for _, w in GENERATORS])[0]()


if __name__ == "__main__":
    host, port = sys.argv[1], int(sys.argv[2])
    rate = float(sys.argv[3]) if len(sys.argv) > 3 else 60
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    address = (socket.gethostbyname(host), port)
    sent, started = 0, time.time()
    for line in lines():
        sock.sendto(line.encode(), address)
        sent += 1
        wait = started + sent / rate - time.time()
        if wait > 0:
            time.sleep(wait)
        if sent % 2000 == 0:
            print("sent", sent, flush=True)
