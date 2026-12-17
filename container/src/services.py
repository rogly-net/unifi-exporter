"""Usual names of well-known ports."""

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 67: "dhcp", 68: "dhcp",
    80: "http", 110: "pop3", 123: "ntp", 137: "netbios", 138: "netbios", 139: "netbios", 143: "imap",
    161: "snmp", 162: "snmp-trap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 500: "ipsec",
    514: "syslog", 587: "submission", 636: "ldaps", 853: "dns-over-tls", 993: "imaps", 995: "pop3s",
    1194: "openvpn", 1433: "mssql", 1701: "l2tp", 1723: "pptp", 1883: "mqtt", 1900: "ssdp",
    3306: "mysql", 3389: "rdp", 3478: "stun", 4500: "ipsec-nat-t", 5060: "sip", 5353: "mdns",
    5432: "postgres", 5514: "syslog-alt", 5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    8883: "mqtts", 9100: "jetdirect", 51820: "wireguard",
}


def name(port: str):
    try:
        return SERVICES.get(int(port))
    except (TypeError, ValueError):
        return None
