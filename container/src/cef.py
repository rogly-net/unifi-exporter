import src.core as core
import re

# Optional <PRI>, syslog time, ISO time and host name ahead of the CEF header. Each may be absent.
ENVELOPE = re.compile(r"^(?:<\d+>\s*)?"
                      r"(?:([A-Z][a-z]{2} [ \d]?\d \d{2}:\d{2}:\d{2})\s+)?"
                      r"(?:(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\s+)?"
                      r"(.*?)\s*CEF:(\d+\|.*)$", re.S)
UNESCAPED_PIPE = re.compile(r"(?<!\\)\|")
KEY = re.compile(r"(?:^|\s)([A-Za-z]\w*)=")
WORD = re.compile(r"WiFi|\d+GHz|[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
ESCAPE = re.compile(r"\\([\\=|nr])")

# Keys without the UNIFI prefix, named like the fields in flow logs where they match.
STANDARD_KEYS = {
    "msg": "message",
    "src": "source_ip",
    "dst": "destination_ip",
    "spt": "source_port",
    "dpt": "destination_port",
    "proto": "protocol",
    "act": "action",
    "cnt": "count",
    "suser": "source_user",
    "severity": "event_severity",  # "severity" is the CEF header's
    "timestamp": "event_timestamp",
}


def field_name(key: str) -> str:
    """UNIFIlastConnectedToWiFiRssi -> last_connected_to_wifi_rssi."""
    if key in STANDARD_KEYS:
        return STANDARD_KEYS[key]
    return "_".join(WORD.findall(key.removeprefix("UNIFI"))).lower()


UNITS = {"B": 1, "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4}
DURATION = re.compile(r"(\d+)\s*([dhms])")
SECONDS = {"d": 86400, "h": 3600, "m": 60, "s": 1}


def numbers(record: dict):
    """Adds sizes in bytes and durations in seconds, next to the text UniFi sends ("4.46 KB", "6m 22s")."""
    for key in ("usage_up", "usage_down"):
        match = re.fullmatch(r"([\d.]+)\s*([KMGT]?B)", record.get(key, ""))
        if match:
            record[f"{key}_bytes"] = round(float(match.group(1)) * UNITS[match.group(2)])
    parts = DURATION.findall(record.get("duration", ""))
    if parts:
        record["duration_seconds"] = sum(int(count) * SECONDS[unit] for count, unit in parts)


def unescape(value: str) -> str:
    return ESCAPE.sub(lambda m: {"n": "\n", "r": "\r"}.get(m.group(1), m.group(1)), value)


def extension(text: str) -> list:
    """
    (key, value) pairs. Values may contain spaces, so a value runs up to the next key.
    Message text is free-form: once msg has started, only a UNIFI key ends it.
    """
    keys = []
    in_message = False
    for match in KEY.finditer(text):
        if in_message and not match.group(1).startswith("UNIFI"):
            continue
        in_message = match.group(1) == "msg"
        keys.append(match)
    ends = [match.start() for match in keys[1:]] + [len(text)]
    return [(match.group(1), unescape(text[match.end():end].rstrip())) for match, end in zip(keys, ends)]


class Cef:
    """
    Parses Common Event Format messages from UniFi:
    CEF:Version|Device Vendor|Device Product|Device Version|Device Event Class ID|Name|Severity|[Extension]
    """

    def __init__(self):
        self.core = core.Core()
        self.map = core.Map()
        self.loki = core.LokiExporter()

    def fields(self, header: str) -> tuple:
        """(record, labels) for everything after "CEF:", or None if the header is incomplete."""
        parts = UNESCAPED_PIPE.split(header, maxsplit=7)
        if len(parts) == 7:
            parts.insert(5, "missing")  # some events have no name
        if len(parts) != 8:
            return None

        record, labels = {}, {}
        for index, value in enumerate(parts[:7]):
            labels[self.map.cef(index)] = unescape(value)
        labels["level"] = self.map.severity("cef", labels["severity"])

        label_fields = core.load_list("config/cef_label_fields.list")
        # UNIFI keys first, so that a plain key with the same name cannot replace one.
        pairs = sorted(extension(parts[7]), key=lambda pair: not pair[0].startswith("UNIFI"))
        for key, value in pairs:
            name = field_name(key)
            if not key.startswith("UNIFI") and (name in record or name in labels):
                name = f"event_{name}"
            if name in label_fields:
                labels[name] = value
            else:
                record[name] = value
        numbers(record)
        return record, labels

    def parse(self, message: str, cached_ip: str) -> tuple:
        """
        Parses one CEF message and queues it for Loki.

        Returns (cached_ip, success).
        """
        envelope = ENVELOPE.match(message)
        parsed = self.fields(envelope.group(4)) if envelope else None
        if parsed is None:
            self.core.logger("error", "cef", "parse", f"Invalid CEF message: {message}")
            return cached_ip, False

        record, labels = parsed
        syslog_time, iso_time, host = envelope.group(1, 2, 3)
        labels["type"] = "cef"
        labels["hostname"] = re.sub(r"\s", "-", host or labels.get("host") or "unknown")
        return self.loki.export(record, labels, iso_time or syslog_time, cached_ip)
