"""Prometheus metrics about the exporter itself."""
import os
import time

from prometheus_client import Counter, Gauge, Histogram, start_http_server

TYPES = ("firewall", "syslog", "cef", "unknown")

MESSAGES = Counter("unifi_exporter_messages", "Messages handled, by type and parse result", ["type", "result"])
DROPPED = Counter("unifi_exporter_dropped_messages", "Messages discarded because the queue was full")
IGNORED = Counter("unifi_exporter_ignored_messages", "Messages parsed but deliberately not sent, by reason", ["reason"])
RECORDS = Counter("unifi_exporter_loki_records", "Records pushed to Loki, by result", ["result"])
RETRIES = Counter("unifi_exporter_loki_retries", "Pushes to Loki that were tried again")
PUSH_SECONDS = Histogram("unifi_exporter_loki_push_duration_seconds", "Time taken by one push request to Loki")
DELAY_SECONDS = Histogram("unifi_exporter_delivery_delay_seconds",
                          "Time from receiving the oldest message of a push until Loki accepted it",
                          buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300))
QUEUE = Gauge("unifi_exporter_queue_messages", "Messages waiting to be sent")
LAST_MESSAGE = Gauge("unifi_exporter_last_message_timestamp_seconds", "When a message was last received")
LAST_MESSAGE_AGE = Gauge("unifi_exporter_last_message_age_seconds",
                         "Seconds between the last message received and this scrape, NaN before the first one")
GEOIP_DATABASE = Gauge("unifi_exporter_geoip_database_timestamp_seconds",
                       "Date of the GeoIP database, or 0 without one")

FLOWS = Counter("unifi_exporter_flows", "Firewall flow logs, by direction, action, zones and protocol",
                ["type", "direction", "action", "source_zone", "destination_zone", "protocol"])
PORT_FORWARDS = Counter("unifi_exporter_port_forwards", "Port forward flow logs, by rule and type", ["rule", "type"])
EVENTS = Counter("unifi_exporter_cef_events", "UniFi events (CEF), by name, category and level",
                 ["event_name", "category", "level"])
DNS_EVENTS = Counter("unifi_exporter_dns_filter_events", "DNS filter events from the gateway", ["type", "category"])
DHCP_MESSAGES = Counter("unifi_exporter_dhcp_messages", "DHCP messages seen by the gateway", ["message"])


# Worked out when Prometheus scrapes, so it is exact at that moment and does not depend on the clock of the reader
LAST_MESSAGE_AGE.set_function(lambda: time.time() - LAST_MESSAGE._value.get() if LAST_MESSAGE._value.get() else float("nan"))


def record(labels: dict):
    """Counts a log by what its labels say it is."""
    if labels.get("service_name") == "firewall":
        if labels.get("type") == "portforward":
            PORT_FORWARDS.labels(labels.get("portforward_rule", ""), labels.get("portforward_type", "")).inc()
        FLOWS.labels(labels.get("type", ""), labels.get("direction", ""), labels.get("action", ""),
                     labels.get("source_zone", ""), labels.get("destination_zone", ""),
                     labels.get("protocol", "")).inc()
    elif labels.get("type") == "cef":
        EVENTS.labels(labels.get("event_name", ""), labels.get("category", ""), labels.get("level", "")).inc()
    elif labels.get("dns_event_type"):
        DNS_EVENTS.labels(labels["dns_event_type"], labels.get("dns_category", "")).inc()
    elif labels.get("dhcp_message"):
        DHCP_MESSAGES.labels(labels["dhcp_message"]).inc()


# Every series exists from the start, so that an increase from zero can be alerted on.
for _type in TYPES:
    for _result in ("parsed", "failed"):
        MESSAGES.labels(_type, _result)
for _result in ("sent", "failed"):
    RECORDS.labels(_result)


def database_time(path: str = "database/geoip.mmdb") -> float:
    try:
        return os.path.getmtime(path)
    except OSError:
        return 0


GEOIP_DATABASE.set_function(database_time)
ASN_DATABASE = Gauge("unifi_exporter_asn_database_timestamp_seconds", "Date of the ASN database, or 0 without one")
ASN_DATABASE.set_function(lambda: database_time("database/asn.mmdb"))


def serve(port: int):
    """Serves /metrics on the port and returns the server."""
    server, _ = start_http_server(port)
    return server
