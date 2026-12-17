"""Prometheus metrics about the exporter itself."""
import os

from prometheus_client import Counter, Gauge, Histogram, start_http_server

TYPES = ("firewall", "syslog", "cef", "unknown")

MESSAGES = Counter("unifi_exporter_messages", "Messages handled, by type and parse result", ["type", "result"])
DROPPED = Counter("unifi_exporter_dropped_messages", "Messages discarded because the queue was full")
RECORDS = Counter("unifi_exporter_loki_records", "Records pushed to Loki, by result", ["result"])
RETRIES = Counter("unifi_exporter_loki_retries", "Pushes to Loki that were tried again")
PUSH_SECONDS = Histogram("unifi_exporter_loki_push_duration_seconds", "Time taken by one push request to Loki")
DELAY_SECONDS = Histogram("unifi_exporter_delivery_delay_seconds",
                          "Time from receiving the oldest message of a push until Loki accepted it",
                          buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 300))
QUEUE = Gauge("unifi_exporter_queue_messages", "Messages waiting to be sent")
LAST_MESSAGE = Gauge("unifi_exporter_last_message_timestamp_seconds", "When a message was last received")
GEOIP_DATABASE = Gauge("unifi_exporter_geoip_database_timestamp_seconds",
                       "Date of the GeoIP database, or 0 without one")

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


def serve(port: int):
    """Serves /metrics on the port and returns the server."""
    server, _ = start_http_server(port)
    return server
