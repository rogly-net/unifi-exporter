"""The exporter's own metrics."""
import urllib.request

from test_delivery import LINE, exporter, loki, wait_for  # noqa: F401  (fixtures)


def value(name, **labels):
    from prometheus_client import REGISTRY

    return REGISTRY.get_sample_value(name, labels or None) or 0


def test_counts_what_was_received_and_sent(exporter, loki):  # noqa: F811
    send, stop = exporter
    before = {
        "parsed": value("unifi_exporter_messages_total", type="syslog", result="parsed"),
        "unknown": value("unifi_exporter_messages_total", type="unknown", result="failed"),
        "sent": value("unifi_exporter_loki_records_total", result="sent"),
        "retries": value("unifi_exporter_loki_retries_total"),
    }
    loki.statuses = [503]
    send(LINE.format(1))
    send("not a log line")
    wait_for(lambda: loki.lines())
    stop()

    assert value("unifi_exporter_messages_total", type="syslog", result="parsed") == before["parsed"] + 1
    assert value("unifi_exporter_messages_total", type="unknown", result="failed") == before["unknown"] + 1
    assert value("unifi_exporter_loki_records_total", result="sent") == before["sent"] + 1
    assert value("unifi_exporter_loki_retries_total") == before["retries"] + 1
    assert value("unifi_exporter_last_message_timestamp_seconds") > 0


def test_rejected_records_are_counted(exporter, loki):  # noqa: F811
    send, stop = exporter
    before = value("unifi_exporter_loki_records_total", result="failed")
    loki.statuses = [400]
    send(LINE.format(1))
    wait_for(lambda: loki.requests)
    stop()
    assert value("unifi_exporter_loki_records_total", result="failed") == before + 1


def test_endpoint_serves_metrics(app):
    from src import metrics

    server = metrics.serve(0)
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/metrics") as response:
            body = response.read().decode()
    finally:
        server.shutdown()
        server.server_close()
    assert 'unifi_exporter_messages_total{result="failed",type="cef"}' in body
    assert "unifi_exporter_queue_messages" in body
