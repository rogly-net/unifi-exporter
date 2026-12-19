"""Structured metadata, network owners, service names."""
from types import SimpleNamespace

from test_delivery import exporter, loki, wait_for  # noqa: F401  (fixtures)
from test_parser import parse  # noqa: F401  (fixture)

FLOW = ('<13>Dec 17 12:00:00 UDM-Pro UDM-Pro [WAN_LOCAL-A-2147483647] DESCR="[WAN_LOCAL]Allow" IN=eth8 OUT= '
        "MAC= SRC=198.51.100.7 DST=192.0.2.10 LEN=52 TOS=00 PREC=0x00 TTL=48 ID=1 PROTO=TCP SPT=47232 DPT=443 "
        "SEQ=1 ACK=0 WINDOW=1 SYN URGP=0")


def pushed(loki):
    return [value for _, status, payload in loki.requests if status == 204
            for stream in payload["streams"] for value in [(stream["stream"], v) for v in stream["values"]]]


def test_zone_codes_are_renamed_from_the_setting(parse, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ZONE_NAMES", "WAN=External, LOCAL=Gateway,CUSTOM1=Untrusted")
    labels = parse(FLOW)[0]["labels"]
    assert (labels["source_zone"], labels["destination_zone"]) == ("External", "Gateway")
    assert labels["direction"] == "inbound"  # still decided from the firewall's own code


def test_zones_without_a_name_keep_their_code(parse, monkeypatch):  # noqa: F811
    monkeypatch.setenv("ZONE_NAMES", "LAN=Internal")
    labels = parse(FLOW)[0]["labels"]
    assert (labels["source_zone"], labels["destination_zone"]) == ("WAN", "LOCAL")



def test_the_gateways_syslog_flow_is_skipped_when_asked(exporter, loki, monkeypatch):  # noqa: F811
    from prometheus_client import REGISTRY

    monkeypatch.setenv("DROP_SYSLOG_LOOP", "true")
    monkeypatch.setenv("ZONE_NAMES", "LOCAL=Gateway")
    before = REGISTRY.get_sample_value("unifi_exporter_ignored_messages_total", {"reason": "syslog_loop"}) or 0
    loop = FLOW.replace("WAN_LOCAL", "LOCAL_LAN").replace("DPT=443", "DPT=5514")
    send, stop = exporter
    send(loop)
    send(FLOW)  # an ordinary flow still gets through
    wait_for(lambda: pushed(loki))
    stop()
    assert len(pushed(loki)) == 1  # only the ordinary flow
    assert '"destination_port": "443"' in pushed(loki)[0][1][1]
    assert REGISTRY.get_sample_value("unifi_exporter_ignored_messages_total", {"reason": "syslog_loop"}) == before + 1


def test_the_gateways_syslog_flow_is_kept_by_default(exporter, loki):  # noqa: F811
    loop = FLOW.replace("WAN_LOCAL", "LOCAL_LAN").replace("DPT=443", "DPT=5514")
    send, stop = exporter
    send(loop)
    wait_for(lambda: pushed(loki))
    stop()
    assert any('"destination_port": "5514"' in value[1] for _, value in pushed(loki))


def test_addresses_and_ports_are_sent_as_structured_metadata(exporter, loki, monkeypatch):  # noqa: F811
    from src.core import LokiExporter

    monkeypatch.setattr(LokiExporter, "metadata_accepted", True)
    send, stop = exporter
    send(FLOW)
    wait_for(lambda: pushed(loki))
    stop()
    labels, (_, line, metadata) = pushed(loki)[0]
    assert metadata == {"source_ip": "198.51.100.7", "destination_ip": "192.0.2.10",
                        "source_port": "47232", "destination_port": "443", "destination_service": "https"}
    assert "source_ip" not in labels  # not a label, so no new streams
    assert labels["direction"] == "inbound"
    assert '"source_ip": "198.51.100.7"' in line  # still in the line, so existing queries keep working


def test_loki_without_structured_metadata_still_gets_the_logs(exporter, loki, monkeypatch):  # noqa: F811
    from src.core import LokiExporter

    monkeypatch.setattr(LokiExporter, "metadata_accepted", True)
    send, stop = exporter
    loki.statuses = [400]
    loki.bodies = ["structured metadata is disabled"]
    send(FLOW)
    wait_for(lambda: pushed(loki))
    stop()
    _, value = pushed(loki)[0]
    assert len(value) == 2
    assert LokiExporter.metadata_accepted is False


def test_network_owner_is_added(parse, monkeypatch):  # noqa: F811
    from src import asn, core

    monkeypatch.setenv("GEOIP_ACCOUNT_ID", "1")
    monkeypatch.setenv("GEOIP_LICENSE_KEY", "x")
    monkeypatch.setattr(core.GeoIP, "download", lambda self: True)
    monkeypatch.setattr(core.GeoIP, "lookup", lambda self, ip: None)
    monkeypatch.setattr(core.resolver, "name", lambda ip: ip)
    monkeypatch.setattr(asn, "lookup", lambda ip: (64500, "Example Network") if ip == "198.51.100.7" else None)
    record = parse(FLOW)[0]["record"]
    assert (record["source_asn"], record["source_organization"]) == ("64500", "Example Network")
    assert "destination_asn" not in record


def test_asn_lookup_uses_the_database_and_skips_private_addresses(app, monkeypatch):
    from src import asn

    class Reader:
        def asn(self, ip):
            return SimpleNamespace(autonomous_system_number=64500, autonomous_system_organization="Example Network")

    asn._lookup.cache_clear()
    monkeypatch.setattr(asn.os.path, "getmtime", lambda path: 1.0)
    monkeypatch.setattr(asn, "_open", lambda path, modified: Reader())
    assert asn.lookup("8.8.8.8") == (64500, "Example Network")
    assert asn.lookup("192.168.1.1") is None
    assert asn.lookup("not an address") is None
    asn._lookup.cache_clear()


def test_asn_lookup_without_a_database_returns_nothing(app, monkeypatch):
    from src import asn

    asn._lookup.cache_clear()

    def missing(path):
        raise FileNotFoundError(path)

    monkeypatch.setattr(asn.os.path, "getmtime", missing)
    assert asn.lookup("8.8.8.8") is None
    asn._lookup.cache_clear()
