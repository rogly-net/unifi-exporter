"""GeoIP and reverse DNS enrichment must not slow delivery down."""
import socket
import threading
import time


def test_slow_reverse_dns_does_not_hold_up_messages(app, monkeypatch):
    from src import core

    release = threading.Event()

    def slow(ip):
        release.wait(5)
        return ("host.example", [], [ip])

    monkeypatch.setattr(socket, "gethostbyaddr", slow)
    resolver = core.Resolver()
    resolver.new_batch()
    started = time.monotonic()
    names = [resolver.name(f"192.0.2.{n}") for n in range(20)]
    assert time.monotonic() - started < 0.5  # one shared budget, not one per address
    assert names[0] == "192.0.2.0"

    release.set()
    time.sleep(0.2)
    resolver.new_batch()
    assert resolver.name("192.0.2.0") == "host.example"


def test_database_is_opened_once_until_replaced(app, monkeypatch, tmp_path):
    import os

    from src import core

    opened = []
    monkeypatch.setattr(core.geoip2.database, "Reader", lambda path: opened.append(path) or object())
    core._open_database.cache_clear()
    database = tmp_path / "geoip.mmdb"
    database.write_bytes(b"1")
    assert core.database_reader(str(database)) is core.database_reader(str(database))
    assert len(opened) == 1
    os.utime(database, (1, 1))
    core.database_reader(str(database))
    assert len(opened) == 2
    core._open_database.cache_clear()


def test_public_addresses_are_enriched(app, monkeypatch):
    from src import core

    class City:
        def to_dict(self):
            return {"country": {"iso_code": "AU", "names": {"en": "Australia"}},
                    "continent": {"code": "OC", "names": {"en": "Oceania"}},
                    "subdivisions": [{"iso_code": "NSW", "names": {"en": "New South Wales"}}],
                    "location": {"latitude": -33.5, "longitude": 151.2}}

    class Reader:
        def city(self, ip):
            return City()

    monkeypatch.setattr(core, "database_reader", lambda: Reader())
    monkeypatch.setattr(core.os.path, "exists", lambda path: True)
    found = core.GeoIP().lookup("1.1.1.1")
    assert (found.country, found.continent, found.latitude) == ("AU", "OC", -33.5)
    assert found.subdivision == "NSW"
    assert core.GeoIP().lookup("192.168.1.1") is None
