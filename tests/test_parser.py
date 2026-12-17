"""Golden tests: each file in fixtures/ is one received message and what should be sent to Loki.

The repository is public, so fixtures use made-up names and documentation addresses only
(192.0.2.0/24, 198.51.100.0/24, 00:00:5e:00:53:xx). Never paste captured traffic in unchanged.
"""
import json
import os
import sys
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parent.parent / "container"
FIXTURES = sorted((Path(__file__).parent / "fixtures").glob("*.json"))


@pytest.fixture
def parse(monkeypatch):
    monkeypatch.chdir(APP)  # the app loads its config with relative paths
    monkeypatch.syspath_prepend(str(APP))
    monkeypatch.setenv("LOKI_URL", "http://loki:3100")
    monkeypatch.delenv("GEOIP_ACCOUNT_ID", raising=False)
    monkeypatch.delenv("GEOIP_LICENSE_KEY", raising=False)
    import main
    from src.core import LokiExporter

    sent = []

    def export(self, record, labels, timestamp, cached_ip=None, retry=False):
        sent.append({"labels": dict(labels), "record": dict(record), "timestamp": timestamp})
        return cached_ip, True

    monkeypatch.setattr(LokiExporter, "export", export)
    monkeypatch.setattr(LokiExporter, "cache_dns", lambda self: "127.0.0.1")

    def run(message):
        sent.clear()
        main.evaluate(message.strip())
        return sent

    return run


@pytest.mark.parametrize("path", FIXTURES, ids=lambda p: p.stem)
def test_fixture(parse, result, path):
    case = json.loads(path.read_text())
    result.update(message=case["message"], expected=case["expected"])
    result["sent"] = parse(case["message"])
    assert result["sent"] == [case["expected"]]
