"""Golden tests: each file in fixtures/ is one received message and what should be sent to Loki.

The repository is public, so fixtures use made-up names and documentation addresses only
(192.0.2.0/24, 198.51.100.0/24, 00:00:5e:00:53:xx). Never paste captured traffic in unchanged.
"""
import json
from pathlib import Path

import pytest

FIXTURES = sorted((Path(__file__).parent / "fixtures").glob("*.json"))


@pytest.fixture
def parse(app, monkeypatch):
    main, LokiExporter = app

    sent = []

    def export(self, record, labels, timestamp, cached_ip=None, retry=False):
        sent.append({"labels": dict(labels), "record": dict(record), "timestamp": timestamp})
        return cached_ip, True

    monkeypatch.setattr(LokiExporter, "export", export)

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
