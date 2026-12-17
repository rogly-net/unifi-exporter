"""Every documented CEF key, and the chart's copy of the config files."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# key -> field name. The keys Ubiquiti documents, plus others seen from UniFi consoles.
KEYS = json.loads((Path(__file__).parent / "cef_keys.json").read_text())


def test_every_known_cef_key_gets_the_expected_name(app):
    from src.cef import field_name

    assert {key: field_name(key) for key in KEYS} == KEYS


def test_no_two_cef_keys_collapse_into_one_field(app):
    from src.cef import field_name

    names = {}
    for key in KEYS:
        names.setdefault(field_name(key), []).append(key)
    collisions = {name: keys for name, keys in names.items() if len(keys) > 1}
    assert collisions == {"client_ip": ["UNIFIclientIP", "UNIFIclientIp"]}  # two spellings of one thing


def test_every_known_key_is_read_from_a_message(app):
    from src.cef import Cef

    text = " ".join(f"{key}=value {number}" for number, key in enumerate(KEYS) if key != "msg") + " msg=end"
    record, labels = Cef().fields(f"0|Ubiquiti|UniFi Network|1|1|Name|1|{text}")
    found = {**record, **labels}
    assert set(KEYS.values()) <= set(found)


def test_chart_config_matches_the_image(app):
    for path in (ROOT / "container" / "config").iterdir():
        assert (ROOT / "charts/unifi-exporter/files/config" / path.name).read_bytes() == path.read_bytes(), path.name
