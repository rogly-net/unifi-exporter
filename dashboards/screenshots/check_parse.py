"""Runs generated syslog lines through the real parser and reports what came out. Run from the repository root:
python dashboards/screenshots/check_parse.py (needs the exporter's requirements and mmdb-writer, netaddr)."""
import collections
import os
import sys

root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
here = os.path.join(root, "dashboards", "screenshots")
os.makedirs(os.path.join(root, "container", "database"), exist_ok=True)
os.system("cd %s && python make_databases.py %s" % (here, os.path.join(root, "container", "database")))
sys.path.insert(0, os.path.join(root, "container"))
sys.path.insert(0, here)
os.chdir(os.path.join(root, "container"))
os.environ.setdefault("LOKI_URL", "http://loki:3100")
os.environ.setdefault("LOG_LEVEL", "error")
os.environ.setdefault("TZ", "UTC")
import main  # noqa: E402
from src.core import LokiExporter  # noqa: E402
import syslog_traffic  # noqa: E402

sent = []
LokiExporter.export = lambda self, record, labels, timestamp, cached_ip=None, retry=False: (sent.append((dict(labels), dict(record))) or (cached_ip, True))
count = collections.Counter()
generator = syslog_traffic.lines()
for _ in range(int(sys.argv[1]) if len(sys.argv) > 1 else 3000):
    sent.clear()
    main.evaluate(next(generator).strip())
    if not sent:
        count["NOT PARSED"] += 1
    for labels, record in sent:
        count[(labels.get("type"), labels.get("direction"), labels.get("action"), labels.get("event_name") or labels.get("service_name"))] += 1
        if labels.get("type") == "flow" and labels.get("direction") == "inbound" and "source_country" not in {**labels, **record}:
            count["inbound without country"] += 1
for key, number in sorted(count.items(), key=lambda kv: -kv[1]):
    print(number, key)
for labels, record in sent[-1:]:
    print(labels, record)
