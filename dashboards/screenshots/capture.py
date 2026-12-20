"""Imports the dashboards into the screenshot Grafana and saves one picture of each.

usage: python capture.py GRAFANA_URL DASHBOARD_DIRECTORY OUTPUT_DIRECTORY [NAME,NAME...] [RANGE]
NAME limits it to some dashboards (the file names without "unifi-" and ".json"); RANGE is the time range shown (default now-15m).
Each picture is the top of the dashboard at 1600 pixels wide. A tall picture of the whole dashboard is saved beside it.
"""
import glob
import json
import os
import sys
import time
import urllib.request

from playwright.sync_api import sync_playwright

grafana, source, target = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
os.makedirs(target, exist_ok=True)
WIDTH, TOP = 1600, 1250
ONLY = sys.argv[4].split(",") if len(sys.argv) > 4 and sys.argv[4] else None
RANGE = sys.argv[5] if len(sys.argv) > 5 else "now-15m"


def post(path, body):
    request = urllib.request.Request(grafana + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(request))


dashboards = []
for path in sorted(glob.glob(os.path.join(source, "unifi-*.json"))):
    if ONLY and os.path.basename(path)[len("unifi-"):-len(".json")] not in ONLY:
        continue
    dashboard = json.load(open(path))
    dashboard["id"] = None
    post("/api/dashboards/db", {"dashboard": dashboard, "overwrite": True})
    height = max(p["gridPos"]["y"] + p["gridPos"]["h"] for p in dashboard["panels"])
    dashboards.append((os.path.basename(path)[len("unifi-"):-len(".json")], dashboard["uid"], dashboard["title"], height))
    print("imported", dashboard["title"], flush=True)

with sync_playwright() as browser_factory:
    browser = browser_factory.chromium.launch()
    for name, uid, title, rows in dashboards:
        tall = min(int(rows * 38 + 160), 15000)  # a grid row is 30 pixels and a 8 pixel gap; a taller window makes Grafana load every panel
        page = browser.new_page(viewport={"width": WIDTH, "height": tall}, locale="en-US", timezone_id="UTC")  # Grafana refuses the container's empty locale
        page.goto("%s/d/%s?orgId=1&from=%s&to=now&theme=dark&kiosk" % (grafana, uid, RANGE), wait_until="networkidle")
        time.sleep(30)
        page.screenshot(path=os.path.join(target, name + ".png"), clip={"x": 0, "y": 0, "width": WIDTH, "height": min(TOP, tall)})
        page.screenshot(path=os.path.join(target, name + "-full.png"), clip={"x": 0, "y": 0, "width": WIDTH, "height": tall})
        page.close()
        print("captured", title, flush=True)
    browser.close()
