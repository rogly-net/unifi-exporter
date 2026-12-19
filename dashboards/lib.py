"""Small helpers for generating Grafana dashboards, so that every panel shares the same conventions."""
import json
import re

LOKI = {"type": "loki", "uid": "$" + "{datasource}"}
PROM = {"type": "prometheus", "uid": "$" + "{metrics}"}
DENY, PERMIT, WARN = "red", "green", "orange"
NAMES = {"source_organization": "Network owner", "destination_organization": "Network owner", "source_country": "Country",
         "destination_service": "Service", "destination_port": "Port", "source_ip": "Address", "client_ip": "Client",
         "dns_domain": "Domain", "rule": "Rule", "source_interface": "Interface"}
FW = '{job="$job", service_name="firewall"'  # an open selector: add filters and "}"
LEVELS_BAD = "warning|error|critical|alert|emergency"


def colors(mapping):
    return [{"matcher": {"id": "byName", "options": name},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]}
            for name, color in mapping.items()]


def thresholds(*steps):
    """thresholds(("green", None), ("red", 10)) -> steps"""
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def target(ds, expr, legend="", ref="A", instant=False, table=False):
    if ds is LOKI:
        out = {"datasource": ds, "expr": expr, "legendFormat": legend, "refId": ref,
               "queryType": "instant" if instant else "range"}
        if not instant:
            out["maxLines"] = 1000
        return out
    out = {"datasource": ds, "expr": expr, "legendFormat": legend, "refId": ref,
           "instant": instant, "range": not instant}
    if table:
        out["format"] = "table"
    return out


class Dashboard:
    def __init__(self, uid, title, description, variables=(), refresh="1m", time="now-6h"):
        self.doc = {
            "uid": uid, "title": title, "description": description, "tags": ["unifi"],
            "editable": True, "graphTooltip": 1, "refresh": refresh, "schemaVersion": 41, "version": 1,
            "time": {"from": time, "to": "now"}, "timezone": "browser", "fiscalYearStartMonth": 0,
            "annotations": {"list": [{"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                                      "enable": True, "hide": True, "iconColor": "rgba(0, 211, 255, 1)",
                                      "name": "Annotations & Alerts", "type": "dashboard"}]},
            "links": [{"type": "dashboards", "tags": ["unifi"], "title": "UniFi", "asDropdown": True,
                       "includeVars": False, "keepTime": True, "icon": "external link", "targetBlank": False}],
            "templating": {"list": list(variables)}, "panels": [],
        }
        self.x = self.y = self.rowh = 0
        self.next_id = 1

    def place(self, panel, w, h):
        if self.x + w > 24:
            self.y += self.rowh
            self.x = self.rowh = 0
        panel["gridPos"] = {"x": self.x, "y": self.y, "w": w, "h": h}
        panel["id"] = self.next_id
        self.next_id += 1
        self.x += w
        self.rowh = max(self.rowh, h)
        self.doc["panels"].append(panel)

    def row(self, title):
        self.y += self.rowh
        self.x = self.rowh = 0
        self.place({"type": "row", "title": title, "collapsed": False, "panels": []}, 24, 1)
        self.y += 1
        self.rowh = 0
        self.x = 0

    def stat(self, title, ds, expr, unit="short", steps=None, description="", w=4, h=4, instant=True, color_mode="value",
             legend=""):
        self.place({"type": "stat", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, legend, instant=instant)],
                    "fieldConfig": {"defaults": {"unit": "locale" if unit == "short" else unit, "decimals": 0 if unit == "short" else None,
                                                 "thresholds": steps or thresholds(("blue", None)),
                                                 "color": {"mode": "thresholds"}, "noValue": "0"}, "overrides": []},
                    "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                                "colorMode": color_mode, "graphMode": "none", "textMode": "auto",
                                "justifyMode": "center", "orientation": "auto"}}, w, h)

    def timeseries(self, title, ds, queries, unit="short", stack=False, description="", w=12, h=8, overrides=None,
                   min_zero=True):
        """queries: [(expr, legend)]"""
        self.place({"type": "timeseries", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, e, l, ref=chr(65 + i)) for i, (e, l) in enumerate(queries)],
                    "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": "palette-classic"},
                                                 "min": 0 if min_zero else None,
                                                 "custom": {"drawStyle": "line", "lineWidth": 1, "fillOpacity": 25 if stack else 10,
                                                            "showPoints": "never", "spanNulls": True,
                                                            "stacking": {"mode": "normal" if stack else "none", "group": "A"}}},
                                    "overrides": overrides or []},
                    "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                                "tooltip": {"mode": "multi", "sort": "desc"}}}, w, h)

    def top(self, title, ds, expr, legend, unit="short", description="", w=8, h=8, color="blue"):
        """A ranked list of an instant query: label columns and a bar in the count column.

        A table is used because Loki returns an instant query to Grafana as one table, which a bar gauge
        would collapse into a single bar.
        """
        labels = re.findall(r"\{\{(\w+)\}\}", legend)
        value = "Value #A" if ds is LOKI else "Value"
        columns = {label: NAMES.get(label, label) for label in labels}
        columns[value] = "Count"
        self.place({"type": "table", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, "", instant=True, table=True)],
                    "transformations": [{"id": "merge", "options": {}},
                                        {"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": columns,
                                                                       "indexByName": {k: i for i, k in enumerate(columns)}}},
                                        {"id": "sortBy", "options": {"sort": [{"field": "Count", "desc": True}]}}],
                    "fieldConfig": {"defaults": {"unit": unit, "custom": {"align": "auto", "cellOptions": {"type": "auto"}}, "noValue": "none"},
                                    "overrides": [{"matcher": {"id": "byName", "options": "Count"},
                                                   "properties": [{"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "gradient"}},
                                                                  {"id": "color", "value": {"mode": "fixed", "fixedColor": color}},
                                                                  {"id": "min", "value": 0}]}]},
                    "options": {"showHeader": True, "footer": {"show": False}, "cellHeight": "sm"}}, w, h)

    def pie(self, title, ds, expr, legend, description="", w=6, h=8):
        self.place({"type": "piechart", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, legend, instant=True)],
                    "fieldConfig": {"defaults": {"color": {"mode": "palette-classic"}}, "overrides": []},
                    "options": {"pieType": "donut", "displayLabels": [], "legend": {"displayMode": "table",
                                "placement": "right", "showLegend": True, "values": ["value", "percent"]},
                                "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": ds is LOKI},
                                "tooltip": {"mode": "single"}}}, w, h)

    def table(self, title, ds, expr, columns, description="", w=24, h=10, sort="Value", loki=True):
        """An instant query as a table. columns: {label or "Value": heading}, in display order."""
        hidden = {"Time": True}
        if loki:
            columns = {("Value #A" if k == "Value" else k): v for k, v in columns.items()}
            sort = "Value #A" if sort == "Value" else sort
        order = list(columns)
        self.place({"type": "table", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, "", instant=True, table=True)],
                    "transformations": [{"id": "merge", "options": {}},
                                        {"id": "organize", "options": {"excludeByName": hidden,
                                         "renameByName": columns, "indexByName": {k: i for i, k in enumerate(order)}}},
                                        {"id": "sortBy", "options": {"sort": [{"field": columns.get(sort, sort), "desc": True}]}}],
                    "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}, "filterable": True}},
                                    "overrides": []},
                    "options": {"showHeader": True, "footer": {"show": False}}}, w, h)

    def matrix(self, title, ds, expr, rows, cols, description="", w=12, h=8):
        self.place({"type": "table", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, "", instant=True, table=True)],
                    "transformations": [{"id": "groupingToMatrix", "options": {"rowField": rows, "columnField": cols, "valueField": "Value"}}],
                    "fieldConfig": {"defaults": {"custom": {"align": "right", "cellOptions": {"type": "color-background", "mode": "gradient"}},
                                                 "color": {"mode": "continuous-GrYlRd"}, "noValue": "0"}, "overrides": []},
                    "options": {"showHeader": True}}, w, h)

    def logs(self, title, expr, description="", w=24, h=12):
        self.place({"type": "logs", "title": title, "description": description, "datasource": LOKI,
                    "targets": [target(LOKI, expr)],
                    "options": {"showTime": True, "wrapLogMessage": True, "prettifyLogMessage": True,
                                "enableLogDetails": True, "sortOrder": "Descending", "dedupStrategy": "none",
                                "enableInfiniteScrolling": False}}, w, h)

    def map(self, title, selector, latitude, longitude, description="", w=24, h=14, color="red"):
        """Log lines on a map. selector ends before the JSON stage; its labels filter to lines with a location."""
        expr = (selector + ' | json latitude="%s", longitude="%s" | latitude =~ `.+` | longitude =~ `.+`' % (latitude, longitude))
        self.place({"type": "geomap", "title": title, "description": description, "datasource": LOKI,
                    "targets": [target(LOKI, expr, "{{auto}}")],
                    "transformations": [{"id": "extractFields", "options": {"delimiter": ",", "source": "labels"}},
                                        {"id": "convertFieldType", "options": {"conversions": [
                                            {"destinationType": "number", "targetField": "latitude"},
                                            {"destinationType": "number", "targetField": "longitude"}], "fields": {}}}],
                    "fieldConfig": {"defaults": {"color": {"mode": "fixed", "fixedColor": color}}, "overrides": []},
                    "options": {"view": {"id": "fit", "allLayers": True, "lat": 20, "lon": 0, "zoom": 2},
                                "basemap": {"type": "default", "name": "Layer 0", "config": {}},
                                "controls": {"showZoom": True, "mouseWheelZoom": False, "showAttribution": False},
                                "tooltip": {"mode": "details"},
                                "layers": [{"type": "markers", "name": "Locations", "tooltip": True,
                                            "config": {"showLegend": False, "style": {"color": {"fixed": color}, "opacity": 0.4,
                                                       "size": {"fixed": 5, "min": 2, "max": 15},
                                                       "symbol": {"fixed": "img/icons/marker/circle.svg", "mode": "fixed"}}}}]}}, w, h)

    def write(self, path):
        with open(path, "w") as file:
            json.dump(self.doc, file, indent=2)
            file.write("\n")


def datasource_variable(name, label, kind, regex=""):
    return {"type": "datasource", "name": name, "label": label, "query": kind, "refresh": 1, "hide": 0,
            "current": {}, "options": [], "regex": regex}


def constant(name, value):
    return {"type": "constant", "name": name, "query": value, "hide": 2, "current": {"text": value, "value": value}}


def metric_variable(name, label, query, multi=True):
    return {"type": "query", "name": name, "label": label, "datasource": PROM, "query": {"query": query, "qryType": 1, "refId": "v"},
            "definition": query, "refresh": 2, "includeAll": True, "allValue": ".*", "multi": multi, "sort": 1,
            "current": {"text": "All", "value": "$__all"}, "options": []}


def label_variable(name, label, stream='{job="$job"}'):
    return {"type": "query", "name": name, "label": label, "datasource": LOKI,
            "query": {"label": name, "refId": "v", "stream": stream, "type": 1}, "refresh": 2, "includeAll": True,
            "allValue": ".*", "multi": True, "sort": 1, "current": {"text": "All", "value": "$__all"}, "options": []}


def textbox(name, label):
    return {"type": "textbox", "name": name, "label": label, "query": ".*", "current": {"text": ".*", "value": ".*"}, "options": []}
