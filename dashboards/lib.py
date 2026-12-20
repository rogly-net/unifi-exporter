"""Small helpers for generating Grafana dashboards, so that every panel shares the same conventions."""
import json
import re

LOKI = {"type": "loki", "uid": "$" + "{datasource}"}
PROM = {"type": "prometheus", "uid": "$" + "{metrics}"}
DENY, PERMIT, WARN = "red", "green", "orange"
NAMES = {"source_organization": "Network owner", "destination_organization": "Network owner", "source_country": "Country",
         "destination_service": "Service", "destination_port": "Port", "source_ip": "Address", "client_ip": "Client",
         "dns_domain": "Domain", "rule": "Rule", "source_interface": "Interface", "ap": "Access point", "who": "Client",
         "wifi_name": "Network", "wifi_band": "Band", "wifi_channel": "Channel", "client_hostname": "Client", "hostname": "Device",
         "service_name": "Service", "level": "Level", "admin": "Admin", "section": "Setting area", "access_method": "Method",
         "dhcp_message": "Message", "type": "Type", "wan": "Connection", "device": "Device", "name": "Port", "port": "Port number",
         "ssid": "Wi-Fi network", "radio": "Radio", "application": "Application", "category": "Category", "country": "Country",
         "policy": "Policy", "network": "Network", "channel": "Channel", "risk": "Risk", "client": "Client", "model": "Model",
         "version": "Firmware", "ip": "Address", "band": "Band"}
FW = '{job="$job", service_name="firewall"'  # an open selector: add filters and "}"
LEVELS_BAD = "warning|error|critical|alert|emergency"


def colors(mapping):
    return [{"matcher": {"id": "byName", "options": name},
             "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]}
            for name, color in mapping.items()]


def thresholds(*steps):
    """thresholds(("green", None), ("red", 10)) -> steps"""
    return {"mode": "absolute", "steps": [{"color": c, "value": v} for c, v in steps]}


def target(ds, expr, legend="", ref="A", instant=False, table=False, max_lines=1000):
    if ds is LOKI:
        out = {"datasource": ds, "expr": expr, "legendFormat": legend, "refId": ref,
               "queryType": "instant" if instant else "range"}
        if not instant:
            out["maxLines"] = max_lines
        return out
    out = {"datasource": ds, "expr": expr, "legendFormat": legend, "refId": ref,
           "instant": instant, "range": not instant}
    if table:
        out["format"] = "table"
    return out


class Dashboard:
    def __init__(self, uid, title, description, variables=(), refresh="1m", time="now-1h"):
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
             legend="", color=None, big=False, mappings=None, spark=False, decimals=None, no_value="0"):
        """color: a fixed colour for the number, as in the original dashboards; without it the thresholds colour it. big: a larger number."""
        self.place({"type": "stat", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, legend, instant=instant)],
                    "fieldConfig": {"defaults": {"unit": "locale" if unit == "short" else unit,
                                                 "decimals": decimals if decimals is not None else (0 if unit == "short" else None),
                                                 **({"mappings": mappings} if mappings else {}),
                                                 "thresholds": steps or thresholds(("blue", None)),
                                                 "color": {"mode": "fixed", "fixedColor": color} if color else {"mode": "thresholds"}, "noValue": no_value},
                                    "overrides": []},
                    "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                                "colorMode": color_mode, "graphMode": "area" if spark else "none", "textMode": "auto", "justifyMode": "center", "orientation": "auto",
                                "text": {"titleSize": 15, "valueSize": 60 if big else 40}}}, w, h)

    def timeseries(self, title, ds, queries, unit="short", stack=False, description="", w=12, h=8, overrides=None,
                   min_zero=True, bars=False):
        """queries: [(expr, legend)]"""
        self.place({"type": "timeseries", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, e, l, ref=chr(65 + i)) for i, (e, l) in enumerate(queries)],
                    "fieldConfig": {"defaults": {"unit": unit, "color": {"mode": "palette-classic"},
                                                 "min": 0 if min_zero else None,
                                                 "custom": {"drawStyle": "bars" if bars else "line", "lineWidth": 1, "fillOpacity": 80 if bars else (40 if stack else 25),
                                                            "gradientMode": "none" if bars else "opacity", "lineInterpolation": "smooth", "barAlignment": 0,
                                                            "showPoints": "never", "spanNulls": True,
                                                            "stacking": {"mode": "normal" if stack else "none", "group": "A"}}},
                                    "overrides": overrides or []},
                    "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                                "tooltip": {"mode": "multi", "sort": "desc"}}}, w, h)

    def top(self, title, ds, expr, legend, description="", unit="short", w=8, h=8, color="blue", heading="Count", scale=None, rename=None):
        """A ranked list of an instant query: label columns and a bar in the count column.

        A table is used because Loki returns an instant query to Grafana as one table, which a bar gauge
        would collapse into a single bar.
        """
        labels = re.findall(r"\{\{(\w+)\}\}", legend)
        value = "Value #A" if ds is LOKI else "Value"
        columns = {label: NAMES.get(label, label) for label in labels}
        columns[value] = heading
        self.place({"type": "table", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, "", instant=True, table=True)],
                    "transformations": [{"id": "merge", "options": {}},
                                        {"id": "organize", "options": {"excludeByName": {"Time": True}, "renameByName": columns,
                                                                       "indexByName": {k: i for i, k in enumerate(columns)}}},
                                        {"id": "sortBy", "options": {"sort": [{"field": heading, "desc": True}]}}],
                    "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}}, "noValue": "none"},
                                    # the unit belongs to the value column only: label columns such as a channel number are numbers too
                                    "overrides": [{"matcher": {"id": "byName", "options": heading},
                                                   "properties": [{"id": "unit", "value": unit},
                                                                  {"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "gradient"}},
                                                                  {"id": "color", "value": {"mode": "fixed", "fixedColor": color}},
                                                                  {"id": "min", "value": scale[0] if scale else 0}]
                                                   + ([{"id": "max", "value": scale[1]}] if scale else [])}]
                                    + [{"matcher": {"id": "byName", "options": NAMES.get(label, label)},
                                        "properties": [{"id": "mappings", "value": [{"type": "value", "options": {k: {"text": v} for k, v in values.items()}}]}]}
                                       for label, values in (rename or {}).items()]},
                    "options": {"showHeader": True, "footer": {"show": False}, "cellHeight": "sm"}}, w, h)

    def pie(self, title, ds, expr, legend, description="", w=6, h=8, overrides=None, unit=None):
        self.place({"type": "piechart", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, legend, instant=True)],
                    "fieldConfig": {"defaults": {"color": {"mode": "palette-classic"}, **({"unit": unit} if unit else {})}, "overrides": overrides or []},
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

    def gauges(self, title, ds, expr, legend, unit="percentunit", steps=None, minimum=0, maximum=1, description="", w=8, h=8):
        """One horizontal bar per series, for ratios such as airtime use or PoE against its budget."""
        self.place({"type": "bargauge", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, legend, instant=True)],
                    "fieldConfig": {"defaults": {"unit": unit, "min": minimum, "max": maximum, "noValue": "none",
                                                 "thresholds": steps or thresholds(("green", None), ("orange", 0.6), ("red", 0.85)),
                                                 "color": {"mode": "thresholds"}}, "overrides": []},
                    "options": {"displayMode": "gradient", "orientation": "horizontal", "showUnfilled": True,
                                "valueMode": "color", "namePlacement": "auto",
                                "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}}}, w, h)

    def joined(self, title, ds, queries, key, labels=None, description="", w=24, h=10, sort=None, descending=True, show_key=True):
        """Several instant queries as one table with a row per `key` (a label every query keeps).

        queries: [dict(expr, name, unit, cell, minimum, maximum, steps, mappings)]; `name` None leaves a query's value out,
        which is how the first query can supply only the label columns in `labels` ({label: heading}).
        cell: "gauge" draws a bar, "colour" colours the cell by its thresholds or mappings.
        """
        targets, rename, hidden, overrides = [], {key: NAMES.get(key, key)}, {"Time": True}, []
        if not show_key:  # the key only joins the queries; its value, such as "device / radio", repeats columns that are shown anyway
            hidden[key] = True
        for i, q in enumerate(queries):
            ref = chr(65 + i)
            targets.append(target(ds, q["expr"], "", ref=ref, instant=True, table=True))
            hidden[f"Time {i + 1}"] = True
            if q.get("name") is None:
                hidden[f"Value #{ref}"] = True
                continue
            rename[f"Value #{ref}"] = q["name"]
            props = []
            if q.get("unit"):
                props.append({"id": "unit", "value": q["unit"]})
            if q.get("mappings"):
                props.append({"id": "mappings", "value": q["mappings"]})
            if q.get("steps"):
                props += [{"id": "thresholds", "value": q["steps"]}, {"id": "color", "value": {"mode": "thresholds"}}]
            if q.get("minimum") is not None:
                props.append({"id": "min", "value": q["minimum"]})
            if q.get("maximum") is not None:
                props.append({"id": "max", "value": q["maximum"]})
            if q.get("cell") == "gauge":
                props.append({"id": "custom.cellOptions", "value": {"type": "gauge", "mode": "gradient"}})
            elif q.get("cell") == "colour":
                props.append({"id": "custom.cellOptions", "value": {"type": "color-text"}})
            if props:
                overrides.append({"matcher": {"id": "byName", "options": q["name"]}, "properties": props})
        rename.update(labels or {})
        order = [rename.get(key, key)] + [h for k, h in (labels or {}).items() if k != key]
        order += [q["name"] for q in queries if q.get("name")]
        transformations = [{"id": "joinByField", "options": {"byField": key, "mode": "outer"}},
                           {"id": "organize", "options": {"excludeByName": hidden, "renameByName": rename,
                                                          "indexByName": {name: i for i, name in enumerate(order)}}}]
        if sort:
            transformations.append({"id": "sortBy", "options": {"sort": [{"field": sort, "desc": descending}]}})
        self.place({"type": "table", "title": title, "description": description, "datasource": ds, "targets": targets,
                    "transformations": transformations,
                    "fieldConfig": {"defaults": {"custom": {"align": "auto", "cellOptions": {"type": "auto"}, "filterable": True},
                                                 "noValue": "–"}, "overrides": overrides},
                    "options": {"showHeader": True, "footer": {"show": False}, "cellHeight": "sm"}}, w, h)

    def matrix(self, title, ds, expr, rows, cols, description="", w=12, h=8):
        self.place({"type": "table", "title": title, "description": description, "datasource": ds,
                    "targets": [target(ds, expr, "", instant=True, table=True)],
                    "transformations": [{"id": "groupingToMatrix", "options": {"rowField": rows, "columnField": cols, "valueField": "Value"}}],
                    "fieldConfig": {"defaults": {"custom": {"align": "right", "cellOptions": {"type": "color-background", "mode": "gradient"}},
                                                 "color": {"mode": "continuous-GrYlRd"}, "noValue": "0"}, "overrides": []},
                    "options": {"showHeader": True}}, w, h)

    def logs(self, title, expr, description="", h=12):
        """Log panels always take the full width, so a line has room before it is cut off."""
        w = 24
        self.place({"type": "logs", "title": title, "description": description, "datasource": LOKI,
                    "targets": [target(LOKI, expr)],
                    "options": {"showTime": True, "wrapLogMessage": False, "prettifyLogMessage": False,
                                "enableLogDetails": True, "sortOrder": "Descending", "dedupStrategy": "none",
                                "enableInfiniteScrolling": False}}, w, h)

    def map(self, title, layers, description="", w=24, h=14):
        """Log lines on a world map, one coloured layer per entry of layers: (name, selector, latitude field, longitude field, colour).
        Each selector should end by requiring a country label, so only lines with a location are read."""
        targets, shown = [], []
        for i, (name, selector, latitude, longitude, color) in enumerate(layers):
            ref = chr(65 + i)
            side = latitude.split("_")[0]  # source or destination: which end of the flow this layer shows
            expr = (selector + ' | json latitude="%s", longitude="%s", city="%s_city" | latitude =~ \x60.+\x60 | longitude =~ \x60.+\x60'
                    ' | label_format address="{{.%s_ip}}", country="{{.%s_country}}", owner="{{.%s_organization}}"' % (latitude, longitude, side, side, side, side))
            targets.append(target(LOKI, expr, "{{auto}}", ref=ref, max_lines=1000))
            shown.append({"type": "markers", "name": name, "tooltip": True, "filterData": {"id": "byRefId", "options": ref},
                          "config": {"showLegend": True, "style": {"color": {"fixed": color}, "opacity": 0.55,
                                                                   "size": {"fixed": 6, "min": 2, "max": 15},
                                                                   "symbol": {"fixed": "img/icons/marker/circle.svg", "mode": "fixed"}}}})
        self.place({"type": "geomap", "title": title, "description": description, "datasource": LOKI, "targets": targets,
                    "transformations": [{"id": "extractFields", "options": {"delimiter": ",", "source": "labels"}},
                                        {"id": "convertFieldType", "options": {"conversions": [
                                            {"destinationType": "number", "targetField": "latitude"},
                                            {"destinationType": "number", "targetField": "longitude"}], "fields": {}}},
                                        # Show a readable tooltip instead of the log line and Loki's internal id
                                        {"id": "filterFieldsByName", "options": {"include": {"names": [
                                            "address", "country", "owner", "city", "action", "latitude", "longitude"]}}},
                                        {"id": "organize", "options": {"renameByName": {
                                            "address": "Address", "country": "Country", "owner": "Network owner", "city": "City", "action": "Action"},
                                            "indexByName": {"address": 0, "owner": 1, "city": 2, "country": 3, "action": 4}}}],
                    "fieldConfig": {"defaults": {"color": {"mode": "palette-classic"}}, "overrides": []},
                    "options": {"view": {"id": "coords", "lat": 25, "lon": 10, "zoom": 2},
                                "basemap": {"type": "osm-standard", "name": "Layer 0", "config": {}},  # the default layer, Carto, now asks for an API key
                                "controls": {"showZoom": True, "mouseWheelZoom": False, "showAttribution": False},
                                "tooltip": {"mode": "details"}, "layers": shown}}, w, h)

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


def textbox(name, label, default=".*"):
    """default is what the box holds until typed in. Use "" for a box that feeds a line filter: a filter of .* would match,
    and so highlight, every whole line, while an empty one matches everything and highlights nothing."""
    return {"type": "textbox", "name": name, "label": label, "query": default, "current": {"text": default, "value": default}, "options": []}
