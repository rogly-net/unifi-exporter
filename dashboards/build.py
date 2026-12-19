"""Generates the UniFi dashboards into charts/unifi-exporter/files/dashboards/. Run: python3 dashboards/build.py"""
import os

from lib import (DENY, FW, LEVELS_BAD, LOKI, PERMIT, PROM, WARN, Dashboard, colors, constant, datasource_variable,
                 label_variable, metric_variable, textbox, thresholds)

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "charts", "unifi-exporter", "files", "dashboards")
R = "$__rate_interval"
BASE = [datasource_variable("datasource", "Loki", "loki"), datasource_variable("metrics", "Metrics", "prometheus"),
        constant("job", "unifi-exporter")]
GOOD, BAD = thresholds(("green", None), ("red", 1)), thresholds(("green", None), ("orange", 1), ("red", 100))


def pipeline():
    d = Dashboard("unifi-pipeline", "UniFi / Pipeline",
                  "Is the exporter receiving, parsing and delivering UniFi logs? Built from the exporter's own metrics.",
                  BASE + [metric_variable("namespace", "Namespace", "label_values(unifi_exporter_queue_messages, namespace)", False),
                          metric_variable("pod", "Pod", 'label_values(unifi_exporter_queue_messages{namespace=~"$namespace"}, pod)')])
    P = 'pod=~"$pod"'
    d.row("Status")
    d.stat("Last log received", PROM, f"min((timestamp(unifi_exporter_last_message_timestamp_seconds{{{P}}}) - unifi_exporter_last_message_timestamp_seconds{{{P}}}) and (unifi_exporter_last_message_timestamp_seconds{{{P}}} > 0))", "s",
           thresholds(("green", None), ("orange", 120), ("red", 600)), "Time between the last log and the latest scrape, for the busiest pod. Measured at the scrape so the 30 second scrape interval does not add to it.", w=4)
    d.stat("Logs per second", PROM, f"sum(rate(unifi_exporter_messages_total{{{P}}}[{R}]))", "ops", description="Logs received, all types.", w=4)
    d.stat("Parse failures", PROM, f'sum(increase(unifi_exporter_messages_total{{result="failed",{P}}}[$__range]))', "short", GOOD,
           "Messages the exporter could not parse, over the selected time range.", w=4)
    d.stat("Dropped", PROM, f"sum(increase(unifi_exporter_dropped_messages_total{{{P}}}[$__range]))", "short", GOOD,
           "Messages discarded because the queue was full, over the selected time range.", w=4)
    d.stat("Not sent to Loki", PROM, f'sum(increase(unifi_exporter_loki_records_total{{result="failed",{P}}}[$__range]))', "short", GOOD,
           "Logs Loki refused or could not receive after retries, over the selected time range.", w=4)
    d.stat("Firing alerts", PROM, 'count(ALERTS{alertname=~"UnifiExporter.*", alertstate="firing"}) or vector(0)', "short", GOOD,
           "Active UnifiExporter alerts.", w=4)
    d.row("Throughput")
    d.timeseries("Logs per second by type", PROM, [(f'sum by (type) (rate(unifi_exporter_messages_total{{result="parsed",{P}}}[{R}]))', "{{type}}")],
                 "ops", stack=True, description="firewall = flow logs; syslog = device logs; cef = UniFi events.")
    d.timeseries("Problems per second", PROM, [
        (f'sum by (type) (rate(unifi_exporter_messages_total{{result="failed",{P}}}[{R}]))', "parse failed: {{type}}"),
        (f"sum(rate(unifi_exporter_dropped_messages_total{{{P}}}[{R}]))", "dropped"),
        (f'sum(rate(unifi_exporter_loki_records_total{{result="failed",{P}}}[{R}]))', "not sent to Loki")],
        "ops", description="Anything on this graph is a loss or a bug.", overrides=colors({"dropped": DENY, "not sent to Loki": DENY}))
    d.timeseries("Logs per second by pod", PROM, [(f"sum by (pod) (rate(unifi_exporter_messages_total{{{P}}}[{R}]))", "{{pod}}")], "ops",
                 description="How the load is shared between pods. UniFi sends from one address, so one pod usually takes most of it.")
    d.timeseries("Records sent to Loki per second", PROM, [(f'sum(rate(unifi_exporter_loki_records_total{{result="sent",{P}}}[{R}]))', "sent")], "ops")
    d.row("Delivery")
    q = lambda metric, quantile: f"histogram_quantile({quantile}, sum by (le) (rate({metric}_bucket{{{P}}}[{R}])))"
    d.timeseries("Delivery delay", PROM, [(q("unifi_exporter_delivery_delay_seconds", x), f"p{int(x * 100)}") for x in (0.5, 0.95, 0.99)], "s",
                 description="From a log arriving to Loki accepting it. Measured for the oldest log in each push.")
    d.timeseries("Loki push time", PROM, [(q("unifi_exporter_loki_push_duration_seconds", x), f"p{int(x * 100)}") for x in (0.5, 0.95, 0.99)], "s")
    d.timeseries("Queue depth", PROM, [(f"sum by (pod) (unifi_exporter_queue_messages{{{P}}})", "{{pod}}")], "short",
                 description="Logs waiting to be sent. The queue holds 20,000 before it drops.")
    d.timeseries("Loki retries per second", PROM, [(f"sum(rate(unifi_exporter_loki_retries_total{{{P}}}[{R}]))", "retries")], "ops")
    d.row("Databases and resources")
    age = lambda metric: f"time() - min({metric}{{{P}}} > 0)"
    stale = thresholds(("green", None), ("orange", 14 * 86400), ("red", 30 * 86400))
    d.stat("GeoIP database age", PROM, age("unifi_exporter_geoip_database_timestamp_seconds"), "s", stale, "MaxMind updates it twice a week.", w=4)
    d.stat("ASN database age", PROM, age("unifi_exporter_asn_database_timestamp_seconds"), "s", stale, w=4)
    sel = f'namespace=~"$namespace", {P}, container="unifi-exporter"'
    d.timeseries("CPU", PROM, [(f"sum by (pod) (rate(container_cpu_usage_seconds_total{{{sel}}}[{R}]))", "{{pod}}")], "none", w=8, description="Cores in use.")
    d.timeseries("Memory", PROM, [(f"sum by (pod) (container_memory_working_set_bytes{{{sel}}})", "{{pod}}")], "bytes", w=8)
    d.write(os.path.join(OUT, "unifi-pipeline.json"))


def command_center():
    d = Dashboard("unifi-command-center", "UniFi / Command center",
                  "What needs attention right now: pipeline status, traffic, security events and recent problems.", BASE, refresh="5m", time="now-1h")
    F = lambda extra="": 'unifi_exporter_flows_total{type="flow"%s}' % extra
    E = lambda extra: "unifi_exporter_cef_events_total{%s}" % extra
    d.row("Now")
    d.stat("Pipeline", PROM, "min((timestamp(unifi_exporter_last_message_timestamp_seconds) - unifi_exporter_last_message_timestamp_seconds) and (unifi_exporter_last_message_timestamp_seconds > 0))", "s",
           thresholds(("green", None), ("orange", 120), ("red", 600)), "Time between the last log and the latest scrape, for the busiest pod. See UniFi / Pipeline.", w=4)
    d.stat("Flows per second", PROM, f"sum(rate({F()}[{R}]))", "ops", w=4, color="blue")
    d.stat("Blocked inbound", PROM, f'sum(increase({F(", direction=\"inbound\", action=\"deny\"")}[$__range]))', "short",
           description="Inbound flows the firewall denied, over the selected time range.", w=4)
    d.stat("Threats blocked", PROM, f'sum(increase({E("event_name=~\"Threat Detected.*\"")}[$__range]))', "short",
           thresholds(("green", None), ("orange", 1), ("red", 10)), "Intrusion prevention events.", w=4)
    d.stat("Config changes", PROM, f'sum(increase({E("event_name=~\"Config Modified|Admin Made Config Changes\"")}[$__range]))', "short",
           description="Changes made in UniFi.", w=4)
    d.stat("Device errors", LOKI, 'sum(count_over_time({job="$job", type="generic", level=~"error|critical|alert|emergency"}[$__range]))', "short",
           thresholds(("green", None), ("orange", 1), ("red", 50)), "Error or worse logs from UniFi devices.", w=4)
    d.stat("Clients connected", PROM, f'sum(increase({E("event_name=~\".*Client Connected\"")}[$__range]))', "short", w=4, color="green")
    d.stat("Clients disconnected", PROM, f'sum(increase({E("event_name=~\".*Client Disconnected\"")}[$__range]))', "short", w=4, color="orange")
    d.stat("Clients roamed", PROM, f'sum(increase({E("event_name=~\".*Roam.*\"")}[$__range]))', "short", w=4, color="purple")
    d.stat("DNS blocks", PROM, "sum(increase(unifi_exporter_dns_filter_events_total[$__range]))", "short", description="Domains blocked by the gateway's DNS filter.", w=4)
    d.stat("DHCP leases", PROM, 'sum(increase(unifi_exporter_dhcp_messages_total{message="DHCPACK"}[$__range]))', "short",
           description="Leases granted or renewed.", w=4)
    d.stat("Parse failures", PROM, 'sum(increase(unifi_exporter_messages_total{result="failed"}[$__range]))', "short", GOOD, w=4)
    d.row("Activity")
    d.timeseries("Flows per second by direction", PROM, [(f"sum by (direction) (rate({F()}[{R}]))", "{{direction}}")], "ops", stack=True,
                 description="Counts of logged firewall flows, not bandwidth.")
    d.timeseries("Allowed and denied", PROM, [(f"sum by (action) (rate({F()}[{R}]))", "{{action}}")], "ops",
                 overrides=colors({"deny": DENY, "permit": PERMIT}))
    d.timeseries("UniFi events by category", PROM, [(f"sum by (category) (rate(unifi_exporter_cef_events_total[{R}]))", "{{category}}")], "ops", stack=True)
    d.row("Attention")
    fw = lambda extra: FW + ", " + extra + "}"
    d.top("Blocked inbound by source", LOKI,
          f'sort_desc(topk(10, sum by (source_organization, source_country) (count_over_time({fw("direction=\"inbound\", action=\"deny\"")}[$__range]))))',
          "{{source_organization}} ({{source_country}})", description="Who the firewall is turning away most.", color=DENY)
    d.top("Blocked inbound by service", LOKI,
          f'sort_desc(topk(10, sum by (destination_service, destination_port) (count_over_time({fw("direction=\"inbound\", action=\"deny\"")}[$__range]))))',
          "{{destination_service}} {{destination_port}}", description="What they are trying to reach.", color=WARN)
    d.top("Busiest clients", LOKI,
          f'sort_desc(topk(10, sum by (source_ip) (count_over_time({fw("direction=~\"outbound|internal\"")}[$__range]))))',
          "{{source_ip}}", description="Internal addresses starting the most logged flows.")
    d.logs("Recent UniFi events needing a look", '{job="$job", type="cef", level=~"%s"} | json message="message" | line_format "{{.event_name}}: {{.message}}"' % LEVELS_BAD,
           "UniFi events with warning severity or worse.", w=12, h=12)
    d.logs("Recent device errors", '{job="$job", type="generic", level=~"error|critical|alert|emergency"} | json message="message" | line_format "{{.service_name}} {{.message}}"',
           "Logs from UniFi devices with error severity or worse.", w=12, h=12)
    d.write(os.path.join(OUT, "unifi-command-center.json"))


def traffic():
    d = Dashboard("unifi-traffic", "UniFi / Traffic",
                  "Who is talking to what. Counts of logged firewall flows (connections that rules chose to log), not bandwidth.",
                  BASE + [metric_variable("direction", "Direction", 'label_values(unifi_exporter_flows_total{type="flow"}, direction)'),
                          metric_variable("action", "Action", 'label_values(unifi_exporter_flows_total{type="flow"}, action)'),
                          metric_variable("source_zone", "From zone", 'label_values(unifi_exporter_flows_total{type="flow"}, source_zone)'),
                          metric_variable("destination_zone", "To zone", 'label_values(unifi_exporter_flows_total{type="flow"}, destination_zone)'),
                          metric_variable("protocol", "Protocol", 'label_values(unifi_exporter_flows_total{type="flow"}, protocol)'),
                          textbox("source_ip", "Source IP (regex)"), textbox("destination_ip", "Destination IP (regex)"),
                          textbox("destination_port", "Destination port (regex)")], refresh="5m", time="now-1h")
    S = 'type="flow", direction=~"$direction", action=~"$action", source_zone=~"$source_zone", destination_zone=~"$destination_zone", protocol=~"$protocol"'
    F = lambda extra="": "unifi_exporter_flows_total{%s%s}" % (S, extra)
    LS = ('direction=~"$direction", action=~"$action", source_zone=~"$source_zone", destination_zone=~"$destination_zone", '
          'protocol=~"$protocol"')
    L = lambda extra="": FW + ", type=\"flow\", " + LS + extra + "}"
    d.row("Overview")
    d.stat("Flows", PROM, f"sum(increase({F()}[$__range]))", w=4, h=5, color="text", big=True)
    d.stat("Permitted", PROM, f'sum(increase({F(", action=\"permit\"")}[$__range]))', w=4, h=5, color="green", big=True)
    d.stat("Denied", PROM, f'sum(increase({F(", action=\"deny\"")}[$__range]))', w=4, h=5, color="red", big=True)
    d.stat("Inbound", PROM, f'sum(increase({F(", direction=\"inbound\"")}[$__range]))', w=4, h=5, color="purple", big=True)
    d.stat("Outbound", PROM, f'sum(increase({F(", direction=\"outbound\"")}[$__range]))', w=4, h=5, color="blue", big=True)
    d.stat("Internal", PROM, f'sum(increase({F(", direction=\"internal\"")}[$__range]))', w=4, h=5, color="yellow", big=True)
    d.timeseries("Flows per second by direction", PROM, [(f"sum by (direction) (rate({F()}[{R}]))", "{{direction}}")], "ops", stack=True)
    d.timeseries("Flows per second by action", PROM, [(f"sum by (action) (rate({F()}[{R}]))", "{{action}}")], "ops",
                 overrides=colors({"deny": DENY, "permit": PERMIT}))
    d.timeseries("Flows per second by protocol", PROM, [(f"sum by (protocol) (rate({F()}[{R}]))", "{{protocol}}")], "ops", stack=True)
    d.timeseries("Busiest zone pairs", PROM, [(f"topk(8, sum by (source_zone, destination_zone) (rate({F()}[{R}])))", "{{source_zone}} to {{destination_zone}}")], "ops")
    d.row("Zones")
    d.matrix("Flows between zones", PROM, f"sum by (source_zone, destination_zone) (increase({F()}[$__range]))", "source_zone", "destination_zone",
             "Rows are where traffic comes from, columns where it goes.", w=24, h=9)
    d.top("Flows by VLAN or interface", LOKI, f'sort_desc(topk(15, sum by (source_interface) (count_over_time({L()}[$__range]))))', "{{source_interface}}",
          "The interface the flow came in on. Bridges show as VLAN numbers.", w=12, h=9)
    d.pie("Flows by service", LOKI, f'sum by (destination_service) (count_over_time({L()} | destination_service != ""[$__range]))', "{{destination_service}}",
          "Well-known destination ports by name.", w=12, h=9)
    d.row("Where")
    d.map("Where flows go and come from", [("Source", L(', source_country=~".+"'), "source_latitude", "source_longitude", "purple"),
                                          ("Destination", L(', destination_country=~".+"'), "destination_latitude", "destination_longitude", "blue")],
          "Recent flows with a known location (the latest 3000 per layer). Purple is where they come from, blue where they go.", w=24, h=14)
    d.row("Who")
    d.top("Destination networks (outbound)", LOKI,
          f'sort_desc(topk(10, sum by (destination_organization) (count_over_time({FW}, type="flow", direction="outbound"' + '}[$__range]))))',
          "{{destination_organization}}", "Which organisations your network talks to most.")
    d.top("Busiest internal addresses", LOKI,
          f'sort_desc(topk(10, sum by (source_ip) (count_over_time({FW}, type="flow", direction=~"outbound|internal"' + '}[$__range]))))',
          "{{source_ip}}")
    d.top("Busiest destination ports", LOKI,
          f'sort_desc(topk(10, sum by (destination_port, destination_service) (count_over_time({L()}[$__range]))))',
          "{{destination_service}} {{destination_port}}")
    d.row("Port forwards")
    d.top("Hits by rule", PROM, "sort_desc(sum by (rule) (increase(unifi_exporter_port_forwards_total{type=\"DNAT\"}[$__range])))", "{{rule}}",
          "Inbound connections to each port forward.", w=8)
    d.timeseries("Port forward hits per second", PROM, [(f'sum by (rule) (rate(unifi_exporter_port_forwards_total{{type="DNAT"}}[{R}]))', "{{rule}}")], "ops", w=16)
    d.row("Flow log")
    d.logs("Flows", L() + ' | source_ip=~"$source_ip" | destination_ip=~"$destination_ip" | destination_port=~"$destination_port"'
           ' | line_format "{{.source_ip}} port {{.source_port}} to {{.destination_ip}} port {{.destination_port}} {{.protocol}} {{.action}} {{.direction}} ({{.source_zone}} to {{.destination_zone}})"',
           "Filtered by the variables above. The address and port boxes take regular expressions.", h=16)
    d.write(os.path.join(OUT, "unifi-traffic.json"))


def security():
    d = Dashboard("unifi-security", "UniFi / Security", "What is hitting the network, and what the firewall, intrusion prevention and DNS filter did about it.", BASE, refresh="5m", time="now-1h")
    F = lambda extra: "unifi_exporter_flows_total{type=\"flow\"%s}" % extra
    INB = ', direction="inbound", action="deny"'
    fw = lambda extra: FW + ", " + extra + "}"
    BLOCKED = fw('direction="inbound", action="deny"')
    d.row("Summary")
    d.stat("Blocked inbound flows", PROM, f"sum(increase({F(INB)}[$__range]))", description="Inbound flows the firewall denied.", w=4)
    d.stat("Threats blocked", PROM, 'sum(increase(unifi_exporter_cef_events_total{event_name=~"Threat Detected.*"}[$__range]))', "short",
           thresholds(("green", None), ("orange", 1), ("red", 10)), "Intrusion prevention events.", w=4)
    d.stat("Port forward hits", PROM, 'sum(increase(unifi_exporter_port_forwards_total{type="DNAT"}[$__range]))', "short",
           description="Inbound connections that reached a port forward.", w=4)
    d.stat("DNS blocks", PROM, "sum(increase(unifi_exporter_dns_filter_events_total[$__range]))", "short", w=4)
    d.stat("Logins to UniFi", PROM, 'sum(increase(unifi_exporter_cef_events_total{event_name=~"Admin Accessed.*|Network Accessed"}[$__range]))', "short", w=4)
    d.stat("Config changes", PROM, 'sum(increase(unifi_exporter_cef_events_total{event_name=~"Config Modified|Admin Made Config Changes"}[$__range]))', "short", w=4)
    d.timeseries("Blocked inbound flows per second", PROM, [(f"sum by (destination_zone) (rate({F(INB)}[{R}]))", "to {{destination_zone}}")], "ops", stack=True)
    d.timeseries("Inbound flows: allowed and denied", PROM,
                 [(f'sum by (action) (rate({F(", direction=\"inbound\"")}[{R}]))', "{{action}}")], "ops",
                 overrides=colors({"deny": DENY, "permit": PERMIT}))
    d.row("Who is knocking")
    d.top("By country", LOKI, f'sort_desc(topk(10, sum by (source_country) (count_over_time({BLOCKED}[$__range]))))', "{{source_country}}", color=DENY)
    d.top("By network owner", LOKI, f'sort_desc(topk(10, sum by (source_organization) (count_over_time({BLOCKED}[$__range]))))', "{{source_organization}}", color=DENY)
    d.top("By service attempted", LOKI, f'sort_desc(topk(10, sum by (destination_service, destination_port) (count_over_time({BLOCKED}[$__range]))))',
          "{{destination_service}} {{destination_port}}", color=WARN)
    d.table("Repeat offenders", LOKI,
            f'topk(25, sum by (source_ip, source_country, source_organization) (count_over_time({BLOCKED}[$__range])))',
            {"source_ip": "Address", "source_country": "Country", "source_organization": "Network owner", "Value": "Blocked flows"},
            "The addresses the firewall blocked most in the selected time range.", w=14, h=11)
    d.map("Where blocked flows come from", [("Blocked sources", BLOCKED.replace("}", ', source_country=~".+"}'), "source_latitude", "source_longitude", "red")],
          "Recent blocked inbound flows with a known location (the latest 3000).", w=10, h=11)
    d.row("Reaching your network")
    d.top("Port forward hits by country", LOKI,
          f'sort_desc(topk(10, sum by (source_country) (count_over_time({FW}, type="portforward", portforward_type="DNAT"' + '}[$__range]))))',
          "{{source_country}}", "Where the traffic that reaches your port forwards comes from.", color=WARN)
    d.top("Port forward hits by rule", PROM, 'sort_desc(sum by (rule) (increase(unifi_exporter_port_forwards_total{type="DNAT"}[$__range])))', "{{rule}}", color=WARN)
    d.top("Port forward hits by network owner", LOKI,
          f'sort_desc(topk(10, sum by (source_organization) (count_over_time({FW}, type="portforward", portforward_type="DNAT"' + '}[$__range]))))',
          "{{source_organization}}", color=WARN)
    d.row("Intrusion prevention")
    d.timeseries("Threat events by name", PROM, [(f"sum by (event_name) (increase(unifi_exporter_cef_events_total{{event_name=~\"Threat Detected.*\"}}[{R}]))", "{{event_name}}")], "short", stack=True, w=8, h=9)
    d.logs("Recent threats", '{job="$job", type="cef", event_name=~"Threat Detected.*"} | line_format "{{.ips_signature}} | {{.source_ip}} to {{.destination_ip}} port {{.destination_port}}"', "Signature, risk, source and policy are in each entry.", w=16, h=9)
    d.row("DNS filter")
    d.timeseries("Blocks by category", PROM, [(f"sum by (category) (increase(unifi_exporter_dns_filter_events_total[{R}]))", "{{category}}")], "short", stack=True, w=8)
    d.top("Most blocked domains", LOKI, 'sort_desc(topk(10, sum by (dns_domain) (count_over_time({job="$job", dns_event_type!=""}[$__range]))))', "{{dns_domain}}", w=8, color=WARN)
    d.top("Clients hitting the filter", LOKI, 'sort_desc(topk(10, sum by (client_ip) (count_over_time({job="$job", dns_event_type!=""}[$__range]))))', "{{client_ip}}", w=8)
    d.write(os.path.join(OUT, "unifi-security.json"))


if __name__ == "__main__":
    for build in (pipeline, command_center, traffic, security):
        build()
