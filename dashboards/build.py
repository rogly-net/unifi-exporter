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
    d.stat("Last log received", PROM, f"min(unifi_exporter_last_message_age_seconds{{{P}}})", "s",
           thresholds(("green", None), ("orange", 120), ("red", 600)), "Seconds between the last log and the latest scrape, for the busiest pod. The exporter works it out at the scrape, so the scrape interval does not add to it.", w=4)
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
    d.row("API poller")
    d.stat("API poller", PROM, "min(unifi_api_up)", "short", description="Whether every part of the UniFi API poller reached the console on its last try.",
           w=4, mappings=[{"type": "value", "options": {"1": {"text": "OK", "color": "green", "index": 0}, "0": {"text": "Failing", "color": "red", "index": 1}}}], color_mode="background", big=True)
    d.stat("Leader replicas", PROM, "sum(unifi_poller_leader)", "short", thresholds(("red", None), ("green", 1), ("red", 2)),
           "Poller replicas reporting data. It should be one; zero means no data is being reported, two should only last a moment during a handover.", w=4, big=True)
    d.stat("Last API success", PROM, "max(time() - max by (source) (unifi_api_last_success_timestamp_seconds))", "s", thresholds(("green", None), ("orange", 120), ("red", 600)),
           "Age of the oldest successful poll of any part of the API. The slowest parts are polled every few minutes, so a few minutes is normal.", w=4, big=True, decimals=0)
    d.stat("API errors", PROM, "sum(increase(unifi_api_poll_errors_total[$__range]))", "short", GOOD, "Polls of the UniFi API that failed, over the selected time range.", w=4, big=True)
    d.timeseries("API poll time", PROM, [("max by (source) (unifi_api_poll_duration_seconds)", "{{source}}")], "s", w=8, description="How long each part of the API took on its last poll.")
    d.timeseries("API poll errors", PROM, [(f"sum by (source) (increase(unifi_api_poll_errors_total[{R}]))", "{{source}}")], "short", w=24,
                 description="Failed polls by part of the API.")
    d.row("Databases and resources")
    age = lambda metric: f"time() - min({metric}{{{P}}} > 0)"
    stale = thresholds(("green", None), ("orange", 14 * 86400), ("red", 30 * 86400))
    d.stat("GeoIP database age", PROM, age("unifi_exporter_geoip_database_timestamp_seconds"), "s", stale, "MaxMind updates it twice a week.", w=4)
    d.stat("ASN database age", PROM, age("unifi_exporter_asn_database_timestamp_seconds"), "s", stale, w=4)
    sel = f'namespace=~"$namespace", {P}, container="unifi-exporter"'
    d.timeseries("CPU", PROM, [(f"sum by (pod) (rate(container_cpu_usage_seconds_total{{{sel}}}[{R}]))", "{{pod}}")], "none", w=8, description="Cores in use.")
    d.timeseries("Memory", PROM, [(f"sum by (pod) (container_memory_working_set_bytes{{{sel}}})", "{{pod}}")], "decbytes", w=8)
    d.write(os.path.join(OUT, "unifi-pipeline.json"))


def command_center():
    d = Dashboard("unifi-command-center", "UniFi / Command Center",
                  "What needs attention right now: pipeline status, traffic, security events and recent problems.", BASE, refresh="5m", time="now-1h")
    F = lambda extra="": 'unifi_exporter_flows_total{type="flow"%s}' % extra
    E = lambda extra: "unifi_exporter_cef_events_total{%s}" % extra
    d.row("Now")
    d.stat("Pipeline", PROM, "min(unifi_exporter_last_message_age_seconds)", "s",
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
    d.row("Network health")
    d.stat("Site health", PROM, "min(unifi_subsystem_up)", "short", description="The console's own health check of the gateway, switches and Wi-Fi. See UniFi / Infrastructure.",
           w=4, h=4, mappings=[{"type": "value", "options": {"1": {"text": "OK", "color": "green", "index": 0}, "0": {"text": "Problem", "color": "red", "index": 1}}}], color_mode="background", big=True)
    d.stat("Devices down", PROM, "count(unifi_device_up == 0) or vector(0)", "short", GOOD, "Devices the console cannot reach.", w=4, h=4, big=True)
    d.stat("Connections down", PROM, "count(unifi_wan_up == 0) or vector(0)", "short", thresholds(("green", None), ("orange", 1)),
           "Internet connections without a link. See UniFi / Internet.", w=4, h=4, big=True)
    d.stat("Updates available", PROM, "sum(unifi_device_upgradable)", "short", thresholds(("green", None), ("orange", 1)), "Devices with a firmware update waiting.", w=4, h=4, big=True)
    d.stat("Internet latency", PROM, "max(unifi_internet_latency_ms)", "ms", thresholds(("green", None), ("orange", 50), ("red", 150)), "Latency to the internet as measured by the gateway.",
           w=4, h=4, big=True, spark=True, decimals=0)
    d.stat("Wi-Fi experience", PROM, "avg(unifi_client_satisfaction_ratio)", "percentunit", RATIO_LOW_IS_BAD, "Average of UniFi's experience score of the Wi-Fi clients. See UniFi / Wi-Fi Quality.",
           w=4, h=4, big=True, decimals=0)
    d.row("Activity")
    d.timeseries("Flows per second by direction", PROM, [(f"sum by (direction) (rate({F()}[{R}]))", "{{direction}}")], "ops", stack=True,
                 description="Counts of logged firewall flows, not bandwidth.")
    d.timeseries("Allowed and denied", PROM, [(f"sum by (action) (rate({F()}[{R}]))", "{{action}}")], "ops",
                 overrides=colors({"deny": DENY, "permit": PERMIT}))
    d.timeseries("UniFi events by category", PROM, [(f'sum by (category) (rate(unifi_exporter_cef_events_total{{category!=""}}[{R}]))', "{{category}}")], "ops", stack=True)
    cl = lambda name: f'sum(increase({E("event_name=~\"%s\"" % name)}[{R}]))'
    d.timeseries("Clients connecting, leaving and roaming", PROM,
                 [(cl(".*Client Connected"), "connected"), (cl(".*Client Disconnected"), "disconnected"), (cl(".*Roam.*"), "roamed")], "short",
                 description="Wi-Fi client events in each interval.",
                 overrides=colors({"connected": PERMIT, "disconnected": WARN, "roamed": "purple"}))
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
           "UniFi events with warning severity or worse.", h=12)
    d.logs("Recent device errors", '{job="$job", type="generic", level=~"error|critical|alert|emergency"} | json message="message" | line_format "{{.service_name}} {{.message}}"',
           "Logs from UniFi devices with error severity or worse.", h=12)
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
    d = Dashboard("unifi-security", "UniFi / Security", "What is hitting the network and what the firewall, intrusion prevention and DNS filter did about it, and who changed the configuration or signed in.", BASE, refresh="5m", time="now-1h")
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
    d.timeseries("Threat events by name", PROM, [(f"sum by (event_name) (increase(unifi_exporter_cef_events_total{{event_name=~\"Threat Detected.*\"}}[{R}]))", "{{event_name}}")], "short", stack=True, w=24, h=9)
    d.logs("Recent threats", '{job="$job", type="cef", event_name=~"Threat Detected.*"} | line_format "{{.ips_signature}} | {{.source_ip}} to {{.destination_ip}} port {{.destination_port}}"', "Signature, risk, source and policy are in each entry.", h=9)
    d.row("DNS filter")
    d.timeseries("Blocks by category", PROM, [(f"sum by (category) (increase(unifi_exporter_dns_filter_events_total[{R}]))", "{{category}}")], "short", stack=True, w=8)
    d.top("Most blocked domains", LOKI, 'sort_desc(topk(10, sum by (dns_domain) (count_over_time({job="$job", dns_event_type!=""}[$__range]))))', "{{dns_domain}}", w=8, color=WARN)
    d.top("Clients hitting the filter", LOKI, 'sort_desc(topk(10, sum by (client_ip) (count_over_time({job="$job", dns_event_type!=""}[$__range]))))', "{{client_ip}}", w=8)
    audit_panels(d)
    d.write(os.path.join(OUT, "unifi-security.json"))


CEF = '{job="$job", type="cef"'  # an open selector, like FW
CLIENT_EVENTS = 'event_name=~".*Client.*"'
CHANGES = 'event_name=~"Config Modified|Config Removed|Admin Made Config Changes"'
ACCESS = 'event_name=~"Admin Accessed.*|Network Accessed"'
ERRORS = "error|critical|alert|emergency"
LOKI_STEP = "$__auto"


def client_events(d):
    """The log-based client activity, added to the Wi-Fi Quality dashboard below the API panels. Needs the $client variable."""
    E = lambda name: 'sum(increase(unifi_exporter_cef_events_total{event_name=~"%s"}[$__range]))' % name
    d.row("Client activity from the logs")
    d.stat("Wi-Fi connects", PROM, E("WiFi Client Connected|New WiFi Client Connected"), "short", w=6, h=5, color="green", big=True)
    d.stat("Wi-Fi disconnects", PROM, E("WiFi Client Disconnected"), "short", w=6, h=5, color="orange", big=True)
    d.stat("Roams", PROM, E("WiFi Client Roamed"), "short", description="A client moving from one access point to another.", w=6, h=5, color="purple", big=True)
    d.stat("DHCP leases", PROM, 'sum(increase(unifi_exporter_dhcp_messages_total{message="DHCPACK"}[$__range]))', "short",
           description="Addresses granted or renewed.", w=6, h=5, color="text", big=True)
    d.timeseries("Client events", PROM, [(f'sum by (event_name) (increase(unifi_exporter_cef_events_total{{{CLIENT_EVENTS}}}[{R}]))', "{{event_name}}")],
                 "short", stack=True, bars=True, w=16)
    d.timeseries("DHCP messages", PROM, [(f"sum by (message) (increase(unifi_exporter_dhcp_messages_total[{R}]))", "{{message}}")], "short",
                 stack=True, bars=True, w=8, description="DHCPACK is a lease granted. Many DHCPDISCOVER or DHCPNAK mean clients are struggling to get an address.")
    d.row("Where clients connect")
    JOINS = CEF + ', event_name=~"WiFi Client Connected|New WiFi Client Connected"} |~ "(?i)$client"'
    ALLWIFI = CEF + ', event_name=~"WiFi Client.*"} |~ "(?i)$client"'
    d.top("Connections by network", LOKI, f'sort_desc(topk(10, sum by (wifi_name) (count_over_time({JOINS}[$__range]))))', "{{wifi_name}}",
          "Wi-Fi names, by how many connections they received.", w=6)
    d.pie("Connections by band", LOKI, f'sum by (wifi_band) (count_over_time({JOINS}[$__range]))', "{{wifi_band}}", "2.4, 5 and 6 GHz.", w=6)
    d.top("Connections by access point", LOKI,
          f'sort_desc(topk(10, sum by (ap) (count_over_time({JOINS} | json ap="connected_to_device_name"[$__range]))))', "{{ap}}", w=6)
    d.top("Connections by channel", LOKI, f'sort_desc(topk(10, sum by (wifi_band, wifi_channel) (count_over_time({JOINS}[$__range]))))',
          "{{wifi_band}} {{wifi_channel}}", w=6)
    d.timeseries("Signal strength at connect", LOKI,
                 [(f'avg by (ap) (avg_over_time({JOINS} | json ap="connected_to_device_name", rssi="wifi_rssi" | unwrap rssi [{LOKI_STEP}]))', "{{ap}}")],
                 "dBm", min_zero=False, w=12, description="Average signal of clients as they connected or roamed, per access point. Closer to 0 is stronger; weaker than -75 is poor.")
    d.top("Who roams most", LOKI,
          f'sort_desc(topk(10, sum by (who) (count_over_time({CEF}, event_name="WiFi Client Roamed"}} |~ "(?i)$client"'
          ' | label_format who="{{ default .client_ip (default .client_hostname .client_alias) }}"[$__range]))))', "{{who}}",
          "Clients that move between access points the most. A client that keeps roaming may sit between two of them.", w=6)
    d.top("Who connects most", LOKI,
          f'sort_desc(topk(10, sum by (who) (count_over_time({JOINS}'
          ' | label_format who="{{ default .client_ip (default .client_hostname .client_alias) }}"[$__range]))))', "{{who}}",
          "Clients with the most connections. A high number can mean a client that keeps dropping off.", w=6)
    d.row("DHCP")
    d.top("Most active DHCP clients", LOKI,
          'sort_desc(topk(10, sum by (client_hostname) (count_over_time({job="$job", dhcp_message="DHCPACK"} |~ "(?i)$client"[$__range]))))',
          "{{client_hostname}}", "Clients that renewed their lease most often.", w=24)
    d.logs("Recent DHCP", '{job="$job", dhcp_message=~"DHCP.*"} |~ "(?i)$client" | line_format "{{.dhcp_message}} {{.client_ip}} {{.client_hostname}}"',
           "Leases and requests from the gateway.", h=8)
    d.row("Client log")
    d.logs("Client events", CEF + f', {CLIENT_EVENTS}}} |~ "(?i)$client"' + ' | json message="message" | line_format "{{.event_name}}: {{.message}}"',
           "Connections, disconnections and roams. The Client box at the top filters the log-based panels.", h=12)


def device_logs(d):
    """The log-based device panels, added to the Infrastructure dashboard below the API panels. Needs the $hostname and $level variables."""
    D = '{job="$job", type="generic", hostname=~"$hostname", level=~"$level"}'
    DERR = '{job="$job", type="generic", hostname=~"$hostname", level=~"%s"}' % ERRORS
    DWARN = '{job="$job", type="generic", hostname=~"$hostname", level="warning"}'
    d.row("Device logs")
    d.stat("Device logs", LOKI, f"sum(count_over_time({D}[$__range]))", "short", w=4, h=5, color="blue", big=True)
    d.stat("Errors", LOKI, f"sum(count_over_time({DERR}[$__range]))", "short", thresholds(("green", None), ("orange", 1), ("red", 50)), w=4, h=5, big=True,
           description="Error, critical, alert or emergency logs.")
    d.stat("Warnings", LOKI, f"sum(count_over_time({DWARN}[$__range]))", "short", w=4, h=5, color="orange", big=True)
    d.stat("Devices reporting", LOKI, f"count(sum by (hostname) (count_over_time({D}[$__range])))", "short", w=4, h=5, color="green", big=True,
           description="Devices that sent a log in the selected range.")
    d.stat("Internet outages", PROM, 'sum(increase(unifi_exporter_cef_events_total{event_name=~"Internet Down|Temporary Internet Disconnection|Multiple Internet Disconnections"}[$__range]))',
           "short", GOOD, "Internet down or disconnection events from UniFi.", w=4, h=5, big=True)
    d.stat("Channel changes", PROM, 'sum(increase(unifi_exporter_cef_events_total{event_name="AP Channel Change"}[$__range]))', "short",
           description="Access points moving to another channel.", w=4, h=5, color="purple", big=True)
    d.timeseries("Logs per second by device", LOKI, [(f"sum by (hostname) (rate({D}[{LOKI_STEP}]))", "{{hostname}}")], "ops", stack=True, bars=True)
    d.timeseries("Errors and warnings by service", LOKI,
                 [(f'sum by (service_name) (count_over_time({{job="$job", type="generic", hostname=~"$hostname", level=~"warning|{ERRORS}"}}[{LOKI_STEP}]))', "{{service_name}}")],
                 "short", stack=True, bars=True)
    d.row("Which devices and services log the most")
    d.top("Noisiest services", LOKI, f"sort_desc(topk(10, sum by (hostname, service_name) (count_over_time({D}[$__range]))))", "{{hostname}} {{service_name}}",
          "Which service on which device logs the most.", w=8)
    d.top("Most errors", LOKI, f"sort_desc(topk(10, sum by (hostname, service_name) (count_over_time({DERR}[$__range]))))", "{{hostname}} {{service_name}}",
          "Where the errors come from.", w=8, color=DENY)
    d.top("Most warnings", LOKI, f"sort_desc(topk(10, sum by (hostname, service_name) (count_over_time({DWARN}[$__range]))))", "{{hostname}} {{service_name}}",
          w=8, color=WARN)
    d.row("Device and internet events from UniFi")
    d.timeseries("Events by name", PROM,
                 [(f'sum by (event_name) (increase(unifi_exporter_cef_events_total{{category=~"Internet and WAN|UniFi Devices|Software Updates"}}[{R}]))', "{{event_name}}")],
                 "short", stack=True, bars=True, w=24, description="Internet drops, access point changes and updates reported by UniFi.")
    d.logs("Recent device and internet events", CEF + ', category=~"Internet and WAN|UniFi Devices|Software Updates"} | json message="message" | line_format "{{.event_name}}: {{.message}}"',
           "What UniFi said happened.", h=8)
    d.row("Wired clients from the logs")
    wired = lambda name: 'sum(increase(unifi_exporter_cef_events_total{event_name=~"%s"}[$__range]))' % name
    d.stat("Wired connects", PROM, wired("Wired Client Connected"), "short", w=6, h=5, color="blue", big=True)
    d.stat("Wired disconnects", PROM, wired("Wired Client Disconnected"), "short", w=6, h=5, color="yellow", big=True)
    d.timeseries("Wired client events", PROM, [(f'sum by (event_name) (increase(unifi_exporter_cef_events_total{{event_name=~"Wired Client.*"}}[{R}]))', "{{event_name}}")],
                 "short", stack=True, bars=True, w=12, h=5, description="Wired clients connecting and disconnecting.")
    d.row("Errors and warnings log")
    d.logs("Errors and warnings", f'{{job="$job", type="generic", hostname=~"$hostname", level=~"warning|{ERRORS}"}}'
           ' | json message="message" | line_format "{{.hostname}} {{.service_name}}: {{.message}}"',
           "Warning or worse from the devices selected above.", h=14)


def audit_panels(d):
    """Who changed the configuration and who signed in, added to the Security dashboard below the firewall, intrusion prevention and DNS panels."""
    E = lambda name: 'sum(increase(unifi_exporter_cef_events_total{event_name=~"%s"}[$__range]))' % name
    d.row("Configuration changes and sign-ins")  # the totals of both are in the summary at the top
    d.stat("Config removals", PROM, E("Config Removed"), "short", w=3, h=7, color="red", big=True)
    d.stat("Updates", PROM, 'sum(increase(unifi_exporter_cef_events_total{category="Software Updates"}[$__range]))', "short", w=3, h=7, color="purple", big=True,
           description="Device, network and application updates.")
    d.timeseries("Audit events", PROM, [(f'sum by (event_name) (increase(unifi_exporter_cef_events_total{{category="Audit"}}[{R}]))', "{{event_name}}")],
                 "short", stack=True, bars=True, w=18, h=7)
    d.row("Who changed what, and who signed in")
    d.top("Changes by admin", LOKI, f'sort_desc(topk(10, sum by (admin) (count_over_time({CEF}, {CHANGES}}}[$__range]))))', "{{admin}}", w=6, color=WARN)
    d.top("Changes by setting area", LOKI, f'sort_desc(topk(10, sum by (section) (count_over_time({CEF}, {CHANGES}}} | json section="settings_section"[$__range]))))',
          "{{section}}", "Which part of UniFi was changed.", w=6, color=WARN)
    d.top("Sign-ins by admin", LOKI, f'sort_desc(topk(10, sum by (admin) (count_over_time({CEF}, {ACCESS}}}[$__range]))))', "{{admin}}", w=6)
    d.top("Sign-ins by method", LOKI, f'sort_desc(topk(10, sum by (access_method) (count_over_time({CEF}, {ACCESS}}}[$__range]))))', "{{access_method}}",
          "The web, the app or the console's IP.", w=6)
    d.logs("Configuration changes", CEF + f', {CHANGES}}}' + ' | json section="settings_section", entry="settings_entry", changes="settings_changes"'
           ' | line_format "{{.admin}}: {{.section}} / {{.entry}} {{.changes}}"',
           "Each change with the setting and what it was changed to.", h=12)
    d.logs("Sign-ins", CEF + f', {ACCESS}}}' + ' | line_format "{{.admin}} via {{.access_method}} from {{.source_ip}}"', "Who signed in, how, and from where.", h=12)


def explorer():
    types = ["cef", "generic", "portforward", "syslog", "flow"]
    kind = {"type": "custom", "name": "type", "label": "Type", "query": ",".join(types), "multi": True, "includeAll": True, "allValue": ".*",
            "current": {"text": ["cef", "generic"], "value": ["cef", "generic"]}, "options": [],
            "description": "flow and portforward are the firewall logs, which are most of the volume; selecting them over a long range is heavy for Loki."}
    d = Dashboard("unifi-logs", "UniFi / Log Explorer", "Search every log the exporter sends. Flow and port forward logs are left out by default because there are so many.",
                  BASE + [kind, label_variable("hostname", "Device"), label_variable("service_name", "Service"), label_variable("level", "Level"),
                          textbox("search", "Search text (regex)", "")], refresh="5m", time="now-1h")
    S = '{job="$job", type=~"$type", hostname=~"$hostname", service_name=~"$service_name", level=~"$level"} |~ "(?i)$search"'
    d.row("Volume")
    d.stat("Logs", LOKI, f"sum(count_over_time({S}[$__range]))", "short", w=6, h=5, color="blue", big=True)
    d.stat("Errors and worse", LOKI, f'sum(count_over_time({S} | level=~"{ERRORS}"[$__range]))', "short", thresholds(("green", None), ("orange", 1), ("red", 100)),
           w=6, h=5, big=True)
    d.top("Busiest devices", LOKI, f"sort_desc(topk(8, sum by (hostname) (count_over_time({S}[$__range]))))", "{{hostname}}", w=6, h=5)
    d.top("Busiest services", LOKI, f"sort_desc(topk(8, sum by (service_name) (count_over_time({S}[$__range]))))", "{{service_name}}", w=6, h=5)
    d.timeseries("Logs by type", LOKI, [(f"sum by (type) (count_over_time({S}[{LOKI_STEP}]))", "{{type}}")], "short", stack=True, bars=True)
    d.timeseries("Logs by level", LOKI, [(f"sum by (level) (count_over_time({S}[{LOKI_STEP}]))", "{{level}}")], "short", stack=True, bars=True,
                 overrides=colors({"error": "red", "critical": "dark-red", "alert": "dark-red", "emergency": "dark-red", "warning": "orange", "notice": "blue",
                                   "informational": "green", "debug": "purple"}))
    d.row("Logs")
    d.logs("Logs", S, "Newest first. Click a line to see its fields; the filters at the top narrow it down.", h=22)
    d.write(os.path.join(OUT, "unifi-logs.json"))


# ---- Dashboards from the UniFi API poller (metrics prefixed unifi_) ----
BANDS = {"ng": "2.4 GHz", "na": "5 GHz", "6e": "6 GHz"}
API_BASE = [datasource_variable("metrics", "Metrics", "prometheus")]
UP_DOWN = [{"type": "value", "options": {"1": {"text": "Up", "color": "green", "index": 0}, "0": {"text": "Down", "color": "red", "index": 1}}}]
YES_NO = [{"type": "value", "options": {"1": {"text": "Update", "color": "orange", "index": 0}, "0": {"text": "–", "color": "text", "index": 1}}}]
RATIO_LOW_IS_BAD = thresholds(("red", None), ("orange", 0.7), ("green", 0.9))
RATIO_HIGH_IS_BAD = thresholds(("green", None), ("orange", 0.5), ("red", 0.8))
SIGNAL = thresholds(("red", None), ("orange", -75), ("green", -67))


def per_second(metric, selector=""):
    return f"rate({metric}{{{selector}}}[{R}])"


def internet():
    d = Dashboard("unifi-internet", "UniFi / Internet", "The internet connections: link, speed, latency, availability and the last speed test, from the UniFi API.",
                  API_BASE + [metric_variable("wan", "Connection", "label_values(unifi_wan_up, wan)")], refresh="1m", time="now-1h")
    W = 'wan=~"$wan"'
    down = f"sum by (wan) ({per_second('unifi_wan_receive_bytes_total', W)}) * 8"
    up = f"sum by (wan) ({per_second('unifi_wan_transmit_bytes_total', W)}) * 8"
    d.row("Right now")
    d.stat("Connections", PROM, f"max by (wan) (unifi_wan_up{{{W}}})", "short", description="Whether each internet connection has a link.",
           w=8, h=5, legend="{{wan}}", mappings=UP_DOWN, color_mode="background", big=True)
    d.stat("Latency", PROM, "max(unifi_internet_latency_ms)", "ms", thresholds(("green", None), ("orange", 50), ("red", 150)), "Latency to the internet as measured by the gateway.",
           w=6, h=5, big=True, spark=True, decimals=0)
    d.stat("Download", PROM, f"sum({per_second('unifi_wan_receive_bytes_total', W)}) * 8", "si:bps", description="All the selected connections together.",
           w=5, h=5, color="blue", big=True, spark=True)
    d.stat("Upload", PROM, f"sum({per_second('unifi_wan_transmit_bytes_total', W)}) * 8", "si:bps", w=5, h=5, color="purple", big=True, spark=True)
    d.row("Load balancing")
    both = lambda f: f"{f('unifi_wan_receive_bytes_total')} + {f('unifi_wan_transmit_bytes_total')}"
    moved = f"sum by (wan) ({both(lambda m: f'increase({m}[$__range])')})"
    d.pie("Configured split", PROM, "max by (wan) (unifi_wan_load_balance_weight)", "{{wan}}",
          "How the gateway is set to share new connections, from the weights in its settings. A failover-only connection takes no share until another one is down.", w=6, h=9)
    d.pie("Actual split", PROM, moved, "{{wan}}",
          "Where the traffic actually went over the selected time range, downloads and uploads together. The gateway balances connections, not bytes, so a few large transfers can tilt it.",
          w=6, h=9, unit="decbytes")
    share = both(lambda m: f"rate({m}[{R}])")
    d.timeseries("Share of traffic by connection", PROM, [(f"100 * sum by (wan) ({share}) / scalar(sum({share}))", "{{wan}}")], "percent", stack=True, w=12, h=9,
                 description="Each connection's part of all the internet traffic, over time. With 50/50 weights this should hover around half each; a connection that went down drops to zero and its share moves to the others.")
    sh = lambda m: f"increase({m}[$__range])"
    total = both(sh)
    d.joined("Load balancing", PROM, [
        dict(expr="max by (wan, mode) (unifi_wan_load_balance_mode)", name=None),
        dict(expr="max by (wan) (unifi_wan_failover_priority)", name="Failover priority", unit="none"),
        dict(expr="100 * max by (wan) (unifi_wan_load_balance_weight) / scalar(sum(unifi_wan_load_balance_weight))", name="Configured share", unit="percent",
             cell="gauge", minimum=0, maximum=100),
        dict(expr=f"100 * sum by (wan) ({total}) / scalar(sum({total}))", name="Actual share", unit="percent", cell="gauge", minimum=0, maximum=100),
    ], "wan", labels={"mode": "Mode"},
        description="The configured share comes from the gateway's settings; the actual share is measured over the selected time range. Failover priority 1 is used first.",
        h=6, sort="Connection", descending=False)
    d.row("Traffic")
    d.timeseries("Download by connection", PROM, [(down, "{{wan}}")], "si:bps", stack=True, description="Received on each internet connection.")
    d.timeseries("Upload by connection", PROM, [(up, "{{wan}}")], "si:bps", stack=True, description="Sent on each internet connection.")
    d.timeseries("Latency by connection", PROM, [(f"max by (wan) (unifi_wan_latency_ms{{{W}}})", "{{wan}}"),
                                                  ("max(unifi_internet_latency_ms)", "gateway probe")], "ms", w=8,
                 description="Latency of each connection, and of the gateway's own probe to the internet.")
    d.timeseries("Availability", PROM, [(f"max by (wan) (unifi_wan_availability_ratio{{{W}}})", "{{wan}}")], "percentunit", w=8,
                 description="How much of the time the gateway could use each connection.")
    errors = " + ".join(per_second(f"unifi_wan_{d_}_{k}_total", W) for d_ in ("receive", "transmit") for k in ("errors", "dropped"))
    d.timeseries("Errors and drops", PROM, [(f"sum by (wan) ({errors})", "{{wan}}")], "pps", w=8, description="Packets with errors or dropped on each connection.")
    d.row("Speed tests")
    # only for connections that exist now, and not the unnamed series older versions reported
    seen = lambda metric: f'max by (wan) (last_over_time({metric}{{wan!=""}}[30d])) and on (wan) max by (wan) (unifi_wan_up)'
    d.joined("Last speed test by connection", PROM, [
        dict(expr="max by (wan) (unifi_wan_up)", name=None),
        dict(expr=seen("unifi_speedtest_download_mbps"), name="Download", unit="si:Mbps"),
        dict(expr=seen("unifi_speedtest_upload_mbps"), name="Upload", unit="si:Mbps"),
        dict(expr=seen("unifi_speedtest_ping_ms"), name="Ping", unit="ms"),
        dict(expr="time() - " + seen("unifi_speedtest_last_run_timestamp_seconds"), name="Ran", unit="s", cell="colour",
             steps=thresholds(("green", None), ("orange", 86400 * 14), ("red", 86400 * 60))),
    ], "wan", description="The last result for each connection. The gateway only keeps its latest test, so the poller remembers the others; "
                          "a connection with no result has not been tested since the poller started recording. An upload that failed is left blank. "
                          "Run a test on a connection from the console (Internet) to update its row.",
        w=18, h=6, sort="Connection", descending=False)
    d.stat("Probe drops", PROM, "max(unifi_internet_drops)", "short", GOOD, "Packets the gateway's internet probe lost.", w=6, h=6, big=True)
    d.timeseries("Download speed tests", PROM, [("max by (wan) (unifi_speedtest_download_mbps)", "{{wan}}")], "si:Mbps", w=12,
                 description="Each connection's last download test result over time; a step is a new test.")
    d.timeseries("Upload speed tests", PROM, [("max by (wan) (unifi_speedtest_upload_mbps)", "{{wan}}")], "si:Mbps", w=12,
                 description="Each connection's last upload test result over time; a step is a new test.")
    d.row("Connections")
    q = lambda expr, name, **kw: dict(expr=expr, name=name, **kw)
    by = lambda metric: f"max by (wan) ({metric}{{{W}}})"
    d.joined("Connections", PROM, [
        q(by("unifi_wan_up"), "Link", mappings=UP_DOWN, cell="colour"),
        q(by("unifi_wan_speed_mbps"), "Link speed", unit="si:Mbps"),
        q(by("unifi_wan_latency_ms"), "Latency", unit="ms"),
        q(by("unifi_wan_availability_ratio"), "Availability", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=RATIO_LOW_IS_BAD),
        q(down, "Download", unit="si:bps"), q(up, "Upload", unit="si:bps"),
        q(by("unifi_wan_receive_bytes_total"), "Received", unit="decbytes"), q(by("unifi_wan_transmit_bytes_total"), "Sent", unit="decbytes"),
    ], "wan", description="Received and sent are the totals since the gateway started counting.", h=6, sort="Connection", descending=False)
    d.write(os.path.join(OUT, "unifi-internet.json"))


def infrastructure():
    d = Dashboard("unifi-infrastructure", "UniFi / Infrastructure",
                  "The gateway, switches and access points. Current state, load, PoE and ports from the UniFi API come first; below are the devices' own logs and UniFi's device events.",
                  BASE + [metric_variable("device", "Device (API)", "label_values(unifi_device_up, device)"),
                          label_variable("hostname", "Device (logs)"), label_variable("level", "Log level")], refresh="1m", time="now-1h")
    V = 'device=~"$device"'
    d.row("Health")
    d.stat("Devices up", PROM, f"sum(unifi_device_up{{{V}}})", "short", w=4, h=5, color="green", big=True)
    d.stat("Devices down", PROM, f"count(unifi_device_up{{{V}}} == 0)", "short", GOOD, "Devices the console reports as not connected.", w=4, h=5, big=True)
    d.stat("Updates available", PROM, f"sum(unifi_device_upgradable{{{V}}})", "short", thresholds(("green", None), ("orange", 1)), "Devices with a firmware update waiting.", w=4, h=5, big=True)
    d.stat("Hottest", PROM, f"max(unifi_device_temperature_celsius{{{V}}})", "celsius", thresholds(("green", None), ("orange", 70), ("red", 85)), "The highest temperature any device reports.",
           w=4, h=5, big=True, decimals=0)
    d.stat("PoE draw", PROM, f"sum(unifi_device_poe_power_watts{{{V}}})", "watt", w=4, h=5, color="purple", big=True, spark=True, decimals=0, description="Power the switches give to their devices.")
    d.stat("Ports up", PROM, f"sum(unifi_port_up{{{V}}})", "short", w=4, h=5, color="blue", big=True)
    d.row("Devices")
    q = lambda expr, name, **kw: dict(expr=expr, name=name, **kw)
    by = lambda metric: f"max by (device) ({metric}{{{V}}})"
    d.joined("Devices", PROM, [
        q(f"max by (device, model, type, version, ip) (unifi_device_info{{{V}}})", None),
        q(by("unifi_device_up"), "Status", mappings=UP_DOWN, cell="colour"),
        q(by("unifi_device_uptime_seconds"), "Uptime", unit="s"),
        q(by("unifi_device_cpu_ratio"), "CPU", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=RATIO_HIGH_IS_BAD),
        q(by("unifi_device_memory_ratio"), "Memory", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=thresholds(("green", None), ("orange", 0.75), ("red", 0.9))),
        q(f"max by (device) (unifi_device_temperature_celsius{{{V}}})", "Temperature", unit="celsius"),
        q(by("unifi_device_clients"), "Clients"),
        q(by("unifi_device_upgradable"), "Firmware", mappings=YES_NO, cell="colour"),
    ], "device", labels={"device": "Device", "type": "Type", "model": "Model", "version": "Version", "ip": "Address"},
        description="One row per adopted device. Type is udm (gateway), usw (switch) or uap (access point).", h=10, sort="Device", descending=False)
    d.row("Load")
    d.timeseries("CPU", PROM, [(by("unifi_device_cpu_ratio"), "{{device}}")], "percentunit", w=8, description="CPU use of each device.")
    d.timeseries("Memory", PROM, [(by("unifi_device_memory_ratio"), "{{device}}")], "percentunit", w=8, description="Memory use of each device.")
    d.timeseries("Temperatures", PROM, [(f"max by (device, sensor) (unifi_device_temperature_celsius{{{V}}})", "{{device}} {{sensor}}")], "celsius", w=8, min_zero=False)
    d.timeseries("Clients per device", PROM, [(by("unifi_device_clients"), "{{device}}")], "short", stack=True, w=12, description="Clients connected to each switch or access point.")
    d.timeseries("Load average", PROM, [(f'max by (device) (unifi_device_load{{{V}, minutes="1"}})', "{{device}}")], "short", w=12, description="The one-minute load average.")
    d.timeseries("Fan speed", PROM, [(f"max by (device) (unifi_device_fan_level{{{V}}})", "{{device}}")], "percent", w=12,
                 description="Fan level of the devices that have a fan. A device that overheats is flagged by the console.")
    d.timeseries("Device experience", PROM, [(f"max by (device) (unifi_device_satisfaction_ratio{{{V}}})", "{{device}}")], "percentunit", w=12,
                 description="UniFi's own score for how well each device is doing.")
    d.row("PoE")
    d.gauges("PoE use of the budget", PROM, f"max by (device) (unifi_device_poe_power_watts{{{V}}} / on (device) unifi_device_poe_budget_watts)", "{{device}}",
             description="Power given out by each switch as a share of what it can supply.", w=8)
    d.timeseries("PoE power by switch", PROM, [(by("unifi_device_poe_power_watts"), "{{device}}")], "watt", stack=True, w=8)
    d.top("Most power-hungry ports", PROM, f"topk(10, max by (device, name) (unifi_port_poe_power_watts{{{V}}}))", "{{device}} {{name}}", "Ports giving the most PoE power right now.",
          unit="watt", w=8, color="purple", heading="Power")
    d.row("Ports")
    traffic = f"(rate(unifi_port_receive_bytes_total{{{V}}}[{R}]) + rate(unifi_port_transmit_bytes_total{{{V}}}[{R}])) * 8"
    d.top("Busiest ports", PROM, f"topk(15, max by (device, name) ({traffic}))", "{{device}} {{name}}", "Receive and transmit together, right now.", unit="si:bps", w=8, h=10, heading="Traffic")
    errors = " + ".join(f"increase(unifi_port_{x}_total{{{V}}}[$__range])" for x in ("receive_errors", "transmit_errors", "receive_dropped", "transmit_dropped"))
    d.top("Ports with errors or drops", PROM, f"topk(10, sum by (device, name) ({errors}) > 0)", "{{device}} {{name}}", "Packets with errors or dropped over the selected time range; empty is good.",
          w=8, h=10, color="red", heading="Packets")
    d.top("Links that went down", PROM, f"topk(10, sum by (device, name) (increase(unifi_port_link_down_count_total{{{V}}}[$__range])) > 0)", "{{device}} {{name}}",
          "Ports whose link dropped during the selected time range; a port that keeps doing this has a bad cable or device.", w=8, h=10, color="orange", heading="Times")
    d.top("Links below 1 Gbps", PROM, f"bottomk(15, max by (device, name) (unifi_port_speed_mbps{{{V}}} > 0 < 1000))", "{{device}} {{name}}",
          "Ports that linked up slower than a gigabit, often a bad cable or an old device.", unit="si:Mbps", w=24, h=7, heading="Speed", color="orange", scale=(0, 1000))
    d.row("Networks")
    d.top("Clients per network", PROM, "max by (network) (unifi_network_clients)", "{{network}}", w=6, heading="Clients")
    d.timeseries("DHCP leases", PROM, [("max by (network) (unifi_network_dhcp_leases)", "{{network}}")], "short", w=9, description="Addresses handed out on each network.")
    d.timeseries("Traffic by network", PROM, [("sum by (network) ((rate(unifi_network_receive_bytes_total[" + R + "]) + rate(unifi_network_transmit_bytes_total[" + R + "])) * 8)", "{{network}}")],
                 "si:bps", stack=True, w=9, description="Traffic the gateway routes to and from each network.")
    device_logs(d)
    d.write(os.path.join(OUT, "unifi-infrastructure.json"))


def wifi():
    d = Dashboard("unifi-wifi", "UniFi / Wi-Fi Quality",
                  "How the Wi-Fi is doing. Airtime, interference, retries, client signal and neighbours from the UniFi API come first; below are who connects, roams and gets addresses, from the logs.",
                  BASE + [metric_variable("ap", "Access point", "label_values(unifi_radio_channel, device)"),
                          textbox("client", "Client in the logs (name, address or MAC regex)", "")], refresh="1m", time="now-1h")
    A = 'device=~"$ap"'
    d.row("Right now")
    d.stat("Wi-Fi clients", PROM, 'sum(unifi_clients{connection="wireless"})', "short", w=4, h=5, color="blue", big=True, spark=True)
    d.stat("Average signal", PROM, "avg(unifi_client_signal_dbm)", "dBm", SIGNAL, "Average signal of all Wi-Fi clients; below about -75 dBm is weak.", w=4, h=5, big=True, decimals=0)
    d.stat("Weakest signal", PROM, "min(unifi_client_signal_dbm)", "dBm", SIGNAL, "The weakest connected client.", w=4, h=5, big=True, decimals=0)
    d.stat("Experience", PROM, "avg(unifi_client_satisfaction_ratio)", "percentunit", RATIO_LOW_IS_BAD, "Average of UniFi's experience score of the Wi-Fi clients.", w=4, h=5, big=True, decimals=0)
    d.stat("Retries", PROM, "avg(unifi_client_tx_retries_ratio)", "percentunit", thresholds(("green", None), ("orange", 0.1), ("red", 0.2)),
           "Average share of transmissions that had to be repeated; high means a poor link.", w=4, h=5, big=True, decimals=1)
    d.stat("Busiest radio", PROM, f"max(unifi_radio_utilization_ratio{{{A}}})", "percentunit", RATIO_HIGH_IS_BAD, "The most crowded radio: the share of airtime in use.", w=4, h=5, big=True, decimals=0)
    d.row("Radios")
    q = lambda expr, name, **kw: dict(expr=expr, name=name, **kw)
    key = lambda metric, extra="": f'max by (radio_key{extra}) (label_join({metric}{{{A}}}, "radio_key", " / ", "device", "radio"))'
    d.joined("Radios", PROM, [
        q(key("unifi_radio_channel", ", device, radio"), "Channel"),
        q(key("unifi_radio_bandwidth_mhz"), "Width (MHz)"),
        q(key("unifi_radio_tx_power_dbm"), "Power", unit="dBm"),
        q(key("unifi_radio_utilization_ratio"), "Airtime", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=RATIO_HIGH_IS_BAD),
        q(key("unifi_radio_interference_ratio"), "Interference", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=thresholds(("green", None), ("orange", 0.2), ("red", 0.4))),
        q(key("unifi_radio_tx_retries_ratio"), "Retries", unit="percentunit"),
        q(key("unifi_radio_satisfaction_ratio"), "Satisfaction", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=RATIO_LOW_IS_BAD),
        q(key("unifi_radio_clients"), "Clients"),
    ], "radio_key", labels={"device": "Access point", "radio": "Radio"}, show_key=False, description="One row per radio. The radio is ng (2.4 GHz), na (5 GHz) or 6e (6 GHz).",
        h=7, sort="Access point", descending=False)
    d.timeseries("Airtime in use", PROM, [(f"max by (device, radio) (unifi_radio_utilization_ratio{{{A}}})", "{{device}} {{radio}}")], "percentunit", w=8,
                 description="The share of airtime each radio sees in use, its own traffic and everyone else's. Near the top there is no room left.")
    d.timeseries("Interference", PROM, [(f"max by (device, radio) (unifi_radio_interference_ratio{{{A}}})", "{{device}} {{radio}}")], "percentunit", w=8,
                 description="Airtime lost to other networks and non-Wi-Fi noise.")
    d.timeseries("Transmit retries", PROM, [(f"max by (device, radio) (unifi_radio_tx_retries_ratio{{{A}}})", "{{device}} {{radio}}")], "percentunit", w=8,
                 description="Share of transmissions that were repeated because they did not get through.")
    d.timeseries("Clients per access point", PROM, [(f"sum by (device) (unifi_radio_clients{{{A}}})", "{{device}}")], "short", stack=True, w=8)
    d.timeseries("Clients per Wi-Fi network", PROM, [(f"sum by (ssid) (unifi_ssid_clients{{{A}}})", "{{ssid}}")], "short", stack=True, w=8)
    d.timeseries("Signal by access point", PROM, [("avg by (ap) (unifi_client_signal_dbm)", "{{ap}}")], "dBm", w=8, min_zero=False,
                 description="Average signal of the clients on each access point.")
    S = 'device=~"$ap"'
    ssid = lambda metric: f"rate(unifi_ssid_{metric}_bytes_total{{{S}}}[{R}])"
    d.timeseries("Traffic per Wi-Fi network", PROM, [(f"sum by (ssid) ({ssid('receive')} + {ssid('transmit')}) * 8", "{{ssid}}")], "si:bps", stack=True, w=8,
                 description="Traffic of each Wi-Fi network across the selected access points.")
    d.timeseries("Experience per Wi-Fi network", PROM, [(f"avg by (ssid) (unifi_ssid_satisfaction_ratio{{{S}}} >= 0)", "{{ssid}}")], "percentunit", w=8,
                 description="UniFi's score for each Wi-Fi network. A network with nobody on it has no score.")
    d.timeseries("Wi-Fi errors", PROM, [(f"sum by (ssid) (rate(unifi_ssid_receive_errors_total{{{S}}}[{R}]) + rate(unifi_ssid_transmit_errors_total{{{S}}}[{R}]))", "{{ssid}}")], "pps", w=8,
                 description="Packets with errors on each Wi-Fi network.")
    d.row("Clients")
    by = lambda metric: f"max by (mac) ({metric})"
    d.joined("Wi-Fi clients", PROM, [
        q("max by (mac, client, ap, ssid, radio) (unifi_client_signal_dbm)", "Signal", unit="dBm", steps=SIGNAL, cell="colour"),
        q(by("unifi_client_noise_dbm"), "Noise", unit="dBm"),
        q(by("unifi_client_satisfaction_ratio"), "Experience", unit="percentunit", cell="gauge", minimum=0, maximum=1, steps=RATIO_LOW_IS_BAD),
        q(by("unifi_client_tx_retries_ratio"), "Retries", unit="percentunit"),
        q(by("unifi_client_receive_rate_bps"), "Link rate down", unit="si:bps"),
        q(by("unifi_client_transmit_rate_bps"), "Link rate up", unit="si:bps"),
        q(by("unifi_client_uptime_seconds"), "Connected for", unit="s"),
    ], "mac", labels={"client": "Client", "ap": "Access point", "ssid": "Wi-Fi network", "radio": "Radio"},
        description="Weakest signal first. Link rates are what the two ends negotiated, not what is being used.", h=12, sort="Signal", descending=False)
    d.row("Neighbours")
    d.top("Other networks by channel", PROM, "sum by (band, channel) (unifi_neighbor_access_points)", "{{band}} {{channel}}",
          "How many networks that are not yours your access points can hear on each channel. A neighbour's router that broadcasts several network names counts once for each, so this shows how crowded a channel is, not how many devices there are. Compare with the channels your radios use above.", w=12, h=9, color="orange", heading="Networks",
          rename={"band": BANDS})
    d.top("Strongest neighbour by channel", PROM, "max by (band, channel) (unifi_neighbor_strongest_signal_dbm)", "{{band}} {{channel}}",
          "The loudest other network on each channel, in dBm; closer to 0 is louder and interferes more.", unit="dBm", w=12, h=9, color="red", heading="Signal", scale=(-100, -30), rename={"band": BANDS})
    client_events(d)
    d.write(os.path.join(OUT, "unifi-wifi.json"))


def applications():
    d = Dashboard("unifi-applications", "UniFi / Applications", "What the traffic is: applications and categories, countries, and what the firewall blocked, from the console's traffic statistics.",
                  API_BASE, refresh="5m", time="now-1h")
    d.row("Over the window")
    d.stat("Window", PROM, "max(unifi_dpi_window_seconds)", "s", description="The period the console's statistics cover. They are totals over this window, ending now, so they rise and fall as it moves.",
           w=4, h=5, color="text", big=True, decimals=0)
    d.stat("Traffic", PROM, "sum(unifi_dpi_application_bytes)", "decbytes", description="Traffic of the 20 busiest applications in the window.", w=4, h=5, color="blue", big=True, decimals=1)
    d.stat("Flows allowed", PROM, "sum(unifi_flows_allowed)", "short", w=4, h=5, color="green")
    d.stat("Flows blocked", PROM, "sum(unifi_flows_blocked)", "short", thresholds(("green", None), ("orange", 1)), w=4, h=5)
    d.stat("Countries", PROM, "count(unifi_flows_by_country)", "short", description="Countries that traffic went to or came from.", w=4, h=5, color="purple", big=True)
    d.stat("Busiest application", PROM, "topk(1, max by (application) (unifi_dpi_application_bytes))", "decbytes", description="The application with the most traffic.",
           w=4, h=5, color="orange", big=True, legend="{{application}}", decimals=1)
    d.row("Applications")
    d.top("Top applications", PROM, "topk(20, max by (application, category) (unifi_dpi_application_bytes))", "{{application}} {{category}}",
          "Traffic in the window. SSL/TLS is encrypted traffic the console could not tell apart, often most of it.", unit="decbytes", w=14, h=12, heading="Traffic")
    d.pie("Traffic by category", PROM, "sum by (category) (unifi_dpi_application_bytes)", "{{category}}", "Of the 20 busiest applications.", w=10, h=12, unit="decbytes")
    d.timeseries("Busiest applications over time", PROM, [("topk(8, max by (application) (unifi_dpi_application_bytes))", "{{application}}")], "decbytes", w=24,
                 description="Each line is the traffic in the window ending at that moment, so it shows which applications are growing, not traffic per minute.")
    d.row("Clients")
    moved = "(increase(unifi_client_receive_bytes_total[$__range]) + increase(unifi_client_transmit_bytes_total[$__range]))"
    d.top("Busiest clients by traffic", PROM, f"topk(15, sum by (client, connection) ({moved}))", "{{client}} ({{connection}})",
          "Download and upload together over the selected time range. Unlike the applications above, this is every client, wired and wireless.", unit="decbytes", w=12, h=10, heading="Traffic")
    rate = "(rate(unifi_client_receive_bytes_total[" + R + "]) + rate(unifi_client_transmit_bytes_total[" + R + "]))"
    d.timeseries("Busiest clients over time", PROM, [(f"topk(8, sum by (client) ({rate})) * 8", "{{client}}")], "si:bps", w=12, h=10,
                 description="The eight clients using the most bandwidth at each moment.")
    d.row("Where to")
    d.top("Flows by country", PROM, "topk(15, max by (country) (unifi_flows_by_country))", "{{country}}", "Connections in the window, by the country at the other end.", w=8, h=10, heading="Flows")
    d.top("Blocked by country", PROM, "topk(15, max by (country) (unifi_flows_blocked_by_country))", "{{country}}", "Connections the firewall blocked, by country.", w=8, h=10, color="red", heading="Flows")
    d.top("Busiest clients", PROM, "topk(15, max by (client) (unifi_dpi_client_flows))", "{{client}}", "Clients with the most connections in the window.", w=8, h=10, color="purple", heading="Flows")
    d.row("Blocked")
    d.top("Blocked by policy", PROM, "topk(15, max by (policy, type) (unifi_flows_blocked_by_policy))", "{{policy}} {{type}}", "Which firewall or security policy blocked the most.", w=12, h=9, color="red", heading="Flows")
    d.pie("Blocked by risk", PROM, "sum by (risk) (unifi_flows_blocked)", "{{risk}}", w=6, h=9)
    d.pie("Allowed by risk", PROM, "sum by (risk) (unifi_flows_allowed)", "{{risk}}", w=6, h=9)
    d.write(os.path.join(OUT, "unifi-applications.json"))


if __name__ == "__main__":
    for build in (pipeline, command_center, traffic, security, explorer, internet, infrastructure, wifi, applications):
        build()
