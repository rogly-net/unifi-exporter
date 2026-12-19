# UniFi Exporter
A Python based Docker container that parses and enriches Syslog messages recieved from a UniFi Controller and exports them to a Loki endpoint.

# Navigation
- [Features](#features)
- [Requirements](#requirements)
- [Environment Variables](#environment-variables)
- [Configuration Maps](#configuration-maps)
- [Quick Start](#quick-start)
    - [Helm](#helm-kubernetes)
    - [Docker Compose](#docker-compose)
    - [Docker Run](#docker-run)
- [Grafana Dashboards](#grafana-dashboards)


# Features
 - Network and Control Plane Syslog Parsing
 - Modular Mapping Configurations
 - Automatic GeoIP Database Updates
 - CEF and Syslog Parsing (Since Ubiquiti can't pick one 😋)
 - Reverse-DNS Lookups for source and destinations IP Addresses (creates `source_dns` and `destination_dns` JSON records)
 - GeoIP Lookups for source and destination IP Addresses
 - Normalized Severity and Facility Labels
 - Service Names (for non-flow logs)
 - PortForward Rule Mapping (requires configuration)
 - IP Protocol Mapping (e.g. 1 = ICMP)
 - Human-Readable Flow Log Fields (e.g. TOS = type_of_service)
 - Source and Destination MAC Address Parsing
 - VLAN Mapping from Bridge Interface (e.g. br10 = VLAN 10)
 - Source and Destiantion Zone Mapping
 - Flow Action Mapping
 - Hostname Normalization (sometimues Ubiquiti includes dashes, sometimes they don't 🙃)

# Requirements
- MaxMind GeoLite Account: [Sign Up](https://www.maxmind.com/en/geolite2/signup?utm_source=kb&utm_medium=kb-link&utm_campaign=kb-create-account)


# Environment Variables
| VARIABLE          | DESCRIPTION           | VALUES                                                           | DEFAULT          | REQUIRED |
|-------------------|-----------------------|------------------------------------------------------------------|------------------|:--------:|
| GEOIP_ACCOUNT_ID  | MaxMind Account ID    | String                                                           | None             | ⚠️       |
| GEOIP_LICENSE_KEY | MaxMind License Key   | String                                                           | None             | ⚠️       |
| METRICS_PORT      | Port for Prometheus metrics at `/metrics`, `0` to turn them off | Number | 9090 | ❌ |
| DROP_SYSLOG_LOOP  | Skip flow logs of the gateway sending syslog to this exporter (source zone `LOCAL`, destination port = `PORT`) | `true` | off | ❌ |
| ZONE_NAMES        | Display names for firewall zone codes (the logs only carry `LAN`, `WAN`, `CUSTOM1`...) | `CODE=Name,CODE=Name` | None | ❌ |
| TZ                | Timezone              | TZ Database Time Zone                                            | UTC              | ❌       |
| LOG_LEVEL         | Loging Level          | debug, informational, warning, error, critical                   | informational    | ❌       |
| LOKI_URL          | Loki Endpoint URL     | http(s)://domain.tld:port                                        | http://loki:3100 | ❌       |

⚠️ If not provided, GeoIP Enrichment will be `disabled`

# Configuration Maps
Configuration Maps stored in `/app/config` directory of the container:
1. `cef_fields.json`
    - Mapping of order of fields in a CEF message delimited by `|`
2. `cef_severity.json`
    - Maps CEF Severity to Syslog Severity for normalization
3. `facilities.json`
    - Mapping of numerical facilities to human-readable values
4. `flow_fields.json`
    - Mapping of Keys to human-readable values used in Flow Logs Key,Value Pairs
5. `flow_label_fields.list`
    - List of fields from Flow Logs to include as Loki Labels
    - **Note: too many unique label values will cause issues with Loki indexing**
6. `ip_protocols.json`
    - Mapping of numerical IP Protocols to human-readable names
8. `portforward_rules.json`
    - Mapping of shortened Port Forward Rule Names to full names for dashboarding
    - **Note: UniFi Truncates long rule names, so the firs 3 or so charactars is recommended**
9. `syslog_severity.json`
    - Mapping of numerical Syslog Severity to a human readable format
10. `tcp_flags.list`
    - List of TCP Flags to search for in a Flow Log to later append to a list of flags in a single flow

# Quick Start

## Enrichment
- **Structured metadata:** addresses, ports, MACs and similar fields are also sent as Loki structured metadata, so `{service_name="firewall"} | source_ip="203.0.113.5"` works without parsing the line. They stay in the line too. If Loki refuses structured metadata, the exporter falls back to sending without it.
- **Network owner** (`source_asn`, `source_organization`, and the same for the destination): from MaxMind's GeoLite2 ASN database, with the same credentials as GeoIP.
- **Service names** (`source_service`, `destination_service`): the usual name of well-known TCP and UDP ports.
- **Direction** label (`inbound`, `outbound`, `internal`): from the firewall zones, and `inbound` for DNAT port forwards.
- **Port forward rule** label: the rule's name as UniFi logs it.

## Data for dashboards
- **Counters** of firewall flows (by direction, action, zones and protocol), port forwards by rule, UniFi events by name and category, DNS filter events and DHCP messages, so long time ranges are cheap to graph.
- **Numbers** next to UniFi's text: `usage_up_bytes`, `usage_down_bytes` and `duration_seconds`. Sizes are read as decimal units (1 KB = 1000 bytes), so they are approximate.
- **DNS filter logs** from the gateway are split into fields (`dns_domain`, `client_ip`, `client_mac`, and `dns_event_type` and `dns_category` labels), and **DHCP logs** into `dhcp_message` and `dhcp_interface` labels with `client_ip`, `client_mac` and `client_hostname`.

## Metrics
Prometheus metrics are served at `/metrics` on `METRICS_PORT`, all prefixed `unifi_exporter_`: messages by type and parse result, dropped messages, records sent to and rejected by Loki, retries, push duration, delivery delay, queue depth, the time of the last message and the dates of the GeoIP and ASN databases.

With the Helm chart, set `metrics.podMonitor.enabled=true` to have them scraped.

## UniFi API poller
Logs say what happened; the console's API says what state things are in now. `python -u poller.py` (same image) polls the UniFi Network API and serves metrics prefixed `unifi_` (not `unifi_exporter_`):

| Area | Metrics |
|---|---|
| Internet | `unifi_wan_*` per connection (named as in the console): link, speed, latency, availability, bytes, errors and rates; `unifi_internet_*` and `unifi_speedtest_*` from the gateway's probes, and `unifi_speedtest_*` the last speed test on each connection (the gateway only remembers its latest, so the poller keeps the others) |
| Devices | `unifi_device_*`: up, uptime, firmware update available, CPU, memory, load, temperatures, fan, PoE power and budget, clients, and an info series with model and firmware |
| Switch ports | `unifi_port_*`: link, speed, bytes, packets, errors, drops, link flaps, PoE power, voltage and current |
| Wi-Fi | `unifi_radio_*` (channel, width, power, airtime use, interference, retries, satisfaction, clients) and `unifi_ssid_*` per access point |
| Clients | `unifi_clients` by network and kind; `unifi_client_*` per client: traffic, and for Wi-Fi clients signal, noise, link rate, retries and experience score |
| Networks | `unifi_network_*`: clients, DHCP leases and traffic per network |
| Load balancing | `unifi_wan_load_balance_mode`, `unifi_wan_load_balance_weight` (weighted connections only) and `unifi_wan_failover_priority` per connection: how the gateway is set to share traffic |
| Neighbours | `unifi_neighbor_*`: other networks heard, by band and channel (one entry per network name, so a router with several counts several times; names are not kept) |
| Traffic statistics | `unifi_dpi_application_bytes` by application and category, `unifi_flows_by_country`, and blocked flows by risk, country and policy |

The traffic statistics come from an endpoint the console uses itself rather than its documented API, so a UniFi update may change it. They are totals over a window (a day by default, `DPI_PERIOD`), so they go up and down; they are not counters. The poller tells you when a source fails (`unifi_api_up`, `unifi_api_poll_errors_total`) and keeps that source's last values rather than inventing new ones.

| Variable | Meaning | Default |
|---|---|---|
| `UNIFI_URL` | The console, e.g. `https://192.0.2.1` | required |
| `UNIFI_API_KEY` | An API key made in the console under Integrations | required |
| `UNIFI_SITE` | Site name | `default` |
| `UNIFI_VERIFY_TLS` | `false` to accept the console's self-signed certificate | `true` |
| `UNIFI_CA_FILE` | A certificate to trust instead of the system's | none |
| `POLL_INTERVAL` | Seconds between polls of devices, clients and health (the rest are polled every few minutes) | `30` |
| `CLIENT_METRICS` | `false` to leave out the series for each client | `true` |
| `DPI_PERIOD` | Window of the traffic statistics: `HOUR`, `DAY`, `WEEK` or `MONTH` | `DAY` |
| `METRICS_PORT` | Where the metrics are served | `9091` |

The API responses also hold secrets such as Wi-Fi passphrases and device keys. The poller reads only the fields it names, and the key is never logged or exposed as a metric. The key needs read access only; the poller makes no changes to the console.

With the Helm chart, set `poller.enabled=true`, `poller.url` and `poller.existingSecret` (a Secret with the key under `UNIFI_API_KEY`, or the name in `poller.secretKey`).

**High availability.** The chart runs two replicas (`poller.replicas`). Both poll the console, but they take turns holding a Kubernetes Lease and only the holder serves the `unifi_*` series, so nothing is reported twice and dashboards need no de-duplication. The other replica is a warm standby and takes over within one lease period (15 seconds by default); a replica that is shut down gives the lease up at once, so rolling updates leave no gap. `unifi_poller_leader` says which replica reports, and `unifi_api_up` is reported by both. These status metrics carry a `replica` label; the chart's PodMonitor drops the `pod` and `instance` labels from everything else, so the reporting replica's series look the same whichever pod it is and a failover or rollout continues them instead of leaving the old pod's series beside the new one's for about five minutes. A leader that cannot reach the Kubernetes API for 10 seconds stops reporting before another replica can start. The chart adds a Role that can only get, create and update leases, a PodDisruptionBudget, and a preference for different nodes. Set `poller.leaderElection=false` and `poller.replicas=1` to run without any of this.

## Helm (Kubernetes)
1. Deploy UniFi-Exporter from the OCI registry
    ```bash
    helm upgrade --install unifi-exporter oci://ghcr.io/rogly-net/charts/unifi-exporter
    ```
2. (Optional) Customize the deployment

    Example `values.yaml`
    ```yaml
    deploymentMode: deployment

    config:
        logLevel: informational
        timezone: America/Chicago
        loki:
            url: http://loki-gateway.observability.svc.cluster.local:80

    dashboards:
        enabled: true
        label: grafana_dashboard
        labelValue: "true"
        folderAnnotation: "grafana.io/folder"
        folderValue: "Logs"

    podAnnotations:
        keel.sh/policy: all
        keel.sh/match-tag: "true"
        keel.sh/trigger: poll
        keel.sh/pollSchedule: "@every 60m"
        reloader.stakater.com/auto: "true"

    service:
        type: LoadBalancer
        port: 5514
        loadBalancerIP: "192.168.1.1"

    resources:
        requests:
            cpu: 500m

    autoscaling:
        enabled: true
        minReplicas: 2
        maxReplicas: 4
        targetCPUUtilizationPercentage: 80

    persistence:
        database:
            enabled: true
            size: 2Gi
            storageClass: "rook-cephfs"
    ```
3. (Optional) Update the deployment
    ```bash
    helm upgrade --install unifi-exporter oci://ghcr.io/rogly-net/charts/unifi-exporter --values values.yaml
    ```
For more details on customizing the Helm deployment refer to the [Helm Chart Documentation](https://github.com/rogly-net/unifi-exporter/blob/main/charts/unifi-exporter/README.md)

## Docker-Compose
```yaml
version: '3.9'
services:
  unifi-exporter:
    image: ghcr.io/rogly-net/unifi-exporter:latest
    container_name: unifi-exporter
    restart: always
    ports:
      - "5514:5514/udp"
    environment:
      TZ: "America/Chicago"
      LOG_LEVEL: "informational"
      LOKI_URL: "http://loki:3100"
      # GEOIP_ACCOUNT_ID: "your_geoip_account_id"
      # GEOIP_LICENSE_KEY: "your_geoip_license_key"
    volumes:
      - /path/to/your/config:/app/config # (Optional) Persistent Storage for Config Maps
      - /path/to/your/database:/app/database # (Optional) Recommended to prevent hitting MaxMind API limits
```

## Docker Run
1. Launch the Docker Container
    ```bash
    docker run -d \
    --name unifi-exporter \
    -e LOG_LEVEL=informational \                      # Log Level for Console
    -e TZ=America/Chicago \                           # Timezone for Time Stamps
    -e LOKI_URL=http://loki.docker.local:3100 \       # Loki Endpoint to Send Logs
    -e GEOIP_ACCOUNT_ID=1234567 \                     # MaxMind Account ID (If not provided, GeoIP Enrichments will be disabled)
    -e GEOIP_LICENSE_KEY=abcd1234 \                   # MaxMind License Key (If not provided, GeoIP Enrichments will be disabled)
    -p 5514:5514/udp \                                # Port Mapping
    -v /path/to/local/database:/app/database \        # Persistent Storage for Database (Recommended to prevent hitting MaxMind API Limits)
    -v /path/to/local/config:/app/config \            # Persistent Storage for Config Maps (Required if modifying)
    ghcr.io/rogly-net/unifi-exporter:latest
    ```
2. Configure UniFi Network Logs
    - Settings > CyberSecure > Traffic Logging > Activity Logging > SIEM Server
        - Set the IP and Port to the Container
3. (Optional) Configure Control Plane Logs
    - Settings > Control Plane > Integrations > Activity Logging > SIEM Server
        - Set the IP and Port to the Container

# Grafana Dashboards
The chart installs these dashboards when `dashboards.enabled` is true. Set `dashboards.folderValue` to choose the Grafana folder. They use a Loki datasource and a Prometheus-compatible one, chosen with the variables at the top of each dashboard.

| Dashboard | Shows |
|---|---|
| **UniFi / Pipeline** | The exporter's health: throughput, parse failures, drops, delivery delay, queue depth, database age, CPU and memory |
| **UniFi / Command Center** | What needs attention now: pipeline status, flows, blocked inbound, threats, config changes, client events, recent warnings |
| **UniFi / Traffic** | Flows by direction, action, protocol and zone pair; top destinations, internal addresses and ports; port forwards; a filterable flow log |
| **UniFi / Security** | Blocked inbound flows by country, network owner and service; repeat offenders; a map; threats; DNS filter blocks. Below: configuration changes and sign-ins by admin, setting area and method, with the change log |
| **UniFi / Log Explorer** | Every log with filters for type, device, service, level and a search box; flow and port forward logs are left out by default |
| **UniFi / Internet** | The internet connections, from the API poller: link, speed, latency, availability, errors, download and upload per connection, and the speed tests |
| **UniFi / Infrastructure** | The gateway, switches and access points. From the API poller: status, firmware updates, CPU, memory, temperature, PoE use against the budget, busiest ports, ports with errors or link flaps, and per-network clients, leases and traffic. From the logs, below: log volume, errors and warnings by device and service, internet outages, channel changes, updates and wired clients connecting and disconnecting |
| **UniFi / Wi-Fi Quality** | From the API poller: airtime, interference, retries and channels per radio; every Wi-Fi client's signal and experience, weakest first; neighbouring networks by channel. From the logs, below: connects, disconnects and roams, connections by network, band, access point and channel, signal at connect, who roams or connects most, and DHCP |
| **UniFi / Applications** | Traffic by application and category, flows by country, what the firewall blocked and by which policy, and the busiest clients, from the console's traffic statistics |

Internet and Applications come from the [API poller](#unifi-api-poller) and use only the Prometheus datasource. Infrastructure and Wi-Fi Quality put the poller's current state on top and the log-based events below, so they use both datasources and have a variable for each: the console's name for a device (API) and the name it logs under, which can differ.

"Traffic" counts logged firewall flows, not bandwidth: the firewall logs connections that rules chose to log, not every packet.

All the dashboards default to the last hour. Command Center, Traffic and Security refresh every 5 minutes (Pipeline every minute), because their top lists scan the firewall logs, which is heavy for Loki over long ranges (a 6 hour range refreshing every minute crashed the queriers). Longer ranges work, they are just not the default.

The dashboards are generated by `dashboards/build.py`. Edit that script, not the JSON, and run `python3 dashboards/build.py` to regenerate them.
