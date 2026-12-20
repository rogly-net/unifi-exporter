# Dashboard screenshots

The screenshots in the main README are taken from a throwaway stack filled with **invented data**, so nothing of a real network
is shown. This directory builds that stack and takes the pictures.

| File | What it does |
|---|---|
| `synthetic.py` | The invented network: devices, clients, Wi-Fi networks, internet connections, countries and owners. Shared by the scripts below |
| `console.py` | Stands in for a UniFi Network console. It serves the endpoints the [API poller](../../README.md#unifi-api-poller) reads, with counters that grow and values that drift |
| `syslog_traffic.py` | Sends invented syslog (firewall flows, UniFi events, DHCP, DNS filter and device logs) to the exporter in the formats UniFi uses |
| `make_databases.py` | Writes a GeoIP and an ASN database that only know the invented address blocks, so the maps and "network owner" lists have something to show |
| `stack.yaml` | Loki, Prometheus, Grafana, the real exporter and poller, and the pieces above, in one namespace |
| `capture.py` | Imports the dashboards and saves a picture of each with a headless browser |
| `run.sh` | `up`, `shots` and `down` for a Kubernetes namespace |
| `check_parse.py` | Runs the invented syslog through the real parser and counts what comes out; a quick check after changing `syslog_traffic.py` |

Everything runs the exporter's own image (`ghcr.io/rogly-net/unifi-exporter:latest`), so the pictures show what the released code
produces.

## Taking the screenshots

You need a Kubernetes cluster that can pull images and `kubectl` pointed at it.

```sh
dashboards/screenshots/run.sh up       # creates the namespace "unifi-shots" and starts the stack
sleep 1200                             # the dashboards show the last 15 minutes, so let the data build up
dashboards/screenshots/run.sh shots    # imports the dashboards, takes the pictures, copies them to docs/screenshots
dashboards/screenshots/run.sh down     # removes everything
```

Set `NS` to use another namespace. The `shots` step needs the dashboards in
`charts/unifi-exporter/files/dashboards`, so run `python3 dashboards/build.py` first if you changed them.

For each dashboard it saves `NAME.png` (the top, 1600 pixels wide) and `NAME-full.png` (the whole dashboard). The README uses the first.

## Notes

- The exporter only looks up locations when `GEOIP_ACCOUNT_ID` and `GEOIP_LICENSE_KEY` are set, so the stack sets made-up values. The exporter
  then tries to update its databases, is refused by MaxMind and keeps the invented ones; the "Could not update" errors in its log are expected.
- The Pipeline dashboard's CPU, memory and alert panels read cluster metrics that this stack does not have, so they stay empty.
- Change a name, a count or a rate in `synthetic.py` or `console.py` and the pictures change with it.
