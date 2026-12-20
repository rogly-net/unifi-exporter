#!/bin/sh
# Builds the throwaway screenshot stack in a Kubernetes namespace, takes the screenshots and removes it again.
#   run.sh up        create the namespace and start everything
#   run.sh shots     import the dashboards, take the screenshots and copy them to docs/screenshots
#   run.sh down      delete the namespace
# Leave the stack running for 20 minutes or so between "up" and "shots": the dashboards show the last 15 minutes.
# NS names the namespace (default unifi-shots).
set -e
[ -n "$NS" ] || NS=unifi-shots
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
case "$1" in
  up)
    kubectl create namespace "$NS"
    kubectl -n "$NS" create configmap scripts $(for f in "$HERE"/*.py; do printf -- "--from-file=%s " "$f"; done)
    kubectl -n "$NS" apply -f "$HERE/stack.yaml"
    kubectl -n "$NS" rollout status deploy/loki deploy/prometheus deploy/grafana deploy/console deploy/exporter deploy/poller deploy/traffic deploy/shots --timeout=600s
    ;;
  shots)
    POD=$(kubectl -n "$NS" get pod -l app=shots -o name | head -1 | cut -d/ -f2)
    kubectl -n "$NS" exec "$POD" -- pip install -q playwright==1.49.0
    kubectl -n "$NS" exec "$POD" -- rm -rf /dashboards /out
    kubectl -n "$NS" cp "$ROOT/charts/unifi-exporter/files/dashboards" "$POD:/dashboards"
    kubectl -n "$NS" exec "$POD" -- python /scripts/capture.py http://grafana:3000 /dashboards /out
    mkdir -p "$ROOT/docs/screenshots"
    kubectl -n "$NS" cp "$POD:/out" "$ROOT/docs/screenshots"
    ;;
  down)
    kubectl delete namespace "$NS"
    ;;
  *)
    echo "usage: $0 up|shots|down" >&2
    exit 2
    ;;
esac
