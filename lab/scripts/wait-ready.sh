#!/usr/bin/env bash
# Waits until every lab node can be managed: routers and firewalls report healthy once their
# VM has booted, Linux nodes once systemd has finished starting.
set -euo pipefail
timeout_s=${1:-900}
deadline=$(( $(date +%s) + timeout_s ))
lab=msp

nodes=$(docker ps --filter "label=containerlab=$lab" --format '{{.Names}}')
[ -n "$nodes" ] || { echo "no running nodes for lab $lab" >&2; exit 1; }

for container in $nodes; do
    kind=$(docker inspect -f '{{index .Config.Labels "clab-node-kind"}}' "$container")
    printf '%-24s %-14s ' "$container" "$kind"
    while :; do
        if [ "$kind" = linux ]; then
            state=$(docker exec "$container" systemctl is-system-running 2>/dev/null || true)
            case "$state" in running|degraded) break ;; esac
        else
            state=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$container")
            [ "$state" = healthy ] && break
        fi
        if [ "$(date +%s)" -ge "$deadline" ]; then
            echo "not ready ($state)"
            docker logs --tail 40 "$container" >&2 || true
            exit 1
        fi
        sleep 5
    done
    echo "$state"
done
