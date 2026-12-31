#!/usr/bin/env bash
# Runs every 2 minutes on the lab server (aegis-lab-watchdog.timer). Keeps the console and the cases page
# up: if a check fails it starts anything that stopped, and if the console still fails 3 checks in a row it
# restarts it. Also keeps the disk from filling up. Messages go to the journal:
#   journalctl -t aegis-watchdog
set -uo pipefail
ROOT="${AEGIS_ROOT:-/opt/aegis}"
cd "$ROOT" || exit 0
STATE=/run/aegis-watchdog.fails
log() { logger -t aegis-watchdog "$*"; }

# Leave the lab alone while an attack or reset is running (they stop and start containers on purpose).
if systemctl is-active --quiet aegis-lab-runner.service; then exit 0; fi
# The same goes for any lab-server.sh command that changes the lab: it holds this lock while it runs.
exec 9>/run/aegis-lab.lock
flock -n 9 || exit 0

HOST="$(cat deploy/azure/.lab-host 2>/dev/null || true)"
console_ok() { curl -fsS --max-time 10 http://127.0.0.1:8080/healthz >/dev/null 2>&1; }
https_ok() {
  [[ -z "$HOST" ]] && return 0
  curl -fsS --max-time 15 --resolve "$HOST:443:127.0.0.1" "https://$HOST/healthz" >/dev/null 2>&1
}

if console_ok && https_ok; then
  [[ -f "$STATE" ]] && { log "recovered"; mv -f "$STATE" "$STATE.last"; }
else
  fails=$(( $(cat "$STATE" 2>/dev/null || echo 0) + 1 ))
  echo "$fails" > "$STATE"
  log "check failed ($fails in a row); starting anything that stopped"
  AEGIS=(docker compose -f deploy/aegis-compose.yml -f deploy/azure/lab-aegis-compose.yml --env-file "$ROOT/.env")
  EXTRA="$(grep -E '^AEGIS_LAB_DOMAINS=' "$ROOT/.env" 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  HOSTS="${HOST:-localhost}${EXTRA:+, ${EXTRA//,/, }}"
  CADDY=(env AEGIS_HOSTS="$HOSTS" docker compose -f deploy/azure/lab-caddy-compose.yml)
  docker compose -f vendor/wazuh-docker/single-node/docker-compose.yml up -d >/dev/null 2>&1
  # --no-recreate: only start web-01 if it stopped. Replacing it would make it enroll in Wazuh again.
  (cd deploy/lab-endpoint && docker compose up -d --no-recreate >/dev/null 2>&1)
  "${AEGIS[@]}" up -d >/dev/null 2>&1
  [[ -n "$HOST" ]] && "${CADDY[@]}" up -d >/dev/null 2>&1
  if (( fails >= 3 )); then
    log "still failing; restarting the console and HTTPS"
    "${AEGIS[@]}" restart aegis-console >/dev/null 2>&1
    [[ -n "$HOST" ]] && "${CADDY[@]}" restart caddy >/dev/null 2>&1
    echo 0 > "$STATE"
  fi
fi

# Disk: above 85% full, remove unused Docker images and build cache (never volumes, which hold the data).
used="$(df --output=pcent / | tail -1 | tr -dc '0-9')"
if [[ -n "$used" ]] && (( used > 85 )); then
  log "disk ${used}% full; cleaning unused Docker images and build cache"
  docker image prune -af >/dev/null 2>&1
  docker builder prune -af >/dev/null 2>&1
fi
exit 0
