#!/usr/bin/env bash
# Runs ON the lab server, started by systemd (aegis-lab-runner.path) when the console's "Run attack",
# "Run iPad scenario" or "Reset lab" button drops a request file. It runs only the matching fixed lab-server.sh action and
# writes the output to last.log, which the console's Lab controls page shows.
set -uo pipefail
ROOT="${AEGIS_ROOT:-/opt/aegis}"
DIR="$ROOT/lab-requests"

for action in reset attack ipad; do
  req="$DIR/$action.request"
  [[ -f "$req" ]] || continue
  by="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("by","?"))' "$req" 2>/dev/null || echo '?')"
  {
    echo "$(date -u '+%Y-%m-%d %H:%M:%S UTC') $action requested by $by"
    AEGIS_REQUESTED_BY="$by" bash "$ROOT/deploy/azure/lab-server.sh" "$action" 2>&1 | tail -40
    echo "Finished at $(date -u '+%H:%M:%S UTC')."
  } > "$DIR/last.log.new"
  mv "$DIR/last.log.new" "$DIR/last.log"
  # Remove the request only when done, so the console shows it as running until then.
  unlink "$req" 2>/dev/null || true
  chown 10001 "$DIR/last.log" 2>/dev/null || true
done
