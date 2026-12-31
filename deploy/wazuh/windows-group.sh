#!/usr/bin/env bash
# The Wazuh group "windows-poc" holds the monitoring settings of the Windows laptop (deploy/wazuh/windows-agent.conf).
# A laptop can only enroll into a group that exists, so "laptop allow" loads it before it opens the ports.
#
#   windows-group.sh load     create the group if needed, check the settings and activate them
#   windows-group.sh reload   the same, but only if this lab already has the group
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STACK="${AEGIS_WAZUH_STACK:-$ROOT/vendor/wazuh-docker/single-node}"
SETTINGS="$ROOT/deploy/wazuh/windows-agent.conf"
GROUP=windows-poc
DIR="/var/ossec/etc/shared/$GROUP"
MANAGER=(docker compose -f "$STACK/docker-compose.yml" exec -T wazuh.manager)

has_group() { "${MANAGER[@]}" test -d "$DIR" </dev/null; }

load() {
  has_group || "${MANAGER[@]}" /var/ossec/bin/agent_groups -q -a -g "$GROUP" </dev/null
  # Laptops never receive a file whose name starts with a dot, so a mistake is caught before it reaches them.
  "${MANAGER[@]}" sh -c "umask 007; cat > $DIR/.agent.conf.tmp && chown wazuh:wazuh $DIR/.agent.conf.tmp" < "$SETTINGS"
  if ! "${MANAGER[@]}" /var/ossec/bin/verify-agent-conf -f "$DIR/.agent.conf.tmp" </dev/null; then
    "${MANAGER[@]}" rm -f "$DIR/.agent.conf.tmp" </dev/null
    echo "Wazuh rejected the laptop's monitoring settings; the old ones stay active."
    return 1
  fi
  "${MANAGER[@]}" mv "$DIR/.agent.conf.tmp" "$DIR/agent.conf" </dev/null
  echo "Laptop monitoring settings: loaded into the group $GROUP."
}

case "${1:-}" in
  load) load ;;
  reload) if has_group; then load; fi ;;
  *) sed -n '2,7p' "$0"; exit 1 ;;
esac
