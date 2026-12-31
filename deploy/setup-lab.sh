#!/usr/bin/env bash
# Stand up the Aegis lab: Wazuh 4.14 single-node (manager, indexer, dashboard) plus a Linux test endpoint.
# Needs Docker with Compose v2, ~8 GB RAM, and vm.max_map_count >= 262144 on Linux hosts.
set -euo pipefail
WAZUH_VERSION="${WAZUH_VERSION:-4.14.11}"
HERE="$(cd "$(dirname "$0")" && pwd)"
VENDOR="$HERE/../vendor/wazuh-docker"

if [[ "$(uname)" == "Linux" ]] && (( $(sysctl -n vm.max_map_count) < 262144 )); then
  echo "Setting vm.max_map_count=262144 (needed by the Wazuh indexer)"; sudo sysctl -w vm.max_map_count=262144
elif [[ "$(uname)" == "Darwin" ]]; then
  # Docker Desktop runs containers in a Linux VM; the setting lives there and resets when Docker restarts.
  current="$(docker run --rm alpine:3 sysctl -n vm.max_map_count)"
  if (( current < 262144 )); then
    echo "Setting vm.max_map_count=262144 in the Docker Desktop VM"
    docker run --rm --privileged alpine:3 sysctl -w vm.max_map_count=262144 >/dev/null
  fi
fi

if [[ ! -d "$VENDOR" ]]; then
  git clone --depth 1 -b "v$WAZUH_VERSION" https://github.com/wazuh/wazuh-docker "$VENDOR"
fi
cd "$VENDOR/single-node"

# Turn on the VirusTotal integration if a key is set (threat intel on file integrity events).
if [[ -n "${VIRUSTOTAL_API_KEY:-}" ]] && ! grep -q "<name>virustotal</name>" config/wazuh_cluster/wazuh_manager.conf; then
  python3 - "$VIRUSTOTAL_API_KEY" config/wazuh_cluster/wazuh_manager.conf <<'PY'
import sys
key, path = sys.argv[1], sys.argv[2]
conf = open(path).read()
block = f"""
  <integration>
    <name>virustotal</name>
    <api_key>{key}</api_key>
    <group>syscheck</group>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>"""
open(path, "w").write(conf.replace("</ossec_config>", block, 1))
PY
fi

# Computers need a password to enroll in this Wazuh server (set before the first start, so it is never open).
bash "$HERE/wazuh/enrollment.sh" prepare

if [[ ! -f config/wazuh_indexer_ssl_certs/root-ca.pem ]]; then
  docker compose -f generate-indexer-certs.yml run --rm generator
fi
docker compose up -d
echo "Waiting for the Wazuh API..."
for _ in $(seq 1 60); do
  if curl -sk -o /dev/null -w '%{http_code}' -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST \
      https://localhost:55000/security/user/authenticate | grep -q 200; then break; fi
  sleep 5
done

bash "$HERE/wazuh/enrollment.sh" ensure
bash "$HERE/wazuh/enrollment.sh" rebuild-web01
cat <<MSG

Lab is up.
  Wazuh dashboard: https://localhost  (admin / SecretPassword)  CHANGE THESE outside the lab
  Wazuh API:       https://localhost:55000
  Test endpoint:   container aegis-lab-web01 (agent name web-01)

Next:
  cp .env.example .env   # defaults match the lab
  aegis detections deploy-test   # load Aegis rules into the lab manager and run their tests
  aegis worker & aegis serve     # start the agents and the console
  ./lab/simulate.sh              # run the sample attacks
MSG
