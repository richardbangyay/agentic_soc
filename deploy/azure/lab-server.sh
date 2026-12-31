#!/usr/bin/env bash
# Runs ON the Azure lab server (as root), called over SSH by deploy/azure/deploy-lab.sh.
# Code lives in /opt/aegis, settings (including the Claude API key) in /opt/aegis/.env (mode 600).
#
#   lab-server.sh setup HOST      first install: Wazuh, the test computer web-01, Aegis, HTTPS for HOST
#   lab-server.sh update          rebuild web-01 and Aegis after new code was copied in
#   lab-server.sh attack          run the safe attack simulation against web-01
#   lab-server.sh ipad            send a SIMULATED Jamf-managed EFB iPad scenario into Wazuh
#   lab-server.sh jamf-set        connect a real Jamf Pro (reads URL, client id, secret, device list on stdin)
#   lab-server.sh jamf-check [ID] test the Jamf API client; jamf-off disconnects Jamf
#   lab-server.sh reset           undo the attack and any approved actions, and start Aegis with no cases
#   lab-server.sh status          show what is running and today's Claude spend
#   lab-server.sh logins          print the console logins
#   lab-server.sh add NAME        add a login (or give NAME a new password) and print it
#   lab-server.sh remove NAME     remove a login
#   lab-server.sh viewonly add|remove NAME   make a login view-only (or give it full access again)
#   lab-server.sh viewonly list | viewonly scenarios on|off   show them; let them press the lab scenario buttons
#   lab-server.sh health          show the watchdog's recent messages and disk use
#   lab-server.sh domain add NAME also answer on a custom domain, e.g. lab.example.com (needs its DNS record)
#   lab-server.sh domain remove NAME | domain list
#   lab-server.sh product NAME    show the console under another product name, e.g. ExampleIQ
#   lab-server.sh enrollment-check   succeed only if Wazuh refuses a computer without the enrollment password
#   lab-server.sh laptop-settings    load the laptop's monitoring settings (deploy/wazuh/windows-agent.conf)
#   lab-server.sh laptop-adding on|off   the "Add a device" page of the AegisIQ Sensor, on port 8443
#   lab-server.sh laptop-password | laptop-status | laptop-remove NAME   enroll, list or forget a laptop
# Every command also works from the Azure portal: the VM, then Run command, then RunShellScript,
# with for example: bash /opt/aegis/deploy/azure/lab-server.sh add jane.doe
set -euo pipefail
ROOT="${AEGIS_ROOT:-/opt/aegis}"
ENV="$ROOT/.env"
AEGIS=(docker compose -f "$ROOT/deploy/aegis-compose.yml" -f "$ROOT/deploy/azure/lab-aegis-compose.yml"
       --env-file "$ENV")
CADDY=(docker compose -f "$ROOT/deploy/azure/lab-caddy-compose.yml")
SENSOR=(docker compose -f "$ROOT/deploy/azure/lab-sensor-compose.yml")
SENSOR_CODE=/opt/aegis-sensor
SENSOR_REPO=https://github.com/richardbangyay/agentic_sensor
export AEGIS_SENSOR_CODE="$SENSOR_CODE"
cd "$ROOT"
# Baked into the AegisIQ image when it is built, so "status" can say which code is really running.
AEGIS_BUILD_VERSION="$(cat "$ROOT/.deployed-version" 2>/dev/null || echo unknown)"
export AEGIS_BUILD_VERSION

# One change at a time: the watchdog (lab-watchdog.sh) and these commands share a lock, because two of them starting
# containers at once leaves the console created but not running. The lock ends with the script, however it ends.
case "${1:-}" in setup|update|refresh|attack|reset|jamf-set|jamf-off|viewonly|add|remove|domain|product|laptop-remove|laptop-settings|laptop-adding)
  exec 9>/run/aegis-lab.lock
  flock -w 600 9 || { echo "Another lab command is still running. Try again in a few minutes."; exit 1; } ;;
esac

say() { printf '\n== %s\n' "$*"; }
getenv() { grep -E "^$1=" "$ENV" | tail -1 | cut -d= -f2-; }
setenv() {  # setenv KEY VALUE, replacing any earlier line for KEY
  local lines
  lines="$(grep -vE "^$1=" "$ENV" || true)"
  printf '%s\n%s=%s\n' "$lines" "$1" "$2" | sed '/^$/d' > "$ENV.new"
  chmod 600 "$ENV.new"
  mv "$ENV.new" "$ENV"
}
delenv() { grep -vE "^$1=" "$ENV" > "$ENV.new" || true; chmod 600 "$ENV.new"; mv "$ENV.new" "$ENV"; }
rand() { (LC_ALL=C tr -dc "$1" </dev/urandom 2>/dev/null || true) | head -c "$2"; }

# Every name the lab answers on: the Azure DNS name, then any custom domains (AEGIS_LAB_DOMAINS in .env).
lab_hosts() {
  local hosts extra
  hosts="$(cat "$ROOT/deploy/azure/.lab-host")"
  extra="$(getenv AEGIS_LAB_DOMAINS || true)"
  if [[ -n "$extra" ]]; then hosts="$hosts, ${extra//,/, }"; fi
  echo "$hosts"
}
# Always replace the containers after a build. "up --build" alone can leave the old ones running on some Docker
# versions, so the lab would say it was updated and keep running the old code.
rebuild_aegis() { "${AEGIS[@]}" build; restart_aegis; }
restart_aegis() {  # start the console and worker again, with the settings now in .env and the newest build
  local out
  out="$("${AEGIS[@]}" up -d --force-recreate aegis-console aegis-worker 2>&1)" || {
    echo "$out" | tail -5; echo "AegisIQ did not restart. The watchdog tries again within 2 minutes; then check with: status"
    return 1
  }
  # It shares the administrators' logins and the product name.
  sensor_up || echo "The Add a device page did not restart."
}
# The "Add a device" page answers on port 8443 of every lab name, so it uses the same certificates as the console.
caddy_up() {
  local extra="$ROOT/deploy/azure/caddy-extra" site="" hosts
  hosts="$(lab_hosts)"
  mkdir -p "$extra"
  if sensor_on; then site="$(sed 's/,/:8443,/g; s/$/:8443/' <<<"$hosts") {
	reverse_proxy aegis-sensor:8090
}"; fi
  if [[ "$(cat "$extra/sensor.caddy" 2>/dev/null || true)" == "$site" ]]; then
    AEGIS_HOSTS="$hosts" "${CADDY[@]}" up -d
  else
    printf '%s\n' "$site" > "$extra/sensor.caddy"
    AEGIS_HOSTS="$hosts" "${CADDY[@]}" up -d --force-recreate   # Caddy reads the file only when it starts
  fi
}

sensor_on() { [[ "$(getenv AEGIS_SENSOR_PAGE || true)" == 1 ]]; }
# Start the "Add a device" page if it is on. The lab administrators sign in to it with their console passwords.
sensor_up() {
  local admins pairs pair logins=""
  sensor_on || return 0
  admins=",$(getenv AEGIS_LAB_ADMINS || true),"
  IFS=',' read -r -a pairs <<<"$(getenv AEGIS_ANALYSTS)"
  for pair in "${pairs[@]:-}"; do
    if [[ -n "$pair" && "$admins" == *",${pair%%:*},"* ]]; then logins="${logins:+$logins,}$pair"; fi
  done
  [[ -n "$logins" ]] || { echo "No lab administrator has a login, so the Add a device page can't start."; return 1; }
  (umask 077; {
    printf 'AEGIS_SENSOR_ADMINS=%s\nWAZUH_VERIFY_TLS=false\n' "$logins"
    grep -E '^(WAZUH_API_USER|WAZUH_API_PASSWORD|AEGIS_IDLE_MINUTES|AEGIS_LAB_COMPUTERS|AEGIS_PRODUCT_NAME)=' "$ENV" || true
  } > "$ROOT/.sensor.env.new")
  mv "$ROOT/.sensor.env.new" "$ROOT/.sensor.env"
  "${SENSOR[@]}" up -d
}

TODAY_SPEND="from datetime import UTC, datetime; from aegis.store import Store; \
s = Store('/data/aegis.db'); k = 'spend_usd:' + datetime.now(UTC).date().isoformat()"

# Lab defaults (added only if missing), and the runner behind the console's Lab controls buttons.
lab_extras() {
  grep -qE '^AEGIS_SCHEDULED_AGENTS=' "$ENV" || setenv AEGIS_SCHEDULED_AGENTS 0   # no daily hunt or weekly report
  # Who may press "Reset lab". A lab made from .env.example has this setting, but empty.
  [[ -n "$(getenv AEGIS_LAB_ADMINS || true)" ]] || setenv AEGIS_LAB_ADMINS admin
  # Product renamed to AegisIQ (2026-12-08): fix the banner of labs created before the rename.
  banner="$(getenv AEGIS_BANNER || true)"
  if [[ "$banner" == "Ascend Aegis live lab"* ]]; then setenv AEGIS_BANNER "AegisIQ${banner#Ascend Aegis}"; fi
  mkdir -p "$ROOT/lab-requests"
  chown 10001 "$ROOT/lab-requests"   # the console runs as uid 10001 (see the Dockerfile)
  chmod +x "$ROOT/deploy/azure/lab-runner.sh"
  install -m 644 "$ROOT/deploy/azure/aegis-lab-runner.path" "$ROOT/deploy/azure/aegis-lab-runner.service" \
    /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now aegis-lab-runner.path >/dev/null 2>&1
  # The watchdog: every 2 minutes, restart anything that stopped so the cases page stays up.
  install -m 644 "$ROOT/deploy/azure/aegis-lab-watchdog.service" "$ROOT/deploy/azure/aegis-lab-watchdog.timer" \
    /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now aegis-lab-watchdog.timer >/dev/null 2>&1
  # Cap container log files so they can't fill the disk (applies to containers created after this).
  if [[ ! -f /etc/docker/daemon.json ]]; then
    printf '{"log-driver": "json-file", "log-opts": {"max-size": "20m", "max-file": "3"}}\n' \
      > /etc/docker/daemon.json
    systemctl restart docker
  fi
  systemctl enable docker >/dev/null 2>&1 || true   # everything comes back by itself after a reboot
}

# Load detections/rules into the Wazuh manager (it restarts for about 30 seconds) and run every rule test.
load_rules() {
  say "Loading the AegisIQ detection rules into Wazuh and testing them"
  "${AEGIS[@]}" run --rm --no-deps aegis-worker aegis detections deploy-test >/tmp/aegis-rules.json 2>&1 \
    && echo "All detection tests passed." \
    || { tail -30 /tmp/aegis-rules.json; echo "Note: some detection tests did not pass; the lab still works."; }
}

# Start Aegis with an empty case list, ignoring alerts already in Wazuh (so nothing old is billed).
# Today's Claude spend is carried over, so a reset can't get around the daily cap.
fresh_aegis() {
  local spent
  spent="$("${AEGIS[@]}" exec -T aegis-worker python -c "$TODAY_SPEND; print(s.get_kv(k) or 0)" \
    2>/dev/null | tail -1 || true)"
  [[ "$spent" =~ ^[0-9.]+$ ]] || spent=0
  "${AEGIS[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  "${AEGIS[@]}" run --rm --no-deps aegis-worker python -c \
    "$TODAY_SPEND; s.set_kv(k, '$spent'); s.set_kv('last_alert_ts', datetime.now(UTC).isoformat())"
  "${AEGIS[@]}" up -d
}

case "${1:-}" in
  setup)
    HOST="${2:?usage: setup HOST}"
    [[ -f "$ENV" ]] || { echo "missing $ENV"; exit 1; }
    chmod 600 "$ENV"
    say "Kernel setting for the Wazuh indexer (kept across reboots)"
    echo 'vm.max_map_count=262144' > /etc/sysctl.d/99-wazuh.conf
    sysctl -q -w vm.max_map_count=262144
    say "Wazuh server and the test computer web-01 (10 to 15 minutes the first time)"
    if [[ ! -d vendor/wazuh-docker ]]; then
      git clone -q --depth 1 -b "v${WAZUH_VERSION:-4.14.11}" https://github.com/wazuh/wazuh-docker vendor/wazuh-docker
    fi
    # The Wazuh dashboard stays private (reach it through an SSH tunnel); port 443 is for the Aegis console.
    sed -i 's#"443:5601"#"127.0.0.1:5601:5601"#; s#- 443:5601#- 127.0.0.1:5601:5601#' \
      vendor/wazuh-docker/single-node/docker-compose.yml
    # The Wazuh API and indexer are only for this server too. Azure's firewall already blocks them; this is a
    # second lock. AegisIQ reaches them over the private Docker network.
    sed -i -E 's#^( *- *)"?(55000:55000|9200:9200)"?$#\1"127.0.0.1:\2"#' \
      vendor/wazuh-docker/single-node/docker-compose.yml
    if [[ "$(grep -cE '127\.0\.0\.1:(55000:55000|9200:9200|5601:5601)"?$' \
      vendor/wazuh-docker/single-node/docker-compose.yml)" != 3 ]]; then
      echo "Could not make the Wazuh API, indexer and dashboard private; stopping."; exit 1
    fi
    bash deploy/setup-lab.sh
    say "Aegis agents and console"
    lab_extras
    "${AEGIS[@]}" build
    load_rules
    fresh_aegis
    say "HTTPS for https://$HOST"
    echo "$HOST" > deploy/azure/.lab-host
    caddy_up
    echo "Setup finished."
    ;;
  update)
    say "Checking the Wazuh enrollment password"
    bash deploy/wazuh/enrollment.sh ensure
    say "Rebuilding the test computer web-01"
    bash deploy/wazuh/enrollment.sh rebuild-web01
    say "Rebuilding Aegis"
    lab_extras
    rebuild_aegis
    load_rules
    bash deploy/wazuh/windows-group.sh reload
    caddy_up
    echo "Update done. Give web-01 a minute to reconnect to Wazuh before running an attack."
    ;;
  refresh)
    say "Rebuilding the AegisIQ console and worker (web-01 and Wazuh are left alone)"
    lab_extras
    rebuild_aegis
    load_rules
    bash deploy/wazuh/windows-group.sh reload
    echo "Refresh done."
    ;;
  attack)
    bash lab/simulate.sh
    echo "The alerts reach Aegis within about a minute. Watch the Cases page."
    ;;
  ipad)
    "${AEGIS[@]}" exec -T aegis-worker aegis jamf-simulate
    echo "This iPad is simulated: there is no real device. The alerts reach AegisIQ within about a minute."
    ;;
  jamf-set)
    # Values arrive on stdin (never as arguments, which would show in the process list and Run command history).
    read -r url; read -r cid; read -r csec; read -r devices || true
    [[ "$url" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._/-]*)?$ ]] || { echo "The Jamf URL must look like https://name.jamfcloud.com"; exit 1; }
    [[ -n "$cid" && -n "$csec" ]] || { echo "Both the API client id and secret are needed."; exit 1; }
    setenv AEGIS_JAMF_URL "${url%/}"
    setenv AEGIS_JAMF_CLIENT_ID "$cid"
    setenv AEGIS_JAMF_CLIENT_SECRET "$csec"
    devices="$(tr -d ' ' <<<"${devices:-}")"
    [[ -z "$devices" || "$devices" =~ ^[A-Za-z0-9,-]+$ ]] || { echo "Device list: serial numbers or UDIDs, comma-separated."; exit 1; }
    if [[ -n "$devices" ]]; then setenv AEGIS_JAMF_DEVICES "$devices"; else delenv AEGIS_JAMF_DEVICES; fi
    secret="$(getenv AEGIS_JAMF_WEBHOOK_SECRET || true)"
    if [[ -z "$secret" ]]; then secret="$(rand 'A-Za-z0-9' 40)"; setenv AEGIS_JAMF_WEBHOOK_SECRET "$secret"; fi
    restart_aegis
    sleep 5
    "${AEGIS[@]}" exec -T aegis-worker aegis jamf-check || true
    echo
    echo "Give the customer's Jamf administrator these webhook settings over a secure channel (not plain email):"
    echo "  URL:       https://$(lab_hosts | cut -d, -f1 | tr -d ' ')/integrations/jamf/webhook  (or your custom domain)"
    echo "  Auth type: Basic   User name: jamf   Password: $secret"
    echo "Only these iPads are processed: ${devices:-ALL iPads in that Jamf (no allowlist set)}"
    ;;
  jamf-check)
    "${AEGIS[@]}" exec -T aegis-worker aegis jamf-check ${2:+--device-id "$2"}
    ;;
  jamf-off)
    for k in AEGIS_JAMF_URL AEGIS_JAMF_CLIENT_ID AEGIS_JAMF_CLIENT_SECRET AEGIS_JAMF_WEBHOOK_SECRET AEGIS_JAMF_DEVICES; do delenv "$k"; done
    restart_aegis
    echo "Jamf disconnected: the webhook address now answers 404 and the API credentials are deleted from this server."
    ;;
  reset)
    # Real computers first: the cases are the only record that one is isolated. This runs in the name of the person
    # who pressed Reset lab, or of the lab administrator when it comes from the Mac.
    who="${AEGIS_REQUESTED_BY:-$(getenv AEGIS_LAB_ADMINS | cut -d, -f1)}"
    if [[ "${2:-}" == anyway ]]; then
      echo "Skipping the check for isolated computers. Release them by hand, at each computer."
    elif ! "${AEGIS[@]}" run --rm --no-deps aegis-worker aegis lab-release --by "$who"; then
      echo "If that computer is gone for good, run on the Mac: deploy-lab.sh ... reset anyway"
      exit 1
    fi
    say "Undoing the attack and any approved actions on web-01"
    bash lab/simulate.sh cleanup || true
    docker exec aegis-lab-web01 bash -c 'usermod -U deploy; chage -E -1 deploy; true' >/dev/null 2>&1 || true
    docker restart aegis-lab-web01 >/dev/null   # a restart also clears the firewall rules (block, isolate)
    say "Starting Aegis with no cases"
    fresh_aegis
    echo "Reset done."
    ;;
  health)
    echo "Watchdog: $(systemctl is-active aegis-lab-watchdog.timer)  (runs every 2 minutes)"
    journalctl -t aegis-watchdog --since "-7 days" --no-pager | tail -20
    df -h / | tail -1 | awk '{print "Disk: " $5 " used of " $2}'
    ;;
  enrollment-check) bash deploy/wazuh/enrollment.sh check ;;
  laptop-password)
    bash deploy/wazuh/enrollment.sh check
    echo "Enrollment password (type it into the sensor's installer; don't email it):"
    echo "  $(bash deploy/wazuh/enrollment.sh password)"
    ;;
  laptop-settings)
    bash deploy/wazuh/windows-group.sh load
    # Look for alerts more often, so a demo moves faster. No daily hunt or weekly report: they cost Claude credit.
    if [[ "$(getenv AEGIS_POLL_SECONDS || true) $(getenv AEGIS_SCHEDULED_AGENTS || true)" != "15 0" ]]; then
      setenv AEGIS_POLL_SECONDS 15
      setenv AEGIS_SCHEDULED_AGENTS 0
      restart_aegis
    fi
    ;;
  laptop-adding)
    case "${2:-}" in
      on)
        say "Getting the AegisIQ Sensor from $SENSOR_REPO"
        if [[ -d "$SENSOR_CODE/.git" ]]; then git -C "$SENSOR_CODE" pull -q --ff-only
        else git clone -q --depth 1 "$SENSOR_REPO" "$SENSOR_CODE"; fi
        # Without the settings file Docker can't even build, so make sure there is one.
        [[ -f "$ROOT/.sensor.env" ]] || (umask 077; : > "$ROOT/.sensor.env")
        "${SENSOR[@]}" build
        setenv AEGIS_SENSOR_PAGE 1
        sensor_up
        caddy_up
        echo "The Add a device page is on: https://$(lab_hosts | cut -d, -f1):8443"
        ;;
      off)
        if [[ -f "$ROOT/.sensor.env" ]]; then "${SENSOR[@]}" down; fi
        delenv AEGIS_SENSOR_PAGE
        caddy_up
        echo "The Add a device page is off."
        ;;
      *) echo "usage: laptop-adding on|off"; exit 1 ;;
    esac
    ;;
  laptop-status) bash deploy/wazuh/enrollment.sh list ;;
  laptop-remove)
    NAME="${2:?usage: laptop-remove NAME}"
    [[ "$NAME" != web-01 ]] || { echo "web-01 is the lab's own test computer, not a laptop."; exit 1; }
    bash deploy/wazuh/enrollment.sh remove "$NAME"
    ;;
  product)
    NAME="${2:?usage: product NAME}"
    [[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9\ .-]{0,39}$ ]] || \
      { echo "Product names may use letters, digits, spaces, dots and dashes (up to 40)."; exit 1; }
    setenv AEGIS_PRODUCT_NAME "$NAME"
    # Labs created before this setting have the old name written in their banner.
    banner="$(getenv AEGIS_BANNER || true)"
    if [[ "$banner" == "AegisIQ "* ]]; then setenv AEGIS_BANNER "{product} ${banner#AegisIQ }"; fi
    restart_aegis
    echo "The console now calls itself $NAME."
    ;;
  status)
    docker ps --format 'table {{.Names}}\t{{.Status}}'
    spent="$("${AEGIS[@]}" exec -T aegis-worker python -c "$TODAY_SPEND; print(s.get_kv(k) or 0)" \
      2>/dev/null | tail -1 || echo '?')"
    echo "Claude spend today (UTC): \$${spent} of the \$$(getenv AEGIS_DAILY_BUDGET_USD) daily cap"
    echo "Code running:"
    for service in aegis-console aegis-worker; do
      version="$("${AEGIS[@]}" exec -T "$service" printenv AEGIS_BUILD_VERSION 2>/dev/null || true)"
      echo "  $service: ${version:-unknown (not running, or built before versions were recorded)}"
    done
    echo "Code copied to this server: $AEGIS_BUILD_VERSION"
    ;;
  logins)
    viewers=",$(getenv AEGIS_VIEWERS || true),"
    getenv AEGIS_ANALYSTS | tr ',' '\n' | while IFS=: read -r n p; do
      [[ -n "$n" ]] || continue
      if [[ "$viewers" == *",$n,"* ]]; then echo "  $n  /  $p   (view only)"; else echo "  $n  /  $p"; fi
    done
    ;;
  viewonly)
    current="$(getenv AEGIS_VIEWERS || true)"
    case "${2:-list}" in
      list) ;;
      add|remove)
        NAME="${3:?usage: viewonly $2 NAME}"
        [[ "$NAME" =~ ^[A-Za-z0-9._-]{1,40}$ ]] || { echo "Login names may use letters, digits, dot, dash, underscore."; exit 1; }
        [[ "$2" == remove || ",$(getenv AEGIS_LAB_ADMINS || true)," != *",$NAME,"* ]] || \
          { echo "$NAME is a lab administrator; it keeps full access."; exit 1; }
        keep=()
        IFS=',' read -r -a names <<<"$current"
        for n in "${names[@]:-}"; do [[ -n "$n" && "$n" != "$NAME" ]] && keep+=("$n"); done
        [[ "$2" == add ]] && keep+=("$NAME")
        current="$(IFS=','; echo "${keep[*]:-}")"
        if [[ -n "$current" ]]; then setenv AEGIS_VIEWERS "$current"; else delenv AEGIS_VIEWERS; fi
        restart_aegis ;;
      scenarios)
        case "${3:-}" in
          on) setenv AEGIS_VIEWERS_RUN_SCENARIOS 1 ;;
          off) delenv AEGIS_VIEWERS_RUN_SCENARIOS ;;
          *) echo "usage: viewonly scenarios on|off"; exit 1 ;;
        esac
        restart_aegis ;;
      *) echo "usage: viewonly list | add NAME | remove NAME | scenarios on|off"; exit 1 ;;
    esac
    echo "View-only logins: ${current:-none}"
    if [[ "$(getenv AEGIS_VIEWERS_RUN_SCENARIOS || true)" == 1 ]]; then
      echo "They may press Run attack and Run iPad scenario."
    else
      echo "They can't press any lab buttons."
    fi
    ;;
  add|remove)
    NAME="${2:?usage: $1 NAME}"
    [[ "$NAME" =~ ^[A-Za-z0-9._-]{1,40}$ ]] || { echo "Login names may use letters, digits, dot, dash, underscore."; exit 1; }
    keep=()
    IFS=',' read -r -a pairs <<<"$(getenv AEGIS_ANALYSTS)"
    for pair in "${pairs[@]:-}"; do
      if [[ -n "$pair" && "${pair%%:*}" != "$NAME" ]]; then keep+=("$pair"); fi
    done
    if [[ "$1" == add ]]; then pw="$(rand 'A-HJ-NP-Za-km-z2-9' 14)"; keep+=("$NAME:$pw"); fi
    setenv AEGIS_ANALYSTS "$(IFS=','; echo "${keep[*]:-}")"
    restart_aegis
    if [[ "$1" == add ]]; then echo "  $NAME  /  $pw"; else echo "Removed $NAME."; fi
    ;;
  domain)
    current="$(getenv AEGIS_LAB_DOMAINS || true)"
    case "${2:-list}" in
      list) echo "The lab answers on: $(lab_hosts)" ;;
      add|remove)
        NAME="${3:?usage: domain $2 NAME}"
        [[ "$NAME" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] || \
          { echo "Not a domain name: $NAME"; exit 1; }
        keep=()
        IFS=',' read -r -a names <<<"$current"
        for n in "${names[@]:-}"; do [[ -n "$n" && "$n" != "$NAME" ]] && keep+=("$n"); done
        [[ "$2" == add ]] && keep+=("$NAME")
        setenv AEGIS_LAB_DOMAINS "$(IFS=','; echo "${keep[*]:-}")"
        caddy_up
        echo "The lab answers on: $(lab_hosts)"
        if [[ "$2" == add ]]; then
          echo "HTTPS for $NAME starts by itself within a few minutes of its DNS record pointing here."
        fi ;;
      *) echo "usage: domain add|remove|list [NAME]"; exit 1 ;;
    esac
    ;;
  *) sed -n '2,/^# Every command/p' "$0" | sed '$d'; exit 1 ;;
esac
