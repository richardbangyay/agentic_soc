#!/usr/bin/env bash
# The AegisIQ LIVE LAB on Azure: one server with a real Wazuh server, a test computer (web-01) that gets
# attacked, and the Aegis AI agents and console behind HTTPS. Run it from your Mac in ~/agentic_soc.
#
# There can be several separate labs. Put --lab NAME first to choose one; without it you get the live prospect
# lab. Each lab has its own server, address, logins and Azure resource group (--lab laptop = aegis-laptop-rg).
# Put --dry-run first to see what a command would do, without signing in to Azure or changing anything:
#   deploy/azure/deploy-lab.sh --lab laptop --dry-run update
#
#   deploy/azure/deploy-lab.sh create        create the server and install everything (about 20 minutes)
#   deploy/azure/deploy-lab.sh start         switch the server on (billing starts) and print the address
#   deploy/azure/deploy-lab.sh stop          switch the server off (server billing stops; disk and IP remain)
#   deploy/azure/deploy-lab.sh attack        run the safe attack simulation against web-01
#   deploy/azure/deploy-lab.sh reset         undo the attack and approved actions, clear the cases
#   deploy/azure/deploy-lab.sh reset anyway  the same, even if an isolated computer can't be released first
#   deploy/azure/deploy-lab.sh status        show whether it is on, what runs, and today's Claude spend
#   deploy/azure/deploy-lab.sh domain add lab.example.com   also answer on a custom domain (add its DNS first)
#   deploy/azure/deploy-lab.sh health        show the watchdog's recent restarts and disk use
#   deploy/azure/deploy-lab.sh logins        show the address and console logins
#   deploy/azure/deploy-lab.sh add NAME      give a prospect a login (or a new password)
#   deploy/azure/deploy-lab.sh remove NAME   take a login away
#   deploy/azure/deploy-lab.sh viewonly add NAME   make a login view-only (remove NAME gives full access back)
#   deploy/azure/deploy-lab.sh viewonly list       show the view-only logins (scenarios on|off: lab buttons)
#   deploy/azure/deploy-lab.sh update        copy your latest code to the server and restart AegisIQ
#   deploy/azure/deploy-lab.sh refresh       quicker update: copy code, rebuild only the console and worker
#   deploy/azure/deploy-lab.sh ipad          send the SIMULATED Jamf EFB iPad scenario into the lab's Wazuh
#   deploy/azure/deploy-lab.sh jamf          connect a customer's Jamf Pro (asks for the URL and API client)
#   deploy/azure/deploy-lab.sh jamf-check [ID]  test the Jamf API client; jamf-off disconnects Jamf
#   deploy/azure/deploy-lab.sh product NAME  show the console under another product name, e.g. ExampleIQ
#   deploy/azure/deploy-lab.sh --lab laptop laptop open          put the "Add a device" page online
#   deploy/azure/deploy-lab.sh --lab laptop laptop allow IP      let the laptop at that internet address connect
#   deploy/azure/deploy-lab.sh --lab laptop laptop deny          close that access again
#   deploy/azure/deploy-lab.sh --lab laptop laptop password      show the enrollment password for the sensor
#   deploy/azure/deploy-lab.sh --lab laptop laptop status        show the allowed address and enrolled computers
#   deploy/azure/deploy-lab.sh --lab laptop laptop remove NAME   delete a laptop's old enrollment
#   deploy/azure/deploy-lab.sh wazuh         open a private tunnel to the Wazuh dashboard (https://localhost:5601)
#   deploy/azure/deploy-lab.sh always-on     turn off the nightly 7 PM shutdown (lab runs 24/7)
#   deploy/azure/deploy-lab.sh nightly-off   turn the nightly 7 PM shutdown back on
#   deploy/azure/deploy-lab.sh delete        delete the lab from Azure completely (stops all lab charges)
#
# Safety: approved response actions run for real, but only inside the lab (web-01). The Claude API key is
# kept only on the server, never in Azure settings or in git. The agents stop for the day at the
# AEGIS_DAILY_BUDGET_USD spending cap (default $10). The server switches itself off every night at 7 PM
# Toronto time in case someone forgets. See docs/azure-lab.md for the step-by-step guide.
set -euo pipefail

usage() { sed -n '2,/^# Safety:/p' "$0" | sed '$d'; exit 1; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\n\033[31m%s\033[0m\n' "$*" >&2; exit 1; }
rand() { (LC_ALL=C tr -dc "$1" </dev/urandom 2>/dev/null || true) | head -c "$2"; }

# --lab and --dry-run are honoured wherever they appear, so "stop --lab laptop" can't stop the wrong lab.
LAB=prospect
DRY_RUN=0
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --lab) [[ -n "${2:-}" ]] || die "Which lab? For example: --lab laptop"; LAB="$2"; shift 2 ;;
    --lab=*) LAB="${1#--lab=}"; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --*) die "Unknown option: $1" ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
set -- ${ARGS[@]+"${ARGS[@]}"}   # this form also works with an empty list on the Mac's old bash
[[ $# -gt 0 ]] || usage

[[ "$LAB" =~ ^[a-z][a-z0-9-]{0,19}$ && "$LAB" != *- ]] || \
  die "Lab names use small letters, digits and dashes, up to 20 characters: $LAB"
if [[ "$LAB" == prospect ]]; then   # the live lab at lab.example.com, created before labs had names
  RG="${AEGIS_LAB_RG:-aegis-lab-rg}"
  VM=aegis-lab
else
  [[ "$LAB" != lab ]] || die "The live prospect lab is called 'prospect'."
  [[ -z "${AEGIS_LAB_RG:-}" ]] || die "Use either --lab or AEGIS_LAB_RG, not both (run: unset AEGIS_LAB_RG)."
  RG="aegis-$LAB-rg"
  VM="aegis-$LAB"
fi
ME="$0"; [[ "$LAB" == prospect ]] || ME="$0 --lab $LAB"   # for the "now run this" hints

USER_NAME=azureuser
BUDGET="${AEGIS_DAILY_BUDGET_USD:-10}"
SHUTDOWN_UTC="${AEGIS_LAB_SHUTDOWN_UTC:-0000}"   # 00:00 UTC = 7 PM in Toronto (winter time)
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ConnectTimeout=15)

# Each lab's region and server size, remembered on this Mac so "create" doesn't need them again after a
# "delete". AEGIS_LAB_LOCATION and AEGIS_LAB_SIZE win when set.
STATE="$ROOT/.azure-labs/$LAB"
remembered() { { grep -E "^$1=[A-Za-z0-9_]+$" "$STATE" 2>/dev/null || true; } | tail -1 | cut -d= -f2; }
LOCATION="${AEGIS_LAB_LOCATION:-$(remembered LOCATION)}"; LOCATION="${LOCATION:-canadaeast}"
SIZE="${AEGIS_LAB_SIZE:-$(remembered SIZE)}"; SIZE="${SIZE:-Standard_B4s_v2}"
remember() {  # remember LOCATION SIZE
  [[ "$DRY_RUN" == 0 && -z "${AEGIS_LAB_RG:-}" ]] || return 0
  mkdir -p "$ROOT/.azure-labs"
  printf 'LOCATION=%s\nSIZE=%s\n' "$1" "$2" > "$STATE"
}

if [[ "$DRY_RUN" == 1 ]]; then
  # Print every Azure and server command instead of running it, answering lookups as if the lab were running.
  show() { printf '  would run:' >&2; printf ' %q' "$@" >&2; printf '\n' >&2; }
  az() {
    show az "$@"
    case "$*" in
      "group exists"*) echo true ;;
      "group show"*) echo "$LAB" ;;
      "network public-ip show"*) echo "$VM.example.invalid" ;;
      "vm show"*) [[ "$COMMAND" != create ]] ;;
      "vm get-instance-view"*) echo "VM running" ;;
    esac
  }
  ssh() { show ssh "$@"; if [[ -p /dev/stdin ]]; then cat >/dev/null; fi; }
  curl() { echo 203.0.113.1; }
  say "DRY RUN: nothing is changed. These are the commands that would run."
fi
COMMAND="$1"

command -v az >/dev/null || die "The Azure CLI is not installed. On a Mac run: brew install azure-cli"
az account show -o none 2>/dev/null || die "You are not signed in to Azure. Run: az login"

lookup_host() {
  az network public-ip show -g "$RG" -n "${VM}PublicIP" --query dnsSettings.fqdn -o tsv 2>/dev/null || true
}
host() { printf '%s' "$HOST_NAME"; }
exists() { az vm show -g "$RG" -n "$VM" -o none 2>/dev/null; }
power() { az vm get-instance-view -g "$RG" -n "$VM" --query "instanceView.statuses[1].displayStatus" -o tsv; }
my_ip() { curl -fsS https://api.ipify.org; }

# Only your current internet address may use SSH. Re-run on every start, because home addresses change.
allow_my_ip() {
  local ip; ip="$(my_ip)" || die "Could not look up your internet address. Check your connection."
  az network nsg rule update -g "$RG" --nsg-name "${VM}NSG" -n ssh-from-admin \
    --source-address-prefixes "$ip/32" -o none 2>/dev/null || \
  az network nsg rule create -g "$RG" --nsg-name "${VM}NSG" -n ssh-from-admin --priority 1000 \
    --access Allow --protocol Tcp --direction Inbound --source-address-prefixes "$ip/32" \
    --destination-port-ranges 22 -o none
}

remote() {  # run lab-server.sh on the server
  local h; h="$(host)"; [[ -n "$h" ]] || die "The lab does not exist yet. Run: $ME create"
  # %q keeps each argument in one piece on the server's shell; lab-server.sh checks what they say
  # shellcheck disable=SC2029
  ssh "${SSH_OPTS[@]}" "$USER_NAME@$h" "sudo bash /opt/aegis/deploy/azure/lab-server.sh$(printf ' %q' "$@")"
}

# A lab's resource group is marked when it's created. Without the mark it belongs to something else (the
# subscription may hold other projects named aegis-...), so refuse to touch it. The prospect lab is older than the marks.
check_group() {
  [[ "$LAB" != prospect ]] || return 0
  case "$(az group exists -n "$RG" || true)" in
    true) ;;
    false) return 0 ;;
    *) die "Could not check the Azure group '$RG'. Nothing was changed. Check your connection and try again." ;;
  esac
  [[ "$(az group show -n "$RG" --query 'tags."aegis-lab"' -o tsv)" == "$LAB" ]] || \
    die "The Azure group '$RG' exists but is not an AegisIQ lab. Nothing was changed. Pick another lab name."
}

confirm_lab() {  # confirm_lab WHAT: the lab's name must be typed, so a command can't hit the wrong lab
  local answer=""
  say "$1"
  if [[ "$DRY_RUN" == 1 ]]; then echo "(you would be asked to type the lab name: $LAB)"; return 0; fi
  read -r -p "Type the lab name ($LAB) to continue: " answer || true
  [[ "$answer" == "$LAB" ]] || die "Cancelled. Nothing was changed."
}

public_ipv4() {  # is $1 one ordinary internet address (not a home-network or reserved one)?
  local a b c d n
  [[ "$1" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
  IFS=. read -r a b c d <<<"$1"
  for n in "$a" "$b" "$c" "$d"; do (( n <= 255 )) || return 1; done
  (( a != 0 && a != 10 && a != 127 && a < 224 )) || return 1
  (( !(a == 172 && b >= 16 && b <= 31) && !(a == 192 && b == 168) )) || return 1
  (( !(a == 169 && b == 254) && !(a == 100 && b >= 64 && b <= 127) ))
}

code_version() {
  echo "$(git -C "$ROOT" rev-parse --short HEAD) ($(git -C "$ROOT" log -1 --format=%cd --date=short)," \
    "$(git -C "$ROOT" rev-parse --abbrev-ref HEAD))"
}

need_running() {
  exists || die "The lab does not exist yet. Run: $ME create"
  [[ "$(power)" == "VM running" ]] || die "The lab server is switched off. Run: $ME start"
  allow_my_ip
}

copy_code() {
  local h; h="$(host)"
  git -C "$ROOT" archive --format=tar HEAD | \
    ssh "${SSH_OPTS[@]}" "$USER_NAME@$h" 'sudo mkdir -p /opt/aegis && sudo tar -x -C /opt/aegis'
  code_version | ssh "${SSH_OPTS[@]}" "$USER_NAME@$h" 'sudo tee /opt/aegis/.deployed-version >/dev/null'
  echo "Copied version: $(code_version)"
  if [[ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]]; then
    echo "Note: this folder has changes that are not committed. Only committed code is copied."
  fi
}

claude_key() {  # prints the key on stdout; every message goes to stderr
  if [[ "$DRY_RUN" == 1 ]]; then printf 'dry-run'; return 0; fi
  local key="${ANTHROPIC_API_KEY:-}"
  if [[ -z "$key" && -f "$ROOT/.env" ]]; then
    key="$(grep -E '^ANTHROPIC_API_KEY=' "$ROOT/.env" | tail -1 | cut -d= -f2- | tr -d '"'"'" || true)"
  fi
  if [[ -z "$key" ]]; then
    echo "The lab needs a Claude API key (it starts with sk-ant-). Create one at" >&2
    echo "https://platform.claude.com/settings/keys and paste it here. It will not show as you paste." >&2
    read -r -s -p "Claude API key: " key; echo >&2
  fi
  [[ "$key" == sk-ant-* ]] || die "That doesn't look like a Claude API key (it should start with sk-ant-)."
  printf '%s' "$key"
}

check_group
HOST_NAME="$(lookup_host)"
echo "Lab: $LAB   Azure group: $RG   Address: ${HOST_NAME:+https://}${HOST_NAME:-not created yet}"
# Note the region and size of a lab that was created before this script remembered them.
if [[ "$DRY_RUN" == 0 && "$1" != create && "$1" != delete && ! -f "$STATE" ]]; then
  found="$(az vm show -g "$RG" -n "$VM" --query '[location, hardwareProfile.vmSize]' -o tsv 2>/dev/null \
    | tr '\t\n' '  ' || true)"
  read -r found_location found_size <<<"$found" || true
  if [[ -n "${found_location:-}" && -n "${found_size:-}" ]]; then remember "$found_location" "$found_size"; fi
fi

case "$1" in
  create)
    exists && die "The lab already exists. Use: $ME start, or $ME delete to start over."
    say "This creates a server in Azure ($SIZE in $LOCATION)."
    echo "Cost while switched on: about US\$0.19 an hour. Disk and address: about US\$10 a month."
    echo "Claude: about US\$3 per attack demo, capped at US\$$BUDGET a day."
    echo "It switches itself off every night at 7 PM Toronto time."
    if [[ "${AEGIS_YES:-}" != 1 && "$DRY_RUN" == 0 ]]; then
      read -r -p "Type YES to create it: " answer; [[ "$answer" == YES ]] || die "Cancelled. Nothing was created."
    fi
    KEY="$(claude_key)"
    PW="$(rand 'A-HJ-NP-Za-km-z2-9' 14)"
    LABEL="$VM-$(rand 'a-z0-9' 6)"

    say "1/6 Resource group '$RG'"
    az group create -n "$RG" -l "$LOCATION" --tags "aegis-lab=$LAB" -o none

    say "2/6 Server (2 to 4 minutes)"
    az vm create -g "$RG" -n "$VM" -l "$LOCATION" --size "$SIZE" \
      --image Canonical:ubuntu-24_04-lts:server:latest --admin-username "$USER_NAME" --generate-ssh-keys \
      --os-disk-size-gb 64 --storage-sku StandardSSD_LRS \
      --public-ip-address "${VM}PublicIP" --public-ip-sku Standard --public-ip-address-allocation static \
      --public-ip-address-dns-name "$LABEL" --nsg "${VM}NSG" --nsg-rule NONE \
      --custom-data "$ROOT/deploy/azure/lab-cloud-init.yaml" -o none || \
      die "Azure did not create the server (see its message above). If it mentions quota or cores, wait until the
CPU limit increase is approved, then run the same command again. Server billing has not started."
    remember "$LOCATION" "$SIZE"
    HOST_NAME="$(lookup_host)"   # it has an address now

    say "3/6 Firewall: the website for everyone, SSH only for you"
    az network nsg rule create -g "$RG" --nsg-name "${VM}NSG" -n web --priority 1010 --access Allow \
      --protocol Tcp --direction Inbound --source-address-prefixes Internet --destination-port-ranges 80 443 -o none
    allow_my_ip
    az vm auto-shutdown -g "$RG" -n "$VM" --time "$SHUTDOWN_UTC" -o none
    H="$(host)"

    say "4/6 Waiting for the server to finish its first boot (about 3 minutes)"
    for _ in $(seq 1 30); do
      ssh "${SSH_OPTS[@]}" "$USER_NAME@$H" true 2>/dev/null && break; sleep 10
    done
    ssh "${SSH_OPTS[@]}" "$USER_NAME@$H" 'cloud-init status --wait >/dev/null || true; docker --version' || \
      die "Docker did not install on the server. Run: $ME delete, then try $ME create again."

    say "5/6 Copying Aegis and its settings"
    copy_code
    {
      printf 'ANTHROPIC_API_KEY=%s\n' "$KEY"
      grep -vE '^(ANTHROPIC_API_KEY|AEGIS_DB|AEGIS_ANALYSTS|AEGIS_DEMO|AEGIS_SCHEDULED_AGENTS|AEGIS_LAB_ADMINS)=' "$ROOT/.env.example"
      printf 'AEGIS_DB=/data/aegis.db\nAEGIS_DEMO=0\nAEGIS_ANALYSTS=admin:%s\n' "$PW"
      printf 'AEGIS_DAILY_BUDGET_USD=%s\nAEGIS_SCHEDULED_AGENTS=0\nAEGIS_LAB_ADMINS=admin\n' "$BUDGET"
      if [[ "$LAB" == laptop ]]; then
        printf 'AEGIS_BANNER={product} laptop lab: a real Wazuh server watches a real Windows laptop and the test '
        printf 'computer web-01. Approved actions run for real on the laptop and on web-01.\n'
      else
        printf 'AEGIS_BANNER={product} live lab: a real Wazuh server watches the test computer web-01. '
        printf 'Approved actions run for real, but only on lab machines.\n'
      fi
    } | ssh "${SSH_OPTS[@]}" "$USER_NAME@$H" 'sudo install -m 600 /dev/stdin /opt/aegis/.env'

    say "6/6 Installing Wazuh, the test computer and Aegis (15 to 20 minutes)"
    remote setup "$H"

    say "Done. Your live lab: https://$H"
    echo "Sign in with:  admin  /  $PW"
    echo "Give a prospect a login with: $ME add acme"
    echo "Run the attack with:          $ME attack"
    echo "Switch it off when finished:  $ME stop"
    ;;
  start)
    exists || die "The lab does not exist yet. Run: $ME create"
    say "Switching the lab on (about 2 minutes, then 3 to 5 more while Wazuh starts)"
    az vm start -g "$RG" -n "$VM" -o none
    allow_my_ip
    echo "Address: https://$(host)"
    echo "Remember: $ME stop when you're done (it also switches off by itself at 7 PM Toronto time)."
    ;;
  stop)
    exists || die "The lab does not exist."
    say "Switching the lab off (deallocating, so the server is no longer billed)"
    az vm deallocate -g "$RG" -n "$VM" -o none
    echo "Off. Your cases and logins are kept for next time."
    ;;
  jamf)
    need_running
    read -r -p "Jamf Pro address (for example https://name.jamfcloud.com): " jurl
    read -r -p "API client ID: " jcid
    read -r -s -p "API client secret (it will not show as you paste): " jsec; echo
    read -r -p "Serial numbers of the test iPads, comma-separated (Return = every iPad): " jdev
    printf '%s\n%s\n%s\n%s\n' "$jurl" "$jcid" "$jsec" "$jdev" | remote jamf-set
    ;;
  laptop)
    [[ "$LAB" != prospect ]] || \
      die "Laptops never connect to the live prospect lab. Run: $ME --lab laptop laptop ${2:-status}"
    RULE=wazuh-from-laptop
    allow_wazuh() {  # allow_wazuh SOURCE PORT...: one rule, replaced as a whole
      local source="$1"; shift
      az network nsg rule update -g "$RG" --nsg-name "${VM}NSG" -n "$RULE" --source-address-prefixes "$source" \
        --destination-port-ranges "$@" -o none 2>/dev/null || \
      az network nsg rule create -g "$RG" --nsg-name "${VM}NSG" -n "$RULE" --priority 1020 --access Allow \
        --protocol Tcp --direction Inbound --source-address-prefixes "$source" --destination-port-ranges "$@" -o none
    }
    case "${2:-status}" in
      open)
        # Computers join with a one-time code from the page and get their own key, so the port for joining with the
        # password (1515) stays closed. Any network may reach the reporting port (1514); Wazuh ignores unknown computers.
        need_running
        remote enrollment-check || \
          die "The enrollment password is not confirmed on, so nothing was opened. Run: $ME update"
        remote laptop-settings || \
          die "The laptop's monitoring settings did not load, so nothing was opened. Run: $ME refresh"
        remote laptop-adding on || die "The Add a device page did not start, so nothing was opened."
        allow_wazuh Internet 1514 8443
        echo "Open: sensors can report from any network (port 1514). Joining needs a one-time code."
        echo "Next: open https://$(host):8443 , sign in as admin and click Add a device. Close it with: $ME laptop deny"
        ;;
      allow)
        IP="${3:-}"
        public_ipv4 "$IP" || die "Give the laptop's own internet address, for example: $ME laptop allow 24.48.0.1
To find it, open https://api.ipify.org in the laptop's browser. Addresses starting 192.168 or 10. won't work."
        need_running
        remote enrollment-check || \
          die "The enrollment password is not confirmed on, so the laptop ports stay closed. Run: $ME update"
        remote laptop-settings || \
          die "The laptop's monitoring settings did not load, so the laptop ports stay closed. Run: $ME refresh"
        allow_wazuh "$IP/32" 1514 1515
        echo "Open: only $IP can reach Wazuh (ports 1514 and 1515). Close it with: $ME laptop deny"
        ;;
      deny)
        exists || die "The lab does not exist."
        az network nsg rule delete -g "$RG" --nsg-name "${VM}NSG" -n "$RULE" -o none
        echo "Closed: no laptop can start a connection to Wazuh."
        if [[ "$(power)" == "VM running" ]]; then
          allow_my_ip
          remote laptop-adding off || echo "The Add a device page is still running, but nobody outside can reach it."
        fi
        echo "A connection that is already open can last a while. To cut a laptop off now: $ME laptop remove NAME"
        ;;
      status)
        need_running
        allowed="$(az network nsg rule list -g "$RG" --nsg-name "${VM}NSG" \
          --query "[?name=='$RULE'].[sourceAddressPrefix || sourceAddressPrefixes[0]]" -o tsv)"
        echo "Laptop address allowed: ${allowed:-none (closed)}"
        remote laptop-status
        ;;
      password) need_running; remote laptop-password ;;
      remove)
        [[ -n "${3:-}" ]] || die "Which laptop? $ME laptop status lists them."
        need_running; remote laptop-remove "$3" ;;
      *) die "Use: laptop open | allow IP | deny | password | status | remove NAME" ;;
    esac
    ;;
  attack|ipad|reset|logins|update|refresh|add|remove|health|domain|jamf-check|jamf-off|viewonly|product)
    if [[ "$1" == reset || "$1" == update ]]; then
      exists || die "The lab does not exist yet. Run: $ME create"
      if [[ "$1" == reset ]]; then confirm_lab "This clears every case in the '$LAB' lab and undoes the attack and any approved actions."
      else confirm_lab "This copies your code to the '$LAB' lab and rebuilds AegisIQ and web-01."; fi
    fi
    need_running
    if [[ "$1" == update || "$1" == refresh || "$1" == domain ]]; then say "Copying your latest code"; copy_code; fi
    remote "$@"
    ;;
  status)
    exists || die "The lab does not exist."
    state="$(power)"
    echo "Server: $state"
    if [[ "$state" == "VM running" ]]; then allow_my_ip; remote status; fi
    echo "Code on this Mac: $(code_version)"
    ;;
  wazuh)
    need_running
    echo "Open https://localhost:5601 in your browser (user admin, password SecretPassword)."
    echo "Your browser will warn about the certificate; that's expected for this private tunnel."
    echo "Press Ctrl+C here to close the tunnel."
    ssh "${SSH_OPTS[@]}" -N -L 5601:127.0.0.1:5601 "$USER_NAME@$(host)"
    ;;
  always-on)
    exists || die "The lab does not exist."
    az vm auto-shutdown -g "$RG" -n "$VM" --off -o none
    echo "The nightly shutdown is off: the lab runs until you stop it (about US\$4.50 a day)."
    ;;
  nightly-off)
    exists || die "The lab does not exist."
    az vm auto-shutdown -g "$RG" -n "$VM" --time "$SHUTDOWN_UTC" -o none
    echo "The lab switches itself off every night at 7 PM Toronto time again."
    ;;
  delete)
    confirm_lab "This deletes the Azure group '$RG': the '$LAB' lab's server, disk, address and all its data."
    az group delete -n "$RG" --yes --no-wait
    say "Deleting in the background. All lab charges stop once it finishes (a few minutes)."
    ;;
  *) usage ;;
esac
