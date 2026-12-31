#!/usr/bin/env bash
# Deploy the Ascend Aegis prospect demo (showcase mode) to Azure App Service.
#
#   deploy/azure/deploy-demo.sh                  deploy or update the site (creates a "demo" login the first time)
#   deploy/azure/deploy-demo.sh example acme     deploy, and give these prospects a login (new password each)
#   deploy/azure/deploy-demo.sh --show-logins    print the site address and every login
#   deploy/azure/deploy-demo.sh --remove acme    take away a prospect's login
#   deploy/azure/deploy-demo.sh --delete         delete the whole demo from Azure (stops all charges)
#
# Safe by design: no Wazuh, no Claude API key, approved actions are simulated, and every prospect gets a
# private copy of the sample cases that resets daily. See docs/azure.md for the step-by-step guide.
set -euo pipefail

RG="${AEGIS_RG:-}"
LOCATION="${AEGIS_LOCATION:-canadacentral}"
SKU="${AEGIS_SKU:-F1}"            # F1 = free. B1 = about US$13-15/month, always on, faster.
PLAN="${AEGIS_PLAN:-aegis-demo-plan}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
NAME_FILE="$ROOT/.azure-demo-app"

# Random characters. `|| true` because tr is cut off by head on purpose, which pipefail would treat as an error.
rand() { (LC_ALL=C tr -dc "$1" </dev/urandom 2>/dev/null || true) | head -c "$2"; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf '\n\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

command -v az >/dev/null || die "The Azure CLI is not installed. On a Mac run: brew install azure-cli"
az account show -o none 2>/dev/null || die "You are not signed in to Azure. Run: az login"

if [[ -n "${AEGIS_APP:-}" ]]; then APP="$AEGIS_APP"
elif [[ -f "$NAME_FILE" ]]; then APP="$(cat "$NAME_FILE")"
else APP="aegis-demo-$(rand 'a-z0-9' 6)"; fi
URL="https://$APP.azurewebsites.net"
# An existing site keeps its own resource group (e.g. aegis-demo-east-rg if it was created in another region).
if [[ -z "$RG" ]]; then
  RG="$(az webapp list --query "[?name=='$APP'].resourceGroup | [0]" -o tsv 2>/dev/null || true)"
  if [[ -z "$RG" || "$RG" == "None" ]]; then RG="aegis-demo-rg"; fi
fi

current_logins() {
  az webapp config appsettings list -n "$APP" -g "$RG" --query "[?name=='AEGIS_ANALYSTS'].value | [0]" -o tsv \
    2>/dev/null || true
}

show_logins() {
  say "Demo site: $URL"
  local raw; raw="$(current_logins)"
  if [[ -z "$raw" || "$raw" == "None" ]]; then echo "No logins yet."; return; fi
  echo "Logins (user name / password):"
  tr ',' '\n' <<<"$raw" | sed 's/:/  \/  /; s/^/  /'
}

set_logins() {
  az webapp config appsettings set -n "$APP" -g "$RG" --settings "AEGIS_ANALYSTS=$1" -o none
}

new_password() { rand 'A-HJ-NP-Za-km-z2-9' 14; }

case "${1:-}" in
  --show-logins) show_logins; exit 0 ;;
  --delete)
    say "This deletes the resource group '$RG' and everything in it, including the demo site."
    read -r -p "Type DELETE to continue: " answer
    [[ "$answer" == "DELETE" ]] || die "Cancelled."
    az group delete -n "$RG" --yes --no-wait
    rm -f "$NAME_FILE"
    say "Deleting in the background. Charges stop once it finishes (a few minutes)."
    exit 0 ;;
  --remove)
    shift; [[ $# -gt 0 ]] || die "Say whose login to remove, e.g. --remove acme"
    raw="$(current_logins)"; keep=()
    IFS=',' read -r -a pairs <<<"$raw"
    for pair in "${pairs[@]:-}"; do
      name="${pair%%:*}"; drop=0
      for r in "$@"; do if [[ "$name" == "$r" ]]; then drop=1; fi; done
      if [[ $drop == 0 && -n "$name" ]]; then keep+=("$pair"); fi
    done
    set_logins "$(IFS=','; echo "${keep[*]:-}")"
    show_logins; exit 0 ;;
  -*) die "Unknown option $1. See the top of this script for usage." ;;
esac

for name in "$@"; do
  [[ "$name" =~ ^[A-Za-z0-9._-]{1,40}$ ]] || die "Login names may use letters, digits, dot, dash and underscore: $name"
done

say "1/5 Resource group '$RG' in $LOCATION"
az group create -n "$RG" -l "$LOCATION" -o none

say "2/5 App Service plan '$PLAN' (size $SKU)"
az appservice plan show -n "$PLAN" -g "$RG" -o none 2>/dev/null || \
  az appservice plan create -n "$PLAN" -g "$RG" -l "$LOCATION" --is-linux --sku "$SKU" -o none

say "3/5 Web app '$APP'"
if ! az webapp show -n "$APP" -g "$RG" -o none 2>/dev/null; then
  az webapp create -n "$APP" -g "$RG" -p "$PLAN" --runtime "PYTHON:3.12" -o none
fi
echo "$APP" > "$NAME_FILE"

say "4/5 Settings and logins"
raw="$(current_logins)"; if [[ "$raw" == "None" ]]; then raw=""; fi
created=()
if [[ $# -eq 0 && -z "$raw" ]]; then set -- demo; fi
for name in "$@"; do
  pw="$(new_password)"; kept=()
  IFS=',' read -r -a pairs <<<"$raw"
  for pair in "${pairs[@]:-}"; do
    if [[ -n "$pair" && "${pair%%:*}" != "$name" ]]; then kept+=("$pair"); fi
  done
  kept+=("$name:$pw"); raw="$(IFS=','; echo "${kept[*]}")"; created+=("$name  /  $pw")
done
az webapp config appsettings set -n "$APP" -g "$RG" -o none --settings \
  AEGIS_SHOWCASE=1 AEGIS_DEMO=1 AEGIS_SHOWCASE_DIR=/home/data/showcase AEGIS_SHOWCASE_RESET_HOURS=24 \
  AEGIS_SHOWCASE_AGENT_RUNS_PER_DAY=0 SCM_DO_BUILD_DURING_DEPLOYMENT=true WEBSITES_PORT=8000 \
  "AEGIS_ANALYSTS=$raw"
az webapp config set -n "$APP" -g "$RG" -o none \
  --startup-file "python -m aegis.cli serve --host 0.0.0.0 --port 8000"
az webapp update -n "$APP" -g "$RG" --https-only true -o none

say "5/5 Uploading the code (Azure installs it; this takes 3 to 8 minutes)"
zip="$(mktemp -d)/aegis-demo.zip"
git -C "$ROOT" archive --format=zip -o "$zip" HEAD
az webapp deploy -n "$APP" -g "$RG" --src-path "$zip" --type zip --track-status false -o none
rm -f "$zip"

say "Done. Your demo site: $URL"
echo "It can take a minute or two to start the first time. Sign in with:"
if [[ ${#created[@]} -gt 0 ]]; then printf '  %s\n' "${created[@]}"; else echo "  (existing logins: run $0 --show-logins)"; fi
echo
echo "Send each prospect the address and their own login. Send the password in a separate message."
