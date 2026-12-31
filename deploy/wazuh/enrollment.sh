#!/usr/bin/env bash
# The enrollment password of a lab's Wazuh server: a computer must send it to join. Used by deploy/setup-lab.sh and
# deploy/azure/lab-server.sh. The password is random per lab and stays in .enrollment/authd.pass on the machine that
# runs Wazuh (never in git); the Wazuh manager and web-01 get their copies from there.
#
#   enrollment.sh prepare        create the password and require it in the manager's settings (before the first start)
#   enrollment.sh ensure         give the running manager the password, then check that it is enforced
#   enrollment.sh check          succeed only if the running manager refuses a wrong password
#   enrollment.sh password       print the password
#   enrollment.sh list           list the enrolled computers and whether they are connected
#   enrollment.sh remove NAME    forget an enrolled computer (it can't report again until it re-enrolls)
#   enrollment.sh rebuild-web01  build the test computer web-01 and enroll it again
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STACK="${AEGIS_WAZUH_STACK:-$ROOT/vendor/wazuh-docker/single-node}"
CONF="$STACK/config/wazuh_cluster/wazuh_manager.conf"
SECRET="$ROOT/.enrollment/authd.pass"
IN_MANAGER=/var/ossec/etc/authd.pass
COMPOSE=(docker compose -f "$STACK/docker-compose.yml")
MANAGER=("${COMPOSE[@]}" exec -T wazuh.manager)

prepare() {
  mkdir -p "$ROOT/.enrollment"
  chmod 700 "$ROOT/.enrollment"
  if [[ ! -s "$SECRET" ]]; then
    (umask 077; python3 -c 'import secrets; print(secrets.token_hex(20))' > "$SECRET")
  fi
  chmod 600 "$SECRET"
  # Edited in place (same file, not a replacement), because the manager container has this file mounted.
  python3 - "$CONF" <<'PY'
import re, sys
path = sys.argv[1]
conf = open(path).read()
auth = re.search(r"<auth>.*?</auth>", conf, re.S)
if not auth:
    sys.exit(f"no <auth> section in {path}")
block = re.sub(r"\s*<use_password>.*?</use_password>", "", auth[0], flags=re.S)
block = block.replace("<auth>", "<auth>\n    <use_password>yes</use_password>", 1)
new = conf[:auth.start()] + block + conf[auth.end():]
if new != conf:
    open(path, "w").write(new)
PY
}

# What the running manager says to a wrong password: enforced, open (no password needed) or down.
probe() {
  python3 - <<'PY'
import socket, ssl
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
tls.check_hostname = False   # the lab manager's certificate is self-signed
tls.verify_mode = ssl.CERT_NONE
try:
    with tls.wrap_socket(socket.create_connection(("127.0.0.1", 1515), 10)) as s:
        s.sendall(b"OSSEC PASS: not-the-password OSSEC A:'aegis-password-check'\n")
        answer = s.recv(4096)
except OSError:
    answer = b""
print("enforced" if b"Invalid password" in answer else "open" if answer else "down")
PY
}

wait_until_up() {  # up to 5 minutes; Wazuh is slow to start. Prints the last answer.
  local state=down
  for _ in $(seq 1 60); do
    state="$(probe)"
    [[ "$state" == down ]] || break
    sleep 5
  done
  echo "$state"
}

has_our_password() { "${MANAGER[@]}" cat "$IN_MANAGER" 2>/dev/null </dev/null | cmp -s - "$SECRET"; }

check() {
  [[ -s "$SECRET" ]] || { echo "This lab has no enrollment password yet."; return 1; }
  local state; state="$(wait_until_up)"
  case "$state" in
    enforced) ;;
    open) echo "Wazuh accepts computers WITHOUT a password."; return 1 ;;
    *) echo "Wazuh is not answering."; return 1 ;;
  esac
  has_our_password || { echo "Wazuh wants a different password from the one stored for this lab."; return 1; }
  echo "Enrollment password: on (a wrong password was refused)."
}

ensure() {
  prepare
  # Wait for the first start to finish: the manager fills its settings folder then, and only if it is empty.
  local state; state="$(wait_until_up)"
  [[ "$state" != down ]] || { echo "Wazuh did not answer in 5 minutes."; return 1; }
  if [[ "$state" != enforced ]] || ! has_our_password; then
    # The settings folder is a Docker volume, so the password survives restarts and rebuilds.
    "${MANAGER[@]}" sh -c "umask 027; cat > $IN_MANAGER; chown root:wazuh $IN_MANAGER; chmod 640 $IN_MANAGER" < "$SECRET"
    # If the restart fails, take the password back out so the next run tries again.
    "${COMPOSE[@]}" restart wazuh.manager || { "${MANAGER[@]}" rm -f "$IN_MANAGER" </dev/null; return 1; }
  fi
  check
}

remove() {  # remove NAME: 0 removed, 3 not enrolled
  local name="$1" agents="" id
  [[ "$name" =~ ^[A-Za-z0-9._-]{2,128}$ ]] || { echo "Not a computer name: $name"; return 1; }
  # Wazuh may still be starting, so wait until it can list its computers.
  for _ in $(seq 1 60); do
    agents="$("${MANAGER[@]}" /var/ossec/bin/manage_agents -l 2>/dev/null </dev/null || true)"
    if [[ "$agents" == *"Available agents"* || "$agents" == *"No agent available"* ]]; then break; fi
    agents=""; sleep 5
  done
  [[ -n "$agents" ]] || { echo "Wazuh did not answer in 5 minutes."; return 1; }
  id="$(awk -v want="$name" -F', ' '$2 == "Name: " want {sub(/.*ID: /, "", $1); print $1; exit}' <<<"$agents")"
  [[ -n "$id" ]] || { echo "$name is not enrolled."; return 3; }
  printf 'y\n' | "${MANAGER[@]}" /var/ossec/bin/manage_agents -r "$id" >/dev/null
  echo "Removed $name."
}

rebuild_web01() {
  cd "$ROOT/deploy/lab-endpoint"
  docker compose build
  # Stop the old one first so it can't enroll again, then forget it: Wazuh refuses a new computer with the name
  # of one that was connected in the last hour.
  docker compose stop
  local rc=0; remove web-01 || rc=$?
  [[ "$rc" == 0 || "$rc" == 3 ]] || return "$rc"
  docker compose up -d --force-recreate
}

case "${1:-}" in
  prepare|ensure|check) "$1" ;;
  password) cat "$SECRET" ;;
  list) "${MANAGER[@]}" /var/ossec/bin/agent_control -l </dev/null ;;
  remove) remove "${2:?usage: enrollment.sh remove NAME}" ;;
  rebuild-web01) rebuild_web01 ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
