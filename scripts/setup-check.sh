#!/bin/bash
# The docker-host, caddy and node blueprints run on the server itself, with no SSH login open, then checked again.
# Turns on a firewall and installs packages: for a throwaway machine only (see vm-check.sh).
#   sudo setup-check.sh, from a folder holding the three .toml files; its output goes to the serial console
set -euo pipefail

exec >/dev/ttyS0 2>&1
trap '[ $? = 0 ] && echo "setup-check: passed" || echo "setup-check: FAILED"' EXIT
cd "$(dirname "$(readlink -f "$0")")"
fail() { echo "FAILED: $*"; exit 1; }
# `command <blueprint> <step id> <check|action|verify>`, run with sh as the engine does.
command_of() {
    sh -c "$(python3 -c 'import sys, tomllib
print({s["id"]: s for s in tomllib.load(open(sys.argv[1], "rb"))["steps"]}[sys.argv[2]][sys.argv[3]])' "$1.toml" "$2" "$3")"
}
ids() { python3 -c 'import sys, tomllib; print(*[s["id"] for s in tomllib.load(open(sys.argv[1], "rb"))["steps"]])' "$1.toml"; }

while [ -n "$(ss -Htn state established '( sport = :22 )')" ]; do sleep 1; done

echo "== password login on, and no key login to prove: SSH is not changed"
echo "PasswordAuthentication yes" >/etc/ssh/sshd_config.d/00-0check.conf
! command_of docker-host ssh-keys-only check || fail "ssh-keys-only is satisfied with password login on"
! command_of docker-host ssh-keys-only action || fail "ssh-keys-only ran without a key login"
[ ! -e /etc/ssh/sshd_config.d/00-porthmos.conf ] || fail "SSH was changed"
rm /etc/ssh/sshd_config.d/00-0check.conf

# Release 0.1.0 is signed with the retired key, so until there is a later one the node step can only refuse
# (PTH-TMAC). Remove this with that release.
old=
if curl -fsSL --retry 3 https://github.com/Tolmon/porthmos-node/releases/latest/download/latest.json |
    grep -q '"version": "0.1.0"'; then old=node; fi

for blueprint in docker-host caddy node; do
    for id in $(ids $blueprint); do
        if [ "$id" = "$old" ]; then
            ! command_of node node action || fail "installed a release signed with the retired key"
            ! command -v porthmos-node >/dev/null || fail "the refused release left the Node"
            continue
        fi
        command_of $blueprint "$id" check && continue
        echo "-- apply $blueprint $id"
        command_of $blueprint "$id" action || fail "action of $id"
        command_of $blueprint "$id" verify || fail "verify of $id"
        command_of $blueprint "$id" check || fail "check after $id"
    done
done

echo "== a second run changes nothing"
for blueprint in docker-host caddy node; do
    for id in $(ids $blueprint); do
        [ "$id" = "$old" ] || command_of $blueprint "$id" check || fail "$blueprint $id is not satisfied"
    done
done
ufw status | grep -qx "Status: active" || fail "the firewall is off"
