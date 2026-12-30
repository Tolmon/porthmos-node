#!/bin/bash
# The privileged helper under real systemd with a real Docker: who it answers, what, and what it refuses.
# Makes containers and installs a test module: only for a throwaway machine with the Node and docker.io
# installed (see vm-check.sh).
#   sudo scripts/helper-check.sh <discovery_probe binary>
set -euo pipefail

probe=$1
sock=/run/porthmos-helper.sock
audit=/var/lib/porthmos-helper/audit.jsonl
unit=porthmos-module-discovery
fail() { echo "FAILED: $*" >&2; journalctl -u porthmos-helper -u "$unit" --no-pager | tail -n 30 >&2; exit 1; }
as() { local user=$1; shift; setpriv --reuid="$user" --regid="$(id -g "$user")" --clear-groups "$@"; }

# An image made of this machine's own `sleep`, so nothing is pulled.
# shellcheck disable=SC2046
tar -chf - /bin/sleep $(ldd /bin/sleep | grep -o '/[^ )]*') | docker import - local/check >/dev/null
docker run -d --name web -p 127.0.0.1:8080:80 -e TOKEN=hunter2 --label secret=hunter2 local/check /bin/sleep 600 >/dev/null
docker create --name idle -e TOKEN=hunter2 local/check /bin/sleep hunter2 >/dev/null

echo "== the socket is the discovery module's alone"
[ "$(stat -c '%a %U %G' "$sock")" = "600 $unit $unit" ] || fail "socket: $(stat -c '%a %U %G' "$sock")"
connect='import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])'
for user in porthmos nobody; do
    if out=$(as "$user" python3 -c "$connect" "$sock" 2>&1); then fail "$user reached the helper"; fi
    grep -q PermissionError <<<"$out" || fail "$user: $out"
done
systemd-analyze verify /usr/lib/systemd/system/porthmos-helper.{service,socket}

# `ask <user> <line>`: what comes back until the helper closes, or one line for an answered request.
ask() {
    as "$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect(sys.argv[1])
try:
    s.sendall(sys.argv[2].encode() + b"\n")
    print(s.makefile().readline(), end="")
except (BrokenPipeError, ConnectionResetError):
    pass
' "$sock" "$2"
}

echo "== the kernel's word on who asks is checked too: root passes the file mode and is refused"
[ -z "$(ask root '{"operation":"containers.list"}')" ] || fail "answered root"
grep -q '"helper.caller_refused"' "$audit" || fail "not audited"

echo "== one request, and only the six fields"
list=$(ask "$unit" '{"operation":"containers.list"}')
echo "$list"
python3 -c '
import json, sys
got = {c["name"]: c for c in json.loads(sys.argv[1])["containers"]}
assert set(got) == {"web", "idle"}, got
for c in got.values():
    assert set(c) == {"id", "name", "image", "state", "status", "ports"}, c
    assert c["image"] == "local/check", c
assert got["web"]["state"] == "running" and got["idle"]["state"] == "created", got
assert {"ip": "127.0.0.1", "private": 80, "public": 8080, "protocol": "tcp"} in got["web"]["ports"], got
' "$list" || fail "the list"
grep -q hunter2 <<<"$list" && fail "an env, label or command got through"

echo "== anything else is refused, and audited"
for request in '{"operation":"shell"}' '{"operation":"containers.list","args":["-a"]}' 'sh -c id'; do
    answer=$(ask "$unit" "$request")
    grep -qE '^\{"error":"helper\.(bad_request|unknown_operation)"\}$' <<<"$answer" || fail "$request: $answer"
done
[ "$(grep -c -E 'helper\.(bad_request|unknown_operation)' "$audit")" = 3 ] || fail "refusals not audited"
[ "$(stat -c '%a %U' "$audit")" = "600 root" ] || fail "audit log: $(stat -c '%a %U' "$audit")"

echo "== the helper is root with no capability, no network, filtered calls and no program to run"
pid=$(systemctl show -p MainPID --value porthmos-helper)
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$pid/status" || fail "has capabilities"
grep -q '^CapBnd:[[:space:]]*0*$' "/proc/$pid/status" || fail "may gain capabilities"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"
grep -q '^NoNewPrivs:[[:space:]]*1' "/proc/$pid/status" || fail "may gain privileges"
[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || fail "shares the network"
[ -z "$(ps --ppid "$pid" -o pid=)" ] || fail "has children"
nsenter -t "$pid" -m -- /usr/bin/true 2>/dev/null && fail "could run another program"

echo "== the discovery module connects, then shuts itself in"
install -m 755 "$probe" /usr/local/bin/discovery_probe
# The probe takes the installed module's place, and this script the Node's, so neither may be running.
systemctl stop porthmos-node porthmos-module-discovery.socket porthmos-module-discovery.service
tmp=$(mktemp -d)
(cd "$tmp" && /usr/local/bin/discovery_probe units /usr/local/bin/discovery_probe)
install -m 644 "$tmp/$unit.service" "$tmp/$unit.socket" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now "$unit.socket"
# Not through `as`: `$!` would be the function's subshell, and killing it would leave the sleeper.
setpriv --reuid=porthmos --regid=porthmos --clear-groups python3 -c 'import socket, time; s = socket.socket(socket.AF_UNIX); s.connect("/run/porthmos-modules/discovery.sock"); time.sleep(600)' &
hold=$!
trap 'kill $hold 2>/dev/null || true' EXIT
report=/var/lib/porthmos-modules/discovery/containers
for _ in $(seq 100); do [ -f "$report" ] && break; sleep 0.2; done
cat "$report" || fail "no report"
[ "$(grep -c '^Ok(.*name: "web"' "$report")" = 2 ] || fail "the module was not given the list"
grep -qx 'another connection: false' "$report" || fail "it could connect again"
kill "$hold"
# The installed module and the Node, back in their places.
systemctl stop "$unit.socket" "$unit.service"
rm "/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.socket"
systemctl daemon-reload
systemctl start "$unit.socket" porthmos-node

echo "== without Docker it says so"
systemctl stop docker.socket docker.service
[ "$(ask "$unit" '{"operation":"containers.list"}')" = '{"error":"helper.docker_unavailable"}' ] || fail "docker stopped"
systemctl start docker.socket docker.service

echo "== restarted, it serves again"
systemctl restart porthmos-helper
grep -q '"containers"' <<<"$(ask "$unit" '{"operation":"containers.list"}')" || fail "after a restart"
echo "all helper checks passed"
