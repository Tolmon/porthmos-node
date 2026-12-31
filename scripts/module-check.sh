#!/bin/bash
# What systemd holds a module to, with the units as `porthmos_node::module::units` writes them. Installs the
# probe module: only for a throwaway machine with the Node installed (see vm-check.sh).
#   sudo scripts/module-check.sh <probe binary>
set -euo pipefail

probe=$1
here=$(dirname "$(readlink -f "$0")")
unit=porthmos-module-probe
sock=/run/porthmos-modules/probe.sock
state=/var/lib/porthmos-modules/probe
fail() { echo "FAILED: $*" >&2; journalctl -u "$unit.service" -u "$unit.socket" --no-pager | tail -n 30 >&2; exit 1; }

install -m 755 "$probe" /usr/local/bin/probe
tmp=$(mktemp -d)
(cd "$tmp" && /usr/local/bin/probe units /usr/local/bin/probe)
install -m 644 "$tmp/$unit.service" "$tmp/$unit.socket" /etc/systemd/system/
install -D -m 644 "$tmp/$unit.conf" "/etc/sysusers.d/$unit.conf"
systemd-analyze verify "/etc/systemd/system/$unit.service" "/etc/systemd/system/$unit.socket"
systemd-sysusers
systemctl daemon-reload
systemctl enable --now "$unit.socket"
# Something of another module's for the probe to go after.
install -d -m 700 -o nobody -g nogroup /var/lib/porthmos-modules/other
echo kept >/var/lib/porthmos-modules/other/file
test -s /var/lib/porthmos-node-key/node.key

echo "== only the Node may connect"
test "$(stat -c '%a %U %G' "$sock")" = "600 porthmos porthmos"
connect='import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])'
if setpriv --reuid=nobody --regid=porthmos --clear-groups python3 -c "$connect" "$sock" 2>/dev/null; then
    fail "a member of the porthmos group reached the module"
fi

echo "== the Node, under its own restrictions, reaches it and it works"
properties=()
while read -r line; do properties+=(-p "$line"); done < <(grep -E \
    "^(SystemCall|NoNewPrivileges|CapabilityBoundingSet|Protect|ProcSubset|Private|IPAddressDeny|Restrict|LockPersonality|MemoryDenyWriteExecute|User|Group|UMask)[A-Za-z]*=" \
    "$(systemctl show -p FragmentPath --value porthmos-node)")
# `ask <kind> [kind to wait for]`: connects as the Node does, and sends the event once the module has beaten.
ask() {
    systemd-run --wait --pipe --quiet "${properties[@]}" /usr/bin/python3 -c '
import json, socket, sys
kind, want = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX)
s.settimeout(30)
s.connect("/run/porthmos-modules/probe.sock")
lines = s.makefile("r")
assert lines.readline(), "closed"
s.sendall((json.dumps({"source": "node", "kind": kind, "about": "hello"}) + "\n").encode())
for line in lines:
    if want and line.strip() and json.loads(line)["kind"] == want:
        break
    if not want and not line.strip():
        continue
else:
    print("closed")
' "$1" "${2:-}"
}
ask probe.echo probe.echoed
report=$(cat "$state/report")
echo "$report"
worked=$(sed -n 's/^true //p' <<<"$report")
[ "$worked" = $'use its own folder\nmake a folder in its own\nrun a program' ] || fail "the module could do more"

echo "== its own user, folder, cgroup limits and no network"
# The last connection closed, so the module has left; connect again and hold it.
python_hold='import socket, time; s = socket.socket(socket.AF_UNIX); s.connect("/run/porthmos-modules/probe.sock"); time.sleep(600)'
setpriv --reuid=porthmos --regid=porthmos --clear-groups python3 -c "$python_hold" &
hold=$!
trap 'kill $hold 2>/dev/null || true' EXIT
for _ in $(seq 50); do [ "$(systemctl is-active "$unit")" = active ] && break; sleep 0.2; done
pid=$(systemctl show -p MainPID --value "$unit")
[ "$(ps -o user:32= -p "$pid" | tr -d ' ')" = "$unit" ] || fail "runs as $(ps -o user:32= -p "$pid")"
[ "$(stat -c '%a %U' "$state")" = "700 $unit" ] || fail "its folder: $(stat -c '%a %U' "$state")"
cgroup=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")
[ "$(cat "$cgroup/memory.max")" = $((64 << 20)) ] || fail memory
[ "$(cat "$cgroup/pids.max")" = 32 ] || fail tasks
[ "$(cat "$cgroup/cpu.max")" = "25000 100000" ] || fail cpu
[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || fail "shares the network"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status"
kill "$hold"

echo "== the unit alone, without the module's own sandbox, shuts it in too"
properties_of_module=()
while read -r line; do properties_of_module+=(-p "$line"); done < <(grep -E \
    "^(SystemCall|NoNewPrivileges|CapabilityBoundingSet|Protect|ProcSubset|Private|IPAddressDeny|Restrict|LockPersonality|MemoryDenyWriteExecute|User|Group|UMask)[A-Za-z]*=" \
    "/etc/systemd/system/$unit.service")
systemd-run --wait --pipe --quiet "${properties_of_module[@]}" /usr/bin/python3 -c '
import socket
def refused(what, attempt):
    try:
        attempt()
    except OSError as error:
        print("refused:", what, error)
    else:
        raise SystemExit("not refused: " + what)
refused("an internet socket", lambda: socket.socket(socket.AF_INET))
refused("the Node socket", lambda: socket.socket(socket.AF_UNIX).connect("/run/porthmos-node/node.sock"))
refused("another module", lambda: socket.socket(socket.AF_UNIX).connect("/run/porthmos-modules/probe.sock"))
refused("the Node key", lambda: open("/var/lib/porthmos-node-key/node.key", "rb"))
refused("another folder", lambda: open("/var/lib/porthmos-modules/other/file", "rb"))
refused("writing outside", lambda: open("/etc/probe", "w"))
'

echo "== past its memory it is killed, and starts again"
since=$(date '+%Y-%m-%d %H:%M:%S')
[ "$(ask probe.hog)" = closed ] || fail "not killed for memory"
sleep 1
grep -m1 -i oom <<<"$(journalctl -u "$unit" --since "$since" --no-pager)" || fail "no out-of-memory kill"
ask probe.echo probe.echoed

echo "== stuck, the watchdog replaces it"
since=$(date '+%Y-%m-%d %H:%M:%S')
[ "$(ask probe.hang)" = closed ] || fail "not killed when stuck"
sleep 1
grep -m1 -i watchdog <<<"$(journalctl -u "$unit" --since "$since" --no-pager)" || fail "no watchdog kill"
ask probe.echo probe.echoed
echo "all module checks passed"
