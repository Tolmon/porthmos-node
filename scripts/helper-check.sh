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
fail() { echo "FAILED: $*" >&2; journalctl -u porthmos-helper -u "$unit" -u netlink-check --no-pager | tail -n 30 >&2; exit 1; }
as() { local user=$1; shift; setpriv --reuid="$user" --regid="$(id -g "$user")" --clear-groups "$@"; }

# An image made of this machine's own `sleep`, so nothing is pulled.
# shellcheck disable=SC2046
tar -chf - /bin/sleep $(ldd /bin/sleep | grep -o '/[^ )]*') | docker import - local/check >/dev/null
docker run -d --name web -p 127.0.0.1:8080:80 -e TOKEN=hunter2 --label secret=hunter2 local/check /bin/sleep 600 >/dev/null
docker create --name idle -e TOKEN=hunter2 local/check /bin/sleep hunter2 >/dev/null

echo "== the socket is for the discovery and logs modules alone"
[ "$(stat -c '%a %U %G' "$sock")" = "660 $unit porthmos-helper" ] || fail "socket: $(stat -c '%a %U %G' "$sock")"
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

echo "== what the running one uses, and nothing else about it"
use=$(ask "$unit" '{"operation":"containers.usage"}')
echo "$use"
python3 -c '
import json, sys
got = json.loads(sys.argv[1])["usage"]
assert len(got) == 1 and set(got[0]) == {"id", "cpu_ns", "system_ns", "cpus", "memory_bytes", "rx_bytes", "tx_bytes"}, got
assert got[0]["memory_bytes"] > 0 and got[0]["system_ns"] > got[0]["cpu_ns"] and got[0]["cpus"] > 0, got
' "$use" || fail "the usage"

echo "== the services and the addresses, as the server itself has them"
ask "$unit" '{"operation":"services.list"}' >/tmp/services.json
ask "$unit" '{"operation":"interfaces.list"}' >/tmp/addresses.json
python3 -c '
import json, subprocess
services = json.load(open("/tmp/services.json"))["services"]
assert set(services) == {"units", "files"}, set(services)
assert all(set(u) == {"name", "load", "active", "sub", "description"} for u in services["units"])
assert all(set(f) == {"name", "state"} for f in services["files"])
run = lambda *c: subprocess.run(c, check=True, capture_output=True, text=True).stdout.splitlines()
args = ["--type=service", "--plain", "--no-legend", "--no-pager"]
units = {line.split()[0] for line in run("systemctl", "list-units", "--all", "--full", *args)}
files = {tuple(line.split()[:2]) for line in run("systemctl", "list-unit-files", *args)}
assert {u["name"] for u in services["units"]} == units, units ^ {u["name"] for u in services["units"]}
assert {(f["name"], f["state"]) for f in services["files"]} == files
got = json.load(open("/tmp/addresses.json"))["addresses"]
names = {line.split(":")[1].strip().split("@")[0]: int(line.split(":")[0]) for line in run("ip", "-o", "link")}
want = {(names[line.split()[1]], line.split()[3]) for line in run("ip", "-o", "addr")}
assert {(a["index"], a["address"] + "/" + str(a["prefix"])) for a in got} == want, (got, want)
assert any(a["address"].startswith("10.0.2.") for a in got), got
print(len(units), "units,", len(files), "unit files,", len(got), "addresses")
' || fail "services or addresses"

echo "== anything else is refused, and audited"
for request in '{"operation":"shell"}' '{"operation":"containers.list","args":["-a"]}' 'sh -c id' '{"operation":"containers.usage","id":"web"}' \
    '{"operation":"services.list","args":["ssh"]}' '{"operation":"interfaces.list","name":"eth0"}'; do
    answer=$(ask "$unit" "$request")
    grep -qE '^\{"error":"helper\.(bad_request|unknown_operation)"\}$' <<<"$answer" || fail "$request: $answer"
done
[ "$(grep -c -E 'helper\.(bad_request|unknown_operation)' "$audit")" = 6 ] || fail "refusals not audited"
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

echo "== the netlink socket it is given changes nothing, and it cannot make one of its own"
# The helper's own unit, running this instead of the helper.
cat >/etc/systemd/system/netlink-check.socket <<'END'
[Socket]
ListenStream=/run/netlink-check.sock
ListenNetlink=route
END
sed -e 's/^ExecStart=.*/ExecStart=\/usr\/bin\/python3 \/usr\/local\/lib\/netlink-check.py/' \
    -e 's/^ExecPaths=.*/ExecPaths=\/usr/' -e 's/^Restart=.*/Restart=no/' -e '/^Requires=/d' -e '/^After=/d' \
    /usr/lib/systemd/system/porthmos-helper.service >/etc/systemd/system/netlink-check.service
cat >/usr/local/lib/netlink-check.py <<'END'
import os, socket, struct, sys
# What it finds goes back on the connection that started it: the journal is late, and searching it by time is fragile.
with socket.socket(fileno=3) as listener:
    sys.stdout = listener.accept()[0].makefile("w")
try:
    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    print("MADE a netlink socket")
except OSError as error:
    print("refused: a netlink socket of its own,", error.errno)
routes = socket.socket(fileno=4)
routes.settimeout(5)
def attribute(kind, value):
    return struct.pack("=HH4s", 8, kind, value)
def write(what, kind, flags, body):
    # A request, acknowledged: the answer is an error number, 0 for done.
    routes.send(struct.pack("=IHHII", 16 + len(body), kind, 5 | flags, 7, 0) + body)
    error = -struct.unpack("=i", routes.recv(4096)[16:20])[0]
    print({0: "CHANGED", 1: "refused"}.get(error, f"error {error}") + ": " + what)
    return error
address = struct.pack("=BBBBI", socket.AF_INET, 32, 0, 0, 1) + attribute(2, bytes([10, 9, 9, 9]))
if write("a new address", 20, 0x600, address) == 0:
    write("the address removed", 21, 0, address)
else:
    write("a new route", 24, 0x600, struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 254, 3, 253, 1, 0)
          + attribute(1, bytes([10, 9, 9, 8])) + attribute(4, struct.pack("=I", 1)))
    write("the loopback set down", 16, 0, struct.pack("=BxHiII", 0, 0, 1, 0, 1))
END
# `try`: runs it once, and gives what it said.
try() {
    systemctl daemon-reload
    systemctl start netlink-check.socket
    python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect("/run/netlink-check.sock"); print(s.makefile().read(), end="")'
    systemctl stop netlink-check.socket netlink-check.service
}
said=$(try)
echo "$said"
grep -q '^refused: a netlink socket of its own' <<<"$said" || fail "it can make a netlink socket"
for what in 'a new address' 'a new route' 'the loopback set down'; do
    grep -qx "refused: $what" <<<"$said" || fail "it can change the network: $what"
done
grep -q 10.9.9.9 <<<"$(ip -o addr)" && fail "the address was added"
# Only the missing capability stands in the way: with it, the same write goes through, so the test means something.
sed -i 's/^CapabilityBoundingSet=.*/CapabilityBoundingSet=CAP_NET_ADMIN/' /etc/systemd/system/netlink-check.service
said=$(try)
echo "$said"
grep -qx 'CHANGED: a new address' <<<"$said" || fail "the write does not work even with the capability"
rm /etc/systemd/system/netlink-check.{socket,service} /usr/local/lib/netlink-check.py
systemctl daemon-reload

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

echo "== the logs module may ask for a log only, the discovery module never"
logs=porthmos-module-logs
# Its unit gives it the group; this does the same.
asked() { setpriv --reuid="$logs" --regid="$logs" --groups=porthmos-helper python3 -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(20); s.connect(sys.argv[1])
s.sendall(sys.argv[2].encode() + b"\n"); print(s.makefile().readline(), end="")' "$sock" "$1"; }
query='{"operation":"containers.logs","container":"web","since_ns":0,"until_ns":9000000000000000000,"lines":5}'
grep -q '^{"logs":' <<<"$(asked "$query")" || fail "logs: $(asked "$query")"
[ "$(asked '{"operation":"containers.list"}')" = '{"error":"helper.not_allowed"}' ] || fail "logs got the list"
[ "$(ask "$unit" "$query")" = '{"error":"helper.not_allowed"}' ] || fail "discovery read a log"
for name in '../x' 'web/json' 'web?tail=all'; do
    [ "$(asked "${query/\"web\"/\"$name\"}")" = '{"error":"helper.bad_request"}' ] || fail "name $name"
done

echo "== without Docker it says so"
systemctl stop docker.socket docker.service
[ "$(ask "$unit" '{"operation":"containers.list"}')" = '{"error":"helper.docker_unavailable"}' ] || fail "docker stopped"
systemctl start docker.socket docker.service

echo "== restarted, it serves again"
systemctl restart porthmos-helper
grep -q '"containers"' <<<"$(ask "$unit" '{"operation":"containers.list"}')" || fail "after a restart"
echo "all helper checks passed"
