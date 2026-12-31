#!/bin/bash
# The scrape module under real systemd: it reads what the owner listed on loopback into the metrics history,
# and its unit's processes reach no other address. Leaves no list behind: only for a throwaway machine with the
# Node installed (see vm-check.sh).
#   sudo scripts/scrape-check.sh, from a member of the porthmos group
set -euo pipefail

unit=porthmos-module-scrape
config=/etc/porthmos-node/scrape.conf
fail() { echo "FAILED: $*" >&2; journalctl -u "$unit" -u porthmos-node --no-pager | tail -n 30 >&2; exit 1; }
# The server's own address that is not loopback: all a module could send to it stays on this machine.
address=$(ip -4 -o addr show scope global | awk '{split($4, a, "/"); print a[1]; exit}')
[ -n "$address" ] || fail "no address but loopback"

served=$(mktemp -d)
printf 'check_load 0.5\ncheck_disk{mount="/"} 42 1700000000\nnot_listed 1\n' >"$served/metrics"
# The same port on both, so that only the address tells them apart.
python3 -m http.server 9100 --bind 127.0.0.1 -d "$served" >/dev/null 2>&1 &
near=$!
python3 -m http.server 9100 --bind "$address" -d "$served" >"$served/other.log" 2>&1 &
far=$!
trap 'kill $near $far; rm -rf "$served" "$config"; systemctl restart "$unit"' EXIT
sleep 1

echo "== the list is root's; an address that is not loopback is left out of it"
install -d -m 755 /etc/porthmos-node
printf '%s:9100/metrics check_load\n127.0.0.1:9100/metrics check_load check_disk\n' "$address" >"$config"
chmod 644 "$config"
systemctl restart "$unit"

echo "== the history gets the listed series"
for _ in $(seq 180); do
    # As the user who may read it (see vm-check.sh); a new session, so it has the group.
    got=$(runuser -u "$SUDO_USER" -- python3 - <<'END'
import getpass, json, socket, time
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect("/run/porthmos-node/node.sock")
now = int(time.time() * 1000)
for line in ({"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
             {"type": "metrics", "subject": {"kind": "user", "id": getpass.getuser()}, "from": now - 180000, "to": now}):
    s.sendall((json.dumps(line) + "\n").encode())
_, answer = (json.loads(line) for line in s.makefile("r"))
for sample in answer.get("samples", [])[::-1]:
    if "series" in sample:
        print(json.dumps([[x["endpoint"], x["name"], x["value"]] for x in sample["series"]]))
        break
END
    )
    [ -n "$got" ] && break
    sleep 1
done
echo "$got"
want='[["127.0.0.1:9100/metrics", "check_load", 0.5], ["127.0.0.1:9100/metrics", "check_disk{mount=\"/\"}", 42.0]]'
[ "$got" = "$want" ] || fail "series: $got"
grep -q 'only loopback addresses are read' <<<"$(journalctl -u "$unit" --no-pager)" || fail "the other address was not refused"
grep -q GET "$served/other.log" && fail "it asked the other address"

echo "== the module shares the host's network, with no capability and a system call filter"
pid=$(systemctl show -p MainPID --value "$unit")
[ "$(readlink "/proc/$pid/ns/net")" = "$(readlink /proc/1/ns/net)" ] || fail "not the host's network"
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$pid/status" || fail "has capabilities"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"

echo "== what the unit's cgroup may reach, whatever the program in it does"
cgroup=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")
connect='import socket, sys; socket.create_connection((sys.argv[1], 9100), timeout=5)'
in_unit() { sh -c 'echo $$ >"$1/cgroup.procs" && exec python3 -c "$2" "$3"' sh "$cgroup" "$connect" "$1"; }
python3 -c "$connect" "$address" || fail "nothing listens on $address, so the test would mean nothing"
in_unit 127.0.0.1 || fail "loopback is closed to the unit"
if out=$(in_unit "$address" 2>&1); then fail "the unit reaches $address"; fi
echo "$out" | tail -n 1
grep -qE 'PermissionError|TimeoutError' <<<"$out" || fail "$out"
echo "all scrape checks passed"
