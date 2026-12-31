#!/bin/bash
# Checks under real systemd: HTTP, TCP, certificate, CPU, memory, disk and log checks run on schedule, a group is told of once when it
# fails and once when it recovers, a silence holds the message back, and a restart tells nothing again. It adds
# a certificate authority: only for a throwaway machine with the Node installed (see vm-check.sh).
#   sudo scripts/checks-check.sh, from a member of the porthmos group
set -euo pipefail

here=$(dirname "$(readlink -f "$0")")
unit=porthmos-module-checks
db=/var/lib/porthmos-node/node.db
tmp=$(mktemp -d)
chmod 755 "$tmp"
got=$tmp/got
touch "$got"
fail() {
    echo "FAILED: $*" >&2
    journalctl -u "$unit" -u porthmos-node --no-pager | tail -n 40 >&2
    cat "$got" >&2 || true
    report >&2 || true
    exit 1
}
node() { runuser -u porthmos -- porthmos-node "$@"; }
check() { node control "$db" set check "$1" >/dev/null; }
# As the user who may read it (see vm-check.sh).
report() { runuser -u "$SUDO_USER" -- python3 "$here/checks-check.py" report; }
# `await <seconds> <command...>`: until it succeeds.
await() {
    local left=$(($1 * 5))
    shift
    until "$@" >/dev/null 2>&1; do
        sleep 0.2
        left=$((left - 1))
        [ "$left" -gt 0 ] || fail "never: $*"
    done
}
# `told <kind> <group>`: how many times the webhook got it.
told() { jq -s "map(select(.kind == \"$1\" and .about == \"$2\")) | length" "$got"; }
heard() { [ "$(told "$1" "$2")" -ge 1 ]; }
stands() { report | jq -e ".checks[] | select(.name == \"$1\") | .state == \"$2\"" >/dev/null; }
why() { report | jq -r ".checks[] | select(.name == \"$1\") | .why // empty"; }
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
# What is left of the other scripts must not be in the way.
for name in $(node control "$db" status | jq -r '.channels // {} | keys[]'); do
    node control "$db" remove channel "$name" >/dev/null
done

echo "== an authority of our own, with a certificate that lasts and one that ends soon"
openssl req -x509 -newkey rsa:2048 -nodes -days 100 -subj /CN=checks-ca -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >"$tmp/ext"
for days in 60 5; do
    openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout "$tmp/$days.key" -out "$tmp/$days.csr" 2>/dev/null
    openssl x509 -req -days "$days" -in "$tmp/$days.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial \
        -extfile "$tmp/ext" -out "$tmp/$days.crt" 2>/dev/null
done
install -m 644 "$tmp/ca.crt" /usr/local/share/ca-certificates/checks-check.crt
update-ca-certificates >/dev/null

python3 "$here/checks-check.py" serve "$got" &
pids+=($!)
python3 "$here/checks-check.py" tls "$tmp/60.crt" "$tmp/60.key" 9443 &
pids+=($!)
python3 "$here/checks-check.py" tls "$tmp/5.crt" "$tmp/5.key" 9444 &
pids+=($!)
listen() { python3 -m http.server "$1" --bind 127.0.0.1 -d "$tmp" >/dev/null 2>&1 & }
listen 9301
web=$!
listen 9302
second=$!
pids+=("$web" "$second")
sleep 1
node control "$db" set channel receiver <<<'{"type":"webhook","url":"http://127.0.0.1:9300/"}' >/dev/null

echo "== each kind passes"
check web <<<'{"type":"http","target":"http://127.0.0.1:9301/","group":"shop","interval":10}'
check port <<<'{"type":"tcp","target":"localhost:9302","group":"shop","interval":10}'
check cert <<<'{"type":"certificate","target":"localhost:9443","interval":10}'
check soon <<<'{"type":"certificate","target":"localhost:9444","interval":10}'
check metadata <<<'{"type":"tcp","target":"169.254.169.254:80","interval":10,"silence_until":"2100-01-01T00:00:00Z"}'
if echo '{"type":"tcp","target":"localhost"}' | node control "$db" set check bad 2>/dev/null; then
    fail "a check without a port was taken"
fi
for name in web port cert; do await 20 stands "$name" passing; done

echo "== a certificate that ends soon and a link-local address fail, the silenced one telling nothing"
await 60 heard check.failed soon
grep -q 'ends in [34] days' <<<"$(why soon)" || fail "soon: $(why soon)"
await 20 stands metadata failing
[ "$(why metadata)" = "no address it may be sent to" ] || fail "metadata: $(why metadata)"

echo "== both members of a group fail: told once"
kill "$web" "$second"
await 60 stands web failing
await 30 stands port failing
await 10 heard check.failed shop
sleep 3
[ "$(told check.failed shop)" = 1 ] || fail "told $(told check.failed shop) times"
[ "$(told check.failed metadata)" = 0 ] || fail "a silenced check told"

echo "== a restart of the module and of the Node tells nothing again"
systemctl restart "$unit"
await 20 stands web failing
systemctl restart porthmos-node
sleep 25
[ "$(told check.failed shop)" = 1 ] && [ "$(told check.failed soon)" = 1 ] || fail "told again"

echo "== a channel that is down gets the message after a restart"
late=$tmp/late
node control "$db" set channel late <<<'{"type":"webhook","url":"http://127.0.0.1:9310/"}' >/dev/null
check lost <<<'{"type":"tcp","target":"localhost:9","interval":10}'
await 45 heard check.failed lost
# Past its three tries: the next is five minutes away.
sleep 80
python3 -c 'import http.server, sys
class Keep(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with open(sys.argv[1], "ab") as out: out.write(body + b"\n")
        self.send_response(200); self.end_headers()
http.server.HTTPServer(("127.0.0.1", 9310), Keep).serve_forever()' "$late" 2>/dev/null &
pids+=($!)
sleep 3
[ ! -s "$late" ] || fail "tried again early: $(cat "$late")"
systemctl restart porthmos-node
arrived() { jq -se 'any(.kind == "check.failed" and .about == "lost")' "$late"; }
await 30 arrived
node control "$db" remove channel late >/dev/null
node control "$db" remove check lost >/dev/null

echo "== one member back is not a recovery, both are"
listen 9301
pids+=($!)
await 30 stands web passing
sleep 3
[ "$(told check.recovered shop)" = 0 ] || fail "recovered with a member down"
listen 9302
second=$!
pids+=("$second")
await 30 heard check.recovered shop
[ "$(told check.recovered shop)" = 1 ] || fail "told twice"

echo "== a silence holds the message back, and what still fails when it ends is told"
until=$(date -u -d '+75 seconds' +%Y-%m-%dT%H:%M:%SZ)
check port <<<"{\"type\":\"tcp\",\"target\":\"localhost:9302\",\"group\":\"quiet\",\"interval\":10,\"silence_until\":\"$until\"}"
await 20 stands port passing
kill "$second"
await 45 stands port failing
sleep 3
[ "$(told check.failed quiet)" = 0 ] || fail "told while silenced"
await 80 heard check.failed quiet

echo "== CPU, memory and disk are checked against their limit, and told of like any other check"
# A file system of its own to fill. It is on a loop device, so only a check that names it judges it.
# Not under /tmp, which the discovery module has one of its own.
mounted=/mnt/checks-disk
truncate -s 64M "$tmp/disk.img"
mkfs.ext4 -q -m 0 "$tmp/disk.img"
mkdir -p "$mounted"
mount -o loop "$tmp/disk.img" "$mounted"
trap 'kill "${pids[@]}" 2>/dev/null || true; umount "$mounted" 2>/dev/null || true' EXIT
check disk <<<"{\"type\":\"disk\",\"target\":\"$mounted\",\"above\":80,\"interval\":10}"
check disks <<<'{"type":"disk","above":99,"interval":10}'
check memory <<<'{"type":"memory","above":99,"interval":10}'
check low <<<'{"type":"memory","above":1,"group":"load","interval":10}'
check cpu <<<'{"type":"cpu","above":50,"group":"load","interval":10}'
for name in disk disks memory cpu; do await 40 stands "$name" passing; done
await 40 heard check.failed load
grep -q 'memory at [0-9]*%, above 1%' <<<"$(why low)" || fail "low: $(why low)"
# Until there is no room left, which dd reports as a failure.
dd if=/dev/zero of="$mounted/full" bs=1M status=none 2>/dev/null || true
busy=()
for _ in $(seq "$(nproc)"); do
    sh -c 'while :; do :; done' &
    busy+=($!)
done
pids+=("${busy[@]}")
await 60 heard check.failed disk
grep -q "disk $mounted at [0-9]*%, above 80%" <<<"$(why disk)" || fail "disk: $(why disk)"
await 60 stands cpu failing
[ "$(told check.failed load)" = 1 ] || fail "the group was told $(told check.failed load) times"
rm "$mounted/full"
kill "${busy[@]}"
node control "$db" remove check low >/dev/null
await 60 heard check.recovered disk
await 60 heard check.recovered load
umount "$mounted"
await 60 stands disk failing
[ "$(why disk)" = "no disk is mounted there" ] || fail "unmounted: $(why disk)"
for name in disk disks memory cpu; do node control "$db" remove check "$name" >/dev/null; done

echo "== lines of the journal and of a listed file are counted, told of as a group, and can be silenced"
mark=boom$RANDOM$RANDOM
# What the matching lines also hold, which must go nowhere.
rest=rest$RANDOM$RANDOM
log=/var/log/checks-check.log
: >"$log"
chown root:adm "$log"
chmod 640 "$log"
node control "$db" set logs checked <<<"{\"path\":\"$log\"}" >/dev/null
if echo '{"type":"log","target":"x","source":"file:none"}' | node control "$db" set check bad 2>/dev/null; then
    fail "a log check of a file that is not listed was taken"
fi
check journal <<<"{\"type\":\"log\",\"target\":\"$mark-journal\",\"group\":\"lines\",\"interval\":10}"
check file <<<"{\"type\":\"log\",\"target\":\"$mark-file\",\"source\":\"file:checked\",\"above\":2,\"group\":\"lines\",\"interval\":10}"
check hushed <<<"{\"type\":\"log\",\"target\":\"$mark-journal\",\"interval\":10,\"silence_until\":\"2100-01-01T00:00:00Z\"}"
for name in journal file hushed; do await 40 stands "$name" passing; done
printf '%s\n' "$mark-file $rest" "$mark-file $rest" >>"$log"
sleep 15
stands file passing || fail "two lines are not above 2: $(why file)"
said() { grep -qx "$2" <<<"$(why "$1")"; }
printf '%s\n' "$mark-file $rest" "$mark-file $rest" "$mark-file $rest" >>"$log"
await 30 said file '3 matching lines, above 2'
logger -t checks-check "$mark-journal $rest"
await 30 said journal '1 matching lines, above 0'
await 30 stands hushed failing
await 10 heard check.failed lines
sleep 3
[ "$(told check.failed lines)" = 1 ] || fail "the group was told $(told check.failed lines) times"
[ "$(told check.failed hushed)" = 0 ] || fail "a silenced log check told"
await 60 heard check.recovered lines
grep -rq "$rest" "$got" /var/lib/porthmos-node /var/lib/porthmos-modules && fail "a matched line was kept"
grep -q "$rest" <<<"$(journalctl -u porthmos-node -u "$unit" -u porthmos-module-logs -u porthmos-module-notify --no-pager)" && fail "a matched line is in our journal"
grep -q "$rest" <<<"$(report)" && fail "a matched line is in the report"
for name in journal file hushed; do node control "$db" remove check "$name" >/dev/null; done
node control "$db" remove logs checked >/dev/null
rm "$log"

echo "== the module listens on nothing, is confined and cannot dump its memory"
pid=$(systemctl show -p MainPID --value "$unit")
if grep -q porthmos-module <<<"$(ss -Hltunp)"; then fail "a module listens"; fi
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$pid/status" || fail "has capabilities"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"
[ "$(systemctl show -p LimitCORE --value "$unit")" = 0 ] || fail "core dumps"
[ "$(systemctl show -p IPAddressDeny --value "$unit" | wc -w)" -ge 2 ] || fail "no address filter"

echo "== 100 checks at the shortest interval, by name, stay within the unit's limits"
for name in web port cert soon metadata; do node control "$db" remove check "$name" >/dev/null; done
for i in $(seq 100); do
    case $((i % 3)) in
        0) echo '{"type":"certificate","target":"localhost:9443","interval":10}' ;;
        *) echo '{"type":"http","target":"http://localhost:9300/","interval":10}' ;;
    esac | check "load$i"
done
if echo '{"type":"tcp","target":"localhost:1"}' | node control "$db" set check load101 2>/dev/null; then
    fail "a 101st check was taken"
fi
all_pass() { report | jq -e '.checks | length == 100 and all(.state == "passing")' >/dev/null; }
pid=$(systemctl show -p MainPID --value "$unit")
await 90 all_pass
sleep 30
all_pass || fail "not all pass"
[ "$(systemctl show -p MainPID --value "$unit")" = "$pid" ] || fail "the module was restarted"
systemctl show -p User -p MemoryPeak -p CPUUsageNSec "$unit"
for i in $(seq 100); do node control "$db" remove check "load$i" >/dev/null; done
node control "$db" remove channel receiver >/dev/null
echo "all checks checks passed"
