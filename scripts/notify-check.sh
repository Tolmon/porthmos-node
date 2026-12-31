#!/bin/bash
# Notifications under real systemd: a test message and an event reach ntfy, a webhook, email, Discord, Slack and
# Telegram; a failing channel holds up none of them; link-local and multicast addresses are out of the module's reach; no secret is
# written down. It changes the server's resolver and certificate authorities: only for a throwaway machine with
# the Node installed (see vm-check.sh).
#   sudo scripts/notify-check.sh, from a member of the porthmos group
set -euo pipefail

here=$(dirname "$(readlink -f "$0")")
unit=porthmos-module-notify
db=/var/lib/porthmos-node/node.db
tmp=$(mktemp -d)
got=$tmp/got
fail() {
    echo "FAILED: $*" >&2
    journalctl -u "$unit" -u porthmos-node --no-pager | tail -n 40 >&2
    cat "$got" >&2 || true
    exit 1
}
node() { runuser -u porthmos -- porthmos-node "$@"; }
channel() { node control "$db" set channel "$1" >/dev/null; }
secret() { printf '%s' "$2" | node secret set "$db" "secret://node/notify/$1" >/dev/null; }
# As the user who may read them (see vm-check.sh).
events() { runuser -u "$SUDO_USER" -- python3 "$here/notify-check.py" events; }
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
# `count <jq condition>`: of what arrived.
count() { jq -s "map(select($1)) | length" "$got"; }
has() { [ "$(count "$1")" -ge "${2:-1}" ]; }

echo "== an authority of our own, and names only a name server knows"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=check-ca -keyout "$tmp/ca.key" -out "$tmp/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=fake.test -keyout "$tmp/key" -out "$tmp/csr" 2>/dev/null
printf 'subjectAltName=DNS:fake.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' >"$tmp/ext"
openssl x509 -req -days 2 -in "$tmp/csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -extfile "$tmp/ext" \
    -out "$tmp/crt" 2>/dev/null
install -m 644 "$tmp/ca.crt" /usr/local/share/ca-certificates/notify-check.crt
update-ca-certificates >/dev/null
touch "$got"
python3 "$here/notify-check.py" serve "$tmp/crt" "$tmp/key" "$got" &
serving=$!
ip link add check0 type dummy
ip link set check0 up
ip addr add 169.254.77.1/16 dev check0
ip addr add fe80::77/64 dev check0 nodad
ip addr add 10.77.0.1/24 dev check0
trap 'kill $serving; ip link del check0' EXIT
if systemctl is-active -q systemd-resolved; then
    install -d /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNS=127.0.0.2\nDomains=~test\n' >/etc/systemd/resolved.conf.d/check.conf
    systemctl restart systemd-resolved
else
    echo 'nameserver 127.0.0.2' >/etc/resolv.conf
fi
grep -E '^(nameserver|hosts)' /etc/resolv.conf /etc/nsswitch.conf
await 20 getent ahostsv4 fake.test

echo "== secrets set from stdin, then the channels"
token=s3cret-ntfy-token
hook=s3cret-hook-path
password=s3cret-smtp-password
secret ntfy-token "$token"
secret hook "https://fake.test:8443/$hook"
secret smtp "$password"
bot=123:s3cret-bot-token
secret discord https://fake.test:8443/s3cret-discord
secret slack https://fake.test:8443/s3cret-slack
secret telegram "$bot"
channel dead <<<'{"type":"webhook","url":"https://fake.test:9/"}'
channel silent <<<'{"type":"webhook","url":"https://fake.test:8444/"}'
channel phone <<<'{"type":"ntfy","url":"https://fake.test:8443/topic","token":"secret://node/notify/ntfy-token"}'
channel hook <<<'{"type":"webhook","url":"secret://node/notify/hook"}'
channel discord <<<'{"type":"discord","url":"secret://node/notify/discord"}'
channel slack <<<'{"type":"slack","url":"secret://node/notify/slack"}'
channel telegram <<<'{"type":"telegram","token":"secret://node/notify/telegram","chat_id":"-100",
    "api":"https://fake.test:8443"}'
for port in 587 465; do
    channel "mail$port" <<<"{\"type\":\"email\",\"server\":\"fake.test:$port\",\"from\":\"porthmos@fake.test\",
        \"to\":\"owner@fake.test\",\"user\":\"porthmos\",\"password\":\"secret://node/notify/smtp\"}"
done
if echo '{"type":"webhook","url":"secret://shop/production/db"}' | node control "$db" set channel steal 2>/dev/null; then
    fail "a channel named another's secret"
fi

echo "== each gets its test message, while one channel hangs and one is refused"
await 15 has '.path == "/topic"'
await 5 has ".path == \"/$hook\""
await 5 has '.to == "mail" and .port == 587'
await 5 has '.to == "mail" and .port == 465'
has ".path == \"/topic\" and .authorization == \"Bearer $token\" and (.body | contains(\"notify.test\"))" || fail ntfy
has ".path == \"/$hook\" and (.body | fromjson | .kind == \"notify.test\" and .about == \"hook\")" || fail webhook
has ".to == \"mail\" and .login == \"\\u0000porthmos\\u0000$password\" and (.body | contains(\"notify.test\"))" ||
    fail mail
for path in /s3cret-discord /s3cret-slack "/bot$bot/sendMessage"; do
    await 5 has ".path == \"$path\" and (.body | contains(\"notify.test\"))"
done
if has '.clear_login'; then fail "a password went out before TLS"; fi
sent() { grep -qx "notify.sent $1" <<<"$(events)"; }
for name in phone hook discord slack telegram mail587 mail465; do await 10 sent "$name"; done

echo "== a module that stops is told of"
systemctl kill porthmos-module-metrics
stopped='(.body // "" | contains("module.stopped"))'
await 15 has ".path == \"/topic\" and $stopped"
await 5 has ".path == \"/$hook\" and $stopped"
await 5 has ".to == \"mail\" and $stopped" 2

echo "== the channels that cannot be reached are said to have failed, after their tries"
failed() { grep -qx "notify.failed $1" <<<"$(events)"; }
await 90 failed dead
await 90 failed silent
if failed phone; then fail "phone failed"; fi

echo "== a new secret and a bumped test number, with nothing restarted"
pid=$(systemctl show -p MainPID --value "$unit")
secret ntfy-token "$token-2"
channel phone <<<'{"type":"ntfy","url":"https://fake.test:8443/topic","token":"secret://node/notify/ntfy-token","test":1}'
await 15 has ".authorization == \"Bearer $token-2\""
[ "$(systemctl show -p MainPID --value "$unit")" = "$pid" ] || fail "the module was restarted"

echo "== a restart tests nothing again"
tests=$(count '.body // "" | contains("notify.test")')
systemctl restart porthmos-node
sleep 8
[ "$(count '.body // "" | contains("notify.test")')" = "$tests" ] || fail "tested again"

echo "== recover-owner: only root, only an account that exists, only adding; audited and alerted"
log=/var/lib/porthmos-node/audit.jsonl
useradd --no-create-home --groups users ow-lost
useradd --no-create-home --groups porthmos,porthmos-owner ow-owner
trap 'kill $serving; ip link del check0; userdel ow-lost; userdel ow-owner 2>/dev/null || true' EXIT
for user in ow-lost ow-owner porthmos; do
    if runuser -u "$user" -- porthmos-node recover-owner ow-lost; then fail "$user recovered an owner"; fi
done
if porthmos-node recover-owner ow-nobody; then fail "an account that is not there was recovered"; fi
if porthmos-node recovery-record "$db" ow-lost ok; then fail "root wrote into the Node's files"; fi
if grep -qw porthmos-owner <<<"$(id -nG ow-lost)"; then fail "a refusal added a group"; fi
porthmos-node recover-owner ow-lost
[ "$(id -nG ow-lost | tr ' ' '\n' | sort | xargs)" = "ow-lost porthmos porthmos-owner users" ] ||
    fail "groups: $(id -nG ow-lost)"
for outcome in requested ok; do
    jq -e "select(.action == \"node.owner_recover\" and .outcome == \"$outcome\"
        and .payload.resource == \"user:ow-lost\")" "$log" >/dev/null || fail "recovery not audited as $outcome"
done
owner() { has ".path == \"/topic\" and (.body // \"\" | contains(\"$1 from node: $2\"))"; }
await 90 owner owner.recovered ow-lost
await 90 owner owner.added ow-lost
await 90 owner owner.added ow-owner
grep -q node.owner_added "$log" || fail "the new owner is not audited"

echo "== changed by hand, also while the Node is stopped, it is still told"
gpasswd -d ow-lost porthmos-owner >/dev/null
await 90 owner owner.removed ow-lost
systemctl stop porthmos-node
userdel ow-owner
systemctl start porthmos-node
await 90 owner owner.removed ow-owner

echo "== link-local and multicast: refused by the module, and by the kernel whatever the program does"
listen='import socket, sys
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", 9200)); s.listen(64)
while True: s.accept()[0].close()'
python3 -c "$listen" &
listening=$!
trap 'kill $serving $listening; ip link del check0' EXIT
sleep 1
channel metadata <<<'{"type":"webhook","url":"https://169.254.77.1:9200/"}'
refused() { grep -q "channel metadata: no address it may be sent to" <<<"$(journalctl -u "$unit" --no-pager)"; }
await 15 refused
pid=$(systemctl show -p MainPID --value "$unit")
cgroup=/sys/fs/cgroup$(systemctl show -p ControlGroup --value "$unit")
attempt='import socket, sys
kind, address = sys.argv[1], sys.argv[2]
info = socket.getaddrinfo(address, 9200, type=socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM)[0]
s = socket.socket(info[0], info[1])
s.settimeout(3)
if kind == "tcp": s.connect(info[4])
else: s.sendto(b"check", info[4])'
in_unit() { sh -c 'echo $$ >"$1/cgroup.procs" && exec python3 -c "$2" "$3" "$4"' sh "$cgroup" "$attempt" "$@"; }
for address in 127.0.0.1 10.77.0.1; do
    in_unit tcp "$address" || fail "$address is closed to the unit"
done
for target in tcp:169.254.77.1 tcp:::ffff:169.254.77.1 tcp:fe80::77%check0 udp:169.254.77.1 udp:224.0.0.1 \
    udp:ff02::1%check0; do
    kind=${target%%:*} address=${target#*:}
    python3 -c "$attempt" "$kind" "$address" || fail "$target fails outside the unit too, so the test means nothing"
    if out=$(in_unit "$kind" "$address" 2>&1); then fail "the unit reaches $target"; fi
    echo "$target: $(tail -n 1 <<<"$out")"
    grep -qE 'PermissionError|TimeoutError' <<<"$out" || fail "$out"
done

echo "== the module listens on nothing, shares no capability and cannot dump its memory"
if grep -q porthmos-module <<<"$(ss -Hltunp)"; then fail "a module listens"; fi
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$pid/status" || fail "has capabilities"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"
[ "$(systemctl show -p LimitCORE --value "$unit")" = 0 ] || fail "core dumps"

echo "== no secret in the journal, the audit log, the database, the events or the module's folder"
journalctl --no-pager -u 'porthmos*' >"$tmp/journal"
events >"$tmp/events"
node control "$db" status >"$tmp/status"
encoded=$(printf '\0porthmos\0%s' "$password" | base64)
for value in "$token" "$hook" "$password" "$encoded" "$bot" s3cret-discord s3cret-slack; do
    if grep -raF -- "$value" "$tmp/journal" "$tmp/events" "$tmp/status" /var/lib/porthmos-node \
        "/var/lib/porthmos-modules/notify"; then
        fail "a secret was written down"
    fi
done
grep -q 'porthmos-module-notify' /var/lib/porthmos-node/audit.jsonl || fail "the reads are not audited"
grep node.secret_read /var/lib/porthmos-node/audit.jsonl | tail -n 1
systemctl show -p User -p MemoryPeak "$unit"
echo "all notify checks passed"
