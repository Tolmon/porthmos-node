#!/bin/bash
# Log search under real systemd, journald and Docker: the journal, a listed file and containers are searched by
# an operator, secrets and escape sequences stay behind, and neither what was asked nor what was found is
# written down. It adds users and containers: only for a throwaway machine with the Node and Docker installed
# (see vm-check.sh).
#   sudo scripts/logs-check.sh, from a member of the porthmos group
set -euo pipefail

here=$(dirname "$(readlink -f "$0")")
unit=porthmos-module-logs
db=/var/lib/porthmos-node/node.db
fail() {
    echo "FAILED: $*" >&2
    journalctl -u "$unit" -u porthmos-node -u porthmos-helper --no-pager | tail -n 40 >&2
    exit 1
}
node() { runuser -u porthmos -- porthmos-node "$@"; }
# As the operator, who asks: a new session has the new group.
search() { runuser -u "$SUDO_USER" -- python3 "$here/logs-search.py" --json "$@" local; }
# `count <expected> <search arguments...>`: how many lines it finds.
count() {
    local want=$1 got
    shift
    got=$(search "$@" | wc -l)
    [ "$got" = "$want" ] || fail "$* found $got, not $want: $(search "$@" | head -n 5)"
}

mark=needle$RANDOM$RANDOM
usermod -aG porthmos-operator "$SUDO_USER"

echo "== the helper's socket is the discovery and logs modules', through their users"
[ "$(stat -c '%a %U %G' /run/porthmos-helper.sock)" = "660 porthmos-module-discovery porthmos-helper" ] ||
    fail "socket: $(stat -c '%a %U %G' /run/porthmos-helper.sock)"

echo "== the journal, with its secret removed and not to be guessed"
for n in $(seq 700); do echo "$mark journal $n"; done | systemd-cat -t logs-check
logger -t logs-check "$mark login password=hunter2$mark"
printf '%s \033[31mred\033[0m \a\n' "$mark-escape" | systemd-cat -t logs-check
journalctl --flush
sleep 3
count 701 --contains "$mark " --limit 2000
count 3 --contains "$mark journal" --limit 3
[ "$(search --contains "$mark login" | jq -r .text)" = "$mark login password=[REDACTED:secret_value]" ] ||
    fail "not redacted: $(search --contains "$mark login")"
count 0 --contains "hunter2$mark"
[ "$(search --contains "$mark-escape" | jq -r .text)" = "$mark-escape red �" ] ||
    fail "escapes: $(search --contains "$mark-escape")"

echo "== a listed file, and only a listed one"
log=/var/log/logs-check.log
printf '%s %s file %s\n' "$(date --rfc-3339=ns | tr ' ' T)" host "$mark" >"$log"
chown root:adm "$log"
chmod 640 "$log"
echo "{\"path\":\"$log\"}" | node control "$db" set logs check >/dev/null
ln -sf /etc/shadow /var/log/logs-check-shadow.log
echo '{"path":"/var/log/logs-check-shadow.log"}' | node control "$db" set logs shadow >/dev/null
if echo '{"path":"/etc/shadow"}' | node control "$db" set logs bad 2>/dev/null; then fail "a file outside was taken"; fi
sleep 3
count 1 --source file:check --contains "$mark"
for source in file:shadow file:nothing; do
    if out=$(search --source "$source" 2>&1); then fail "$source was searched"; fi
    grep -qE 'logs\.(unavailable|unknown_source)' <<<"$out" || fail "$source: $out"
    grep -q 'root:' <<<"$out" && fail "shadow was read"
done

echo "== containers, with and without a terminal, newest first and a page at a time"
pid=$(systemctl show -p MainPID --value "$unit")
systemctl restart porthmos-helper
sleep 3
[ "$(systemctl show -p MainPID --value "$unit")" != "$pid" ] || fail "kept a lost helper"
docker rm -f chatty tty >/dev/null 2>&1 || true
tar -chf - /bin/sh $(ldd /bin/sh | grep -o '/[^ )]*') | docker import - local/sh >/dev/null
# shellcheck disable=SC2016
docker run -d --name chatty local/sh /bin/sh -c \
    "i=0; while [ \$i -lt 1200 ]; do echo $mark chatty \$i; i=\$((i+1)); done; echo $mark error token=abc123$mark >&2" >/dev/null
docker run -d -t --name tty local/sh /bin/sh -c "echo $mark tty one; echo $mark tty two" >/dev/null
docker wait chatty tty >/dev/null
count 1201 --source container:chatty --contains "$mark" --limit 5000
[ "$(search --source container:chatty --contains "$mark chatty" --limit 2 | jq -r .text | paste -sd,)" = \
    "$mark chatty 1199,$mark chatty 1198" ] || fail "not the newest: $(search --source container:chatty --limit 3)"
count 0 --source container:chatty --contains "abc123$mark"
count 2 --source container:tty --contains "$mark tty"
if out=$(search --source container:nothing 2>&1); then fail "a container that is not there"; fi
grep -q logs.unknown_source <<<"$out" || fail "$out"

echo "== a viewer may not"
id logs-viewer >/dev/null 2>&1 || useradd --no-create-home -G porthmos logs-viewer
out=$(runuser -u logs-viewer -- python3 - local <"$here/logs-search.py" 2>&1) && fail "a viewer searched"
grep -q node.needs_operator <<<"$out" || fail "viewer: $out"

echo "== who searched what is written down, and nothing of what was asked or found"
grep -q '"node.logs_search"' /var/lib/porthmos-node/audit.jsonl || fail "not audited"
grep -q 'container/chatty' /var/lib/porthmos-node/audit.jsonl || fail "the source is not audited"
grep -q '"helper.log_read"' /var/lib/porthmos-helper/audit.jsonl || fail "the helper did not audit"
grep -q "$mark" /var/lib/porthmos-node/audit.jsonl /var/lib/porthmos-helper/audit.jsonl && fail "in an audit log"
grep -q "$mark" <<<"$(journalctl -u porthmos-node -u "$unit" -u porthmos-helper --no-pager)" && fail "in a journal"

echo "== held to its unit, with nothing killed"
pid=$(systemctl show -p MainPID --value "$unit")
[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || fail "shares the network"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"
grep -m3 type=1326 <<<"$(journalctl -k --no-pager)" && fail "seccomp killed something"
systemctl show -p User -p MemoryPeak "$unit"

node control "$db" remove logs check >/dev/null
node control "$db" remove logs shadow >/dev/null
docker rm -f chatty tty >/dev/null
rm "$log" /var/log/logs-check-shadow.log
echo "all log search checks passed"
