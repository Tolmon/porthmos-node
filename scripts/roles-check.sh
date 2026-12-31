#!/bin/bash
# Roles on the installed Node, with throwaway accounts and the package's groups:
#   sudo scripts/roles-check.sh
# Changes the Node's desired state, sets and deletes a secret and writes to its audit log: for a test machine only.
set -euo pipefail

node=/run/porthmos-node/node.sock
log=/var/lib/porthmos-node/audit.jsonl
users="pr-viewer pr-operator pr-owner pr-keeper pr-removed pr-none pr-orphan"

cleanup() { for user in $users; do userdel "$user" 2>/dev/null || true; done; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; tail -n 20 $log >&2 || true; exit 1; }

# The Node counts writes by uid, which a new account can take over from a deleted one.
systemctl restart porthmos-node
sleep 2
getent group porthmos-operator porthmos-owner >/dev/null || fail "the package did not make the role groups"
useradd --no-create-home --groups porthmos pr-viewer
useradd --no-create-home --groups porthmos,porthmos-operator pr-operator
useradd --no-create-home --groups porthmos,porthmos-owner pr-owner
useradd --no-create-home --groups porthmos,porthmos-owner pr-keeper
useradd --no-create-home --groups porthmos pr-removed
useradd --no-create-home pr-none
useradd --no-create-home --groups porthmos-operator,porthmos-owner pr-orphan

# One connection: hello, then `message` with SUBJECT and ID filled in. Prints the last answer.
client='
import socket, sys
path, user, message = sys.argv[1:4]
message = message.replace("SUBJECT", "{\"kind\":\"user\",\"id\":\"%s\"}" % user)
s = socket.socket(socket.AF_UNIX)
s.settimeout(10)
s.connect(path)
hello = "{\"type\":\"hello\",\"api_versions\":{\"start\":1,\"end\":1},\"product_version\":\"roles-check\"}"
s.sendall((hello + "\n" + message + "\n").encode())
s.shutdown(socket.SHUT_WR)
reply = b""
# A reset is how a close looks when the Node had not read all we sent.
try:
    while chunk := s.recv(65536):
        reply += chunk
except ConnectionResetError:
    pass
print(reply.decode().strip().splitlines()[-1])
'
ask() { runuser -u "$1" -- python3 -c "$client" $node "$1" "$2"; }
set_item() { echo "{\"type\":\"set_item\",\"subject\":SUBJECT,\"operation_id\":\"$1\",\"epoch\":0,\"kind\":\"desired\",\"name\":\"roles-check\",\"body\":{\"n\":\"$1\"}}"; }
read_state='{"type":"control","subject":SUBJECT}'
run=$$-$(date +%s)

echo "== a session group without the account's membership gives no role"
out=$(setpriv --reuid=pr-none --regid=porthmos --clear-groups python3 -c "$client" $node pr-none "$read_state")
grep -q node.no_role <<<"$out" || fail "an account without a role was not refused: $out"
if out=$(ask pr-none "$read_state" 2>&1); then fail "an account outside porthmos reached the socket: $out"; fi
grep -q PermissionError <<<"$out" || fail "it failed for another reason: $out"
# Owner and operator, but taken out of porthmos: a session that kept the group still gets nothing.
out=$(setpriv --reuid=pr-orphan --regid=porthmos --clear-groups python3 -c "$client" $node pr-orphan "$read_state")
grep -q node.no_role <<<"$out" || fail "an owner outside porthmos was not refused: $out"

echo "== a viewer reads and cannot write"
grep -q '"type":"control_page"' <<<"$(ask pr-viewer "$read_state")" || fail "the viewer cannot read"
grep -q node.needs_operator <<<"$(ask pr-viewer "$(set_item "$run-v")")" || fail "the viewer was not refused a write"

echo "== an operator and an owner write"
grep -q '"type":"changed"' <<<"$(ask pr-operator "$(set_item "$run-o")")" || fail "the operator cannot write"
grep -q node.operation_repeated <<<"$(ask pr-operator "$(set_item "$run-o")")" || fail "a repeated write was not refused"
grep -q '"type":"changed"' <<<"$(ask pr-owner "$(set_item "$run-w")")" || fail "the owner cannot write"
grep -q '"type":"task_queued"' <<<"$(ask pr-operator "{\"type\":\"queue_task\",\"subject\":SUBJECT,\"operation_id\":\"$run-q\",\"epoch\":0,\"operation\":\"control.summary\"}")" || fail "the operator cannot queue"
sleep 3
grep -q '"queued_by":"user:pr-operator","queued_at":[0-9]*,"state":"done"' <<<"$(ask pr-viewer '{"type":"tasks","subject":SUBJECT}')" ||
    fail "the queued task did not run"

echo "== only an owner sets, lists and deletes secrets, and the value shows nowhere"
since=$(date '+%Y-%m-%d %H:%M:%S')
value=roles-check-value-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
ref=secret://roles-check/test/password
# In pieces, so that no copy of this script's text holds what is searched for.
secret() { echo "{\"type\":\"$1_secret\",\"subject\":SUBJECT,\"operation_id\":\"$2\",\"epoch\":0,\"reference\":\"${3:-$ref}\"${4:+,\"value\":\"$4\"}}"; }
answers=
expect() {
    local out
    out=$(ask "$1" "$3")
    answers+=$out$'\n'
    grep -q "$2" <<<"$out" || fail "$1: expected $2, got $out"
}
expect pr-viewer node.needs_owner "$(secret set "$run-s1" "" "$value")"
expect pr-operator node.needs_owner "$(secret set "$run-s2" "" "$value")"
expect pr-operator node.needs_owner "$(secret delete "$run-s3")"
expect pr-keeper '"type":"secret_set"' "$(secret set "$run-s4" "" "$value")"
expect pr-keeper node.operation_repeated "$(secret set "$run-s4" "" "$value")"
list='{"type":"list_secrets","subject":SUBJECT}'
expect pr-operator node.needs_owner "$list"
expect pr-keeper "\"type\":\"secret_list\".*\"reference\":\"$ref\"" "$list"
expect pr-keeper node.secret_ref "$(secret set "$run-s5" "$value" "$value")"
expect pr-keeper api.invalid_message "$(secret set "$run-s6" "" "$value" | sed 's/"epoch":0/"epoch":"x"/')"
# Exits 0 when process $1 does not hold $2 in writable memory, 3 when it does, else the scan itself failed.
scan() {
    python3 - "$1" 3<<<"$2" <<'END'
import errno, mmap, os, sys
pid, value = sys.argv[1], os.fdopen(3, "rb").read().strip()
seen = 0

def check(data, line):
    global seen
    seen += len(data)
    if value in data:
        print("found in", line.strip(), file=sys.stderr)
        sys.exit(3)

with open(f"/proc/{pid}/mem", "rb", 0) as memory:
    for line in open(f"/proc/{pid}/maps"):
        span, mode = line.split()[:2]
        start, end = (int(part, 16) for part in span.split("-"))
        if "r" not in mode or "w" not in mode:
            continue
        # A read stops short of a page that cannot be read (a thread's guard page), and EIO is that page itself.
        data = bytearray()
        while start < end:
            memory.seek(start)
            try:
                part = memory.read(end - start)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                check(data, line)
                data.clear()
                start += mmap.PAGESIZE
                continue
            if not part:
                sys.exit(f"nothing to read at {start:x}: {line}")
            data += part
            start += len(part)
        check(data, line)
if seen <= 1 << 16:
    sys.exit(f"only {seen} bytes read")
END
}
# The scan finds a value that is there, behind a guard page where the kernel has them (6.13).
plant='
import mmap, os, time
page = mmap.PAGESIZE
memory = mmap.mmap(-1, 3 * page, flags=mmap.MAP_PRIVATE)
os.readv(3, [memoryview(memory)[2 * page:]])
try:
    memory.madvise(102, page, page)  # MADV_GUARD_INSTALL
except OSError:
    pass
print(os.getpid(), flush=True)
time.sleep(60)
'
read -r planted < <(python3 -c "$plant" 3<<<"planted-$run")
found=0
scan "$planted" "planted-$run" || found=$?
kill "$planted"
[ $found = 3 ] || fail "the memory scan did not find a planted value (exit $found)"
# The Node's memory: every buffer the value passed through was wiped.
found=0
scan "$(systemctl show -p MainPID --value porthmos-node)" "$value" || found=$?
[ $found != 3 ] || fail "the value is still in the Node's memory"
[ $found = 0 ] || fail "the memory scan failed (exit $found)"
expect pr-keeper '"type":"secret_deleted"' "$(secret delete "$run-s7")"
expect pr-keeper node.secret_not_found "$(secret delete "$run-s8")"
! grep -q "$value" <<<"$answers" || fail "an answer holds the value"
! grep -rqa "$value" /var/lib/porthmos-node || fail "the value is on disk or in the audit log"
! grep -q "$value" <<<"$(journalctl --since "$since" --no-pager)" || fail "the value is in the journal"
python3 - $log <<'END' || fail "the log does not name the secret writes"
import json, sys
seen = {(r["action"], r["outcome"], r["payload"].get("subject"), r["payload"].get("role"))
        for r in map(json.loads, open(sys.argv[1]))}
for action in ["node.secret_set", "node.secret_delete"]:
    for outcome, user, role in [("denied", "pr-operator", "operator"), ("requested", "pr-keeper", "owner"),
                                ("ok", "pr-keeper", "owner")]:
        assert (action, outcome, "user:" + user, role) in seen, (action, outcome, user)
END

echo "== a removal takes effect at the next connection, from a session that still has the group"
gpasswd -a pr-removed porthmos-operator >/dev/null
grep -q '"type":"changed"' <<<"$(ask pr-removed "$(set_item "$run-r1")")" || fail "the new operator cannot write"
gpasswd -d pr-removed porthmos-operator >/dev/null
out=$(setpriv --reuid=pr-removed --regid=porthmos --groups porthmos-operator python3 -c "$client" $node pr-removed "$(set_item "$run-r2")")
grep -q node.needs_operator <<<"$out" || fail "a removed operator still writes: $out"

echo "== the log names each user, the role and what they did"
python3 - $log <<'END' || fail "the log does not name them"
import json, sys
seen = {(r["action"], r["outcome"], r["payload"].get("subject"), r["payload"].get("role"))
        for r in map(json.loads, open(sys.argv[1]))}
for wanted in [
    ("node.connect", "denied", "user:pr-none", None),
    ("node.control_set", "denied", "user:pr-viewer", "viewer"),
    ("node.control_set", "ok", "user:pr-operator", "operator"),
    ("node.control_set", "ok", "user:pr-owner", "owner"),
    ("node.task_queued", "ok", "user:pr-operator", "operator"),
    ("node.control_set", "denied", "user:pr-removed", "viewer"),
]:
    assert wanted in seen, wanted
END

echo "== one user gets 60 writes an hour, and then none; another still writes"
accepted=0
for n in $(seq 70); do
    out=$(ask pr-owner "$(set_item "$run-many-$n")")
    grep -q '"type":"changed"' <<<"$out" || break
    accepted=$((accepted + 1))
done
grep -q node.write_limit <<<"$out" || fail "not refused for the limit: $out"
# pr-owner wrote once above.
[ $accepted = 59 ] || fail "$accepted writes accepted after the first"
grep -q '"type":"changed"' <<<"$(ask pr-operator "$(set_item "$run-after")")" || fail "one user's limit stopped another"

echo "OK"
