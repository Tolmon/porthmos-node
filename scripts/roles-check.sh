#!/bin/bash
# Roles on the installed Node, with throwaway accounts and the package's groups:
#   sudo scripts/roles-check.sh
# Changes the Node's desired state and writes to its audit log: for a test machine only.
set -euo pipefail

node=/run/porthmos-node/node.sock
log=/var/lib/porthmos-node/audit.jsonl
users="pr-viewer pr-operator pr-owner pr-removed pr-none pr-orphan"

cleanup() { for user in $users; do userdel "$user" 2>/dev/null || true; done; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; tail -n 20 $log >&2 || true; exit 1; }

getent group porthmos-operator porthmos-owner >/dev/null || fail "the package did not make the role groups"
useradd --no-create-home --groups porthmos pr-viewer
useradd --no-create-home --groups porthmos,porthmos-operator pr-operator
useradd --no-create-home --groups porthmos,porthmos-owner pr-owner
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
ask pr-viewer "$read_state" | grep -q '"type":"control_page"' || fail "the viewer cannot read"
ask pr-viewer "$(set_item "$run-v")" | grep -q node.needs_operator || fail "the viewer was not refused a write"

echo "== an operator and an owner write"
ask pr-operator "$(set_item "$run-o")" | grep -q '"type":"changed"' || fail "the operator cannot write"
ask pr-operator "$(set_item "$run-o")" | grep -q node.operation_repeated || fail "a repeated write was not refused"
ask pr-owner "$(set_item "$run-w")" | grep -q '"type":"changed"' || fail "the owner cannot write"
ask pr-operator "{\"type\":\"queue_task\",\"subject\":SUBJECT,\"operation_id\":\"$run-q\",\"epoch\":0,\"operation\":\"control.summary\"}" |
    grep -q '"type":"task_queued"' || fail "the operator cannot queue"
sleep 3
ask pr-viewer '{"type":"tasks","subject":SUBJECT}' | grep -q '"queued_by":"user:pr-operator","queued_at":[0-9]*,"state":"done"' ||
    fail "the queued task did not run"

echo "== a removal takes effect at the next connection, from a session that still has the group"
gpasswd -a pr-removed porthmos-operator >/dev/null
ask pr-removed "$(set_item "$run-r1")" | grep -q '"type":"changed"' || fail "the new operator cannot write"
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
ask pr-operator "$(set_item "$run-after")" | grep -q '"type":"changed"' || fail "one user's limit stopped another"

echo "OK"
