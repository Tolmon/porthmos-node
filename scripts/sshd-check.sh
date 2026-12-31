#!/bin/bash
# The installed Node reached through sshd, forwarded and bridged, on a throwaway sshd with temporary keys and users:
#   sudo scripts/sshd-check.sh [socket]
# Changes the Node's desired state and writes to its audit log: for a test machine only.
# Uses the distribution's sshd_config, on 127.0.0.1:2222. Never touches ~/.ssh or the running sshd.
set -euo pipefail

node=${1:-/run/porthmos-node/node.sock}
here=$(dirname "$(readlink -f "$0")")
tmp=$(mktemp -d)
owner=pm-owner outsider=pm-outsider anna=pm-anna bob=pm-bob viewer=pm-viewer
log=/var/lib/porthmos-node/audit.jsonl
sshd_pid=

cleanup() {
    [ -z "$sshd_pid" ] || kill "$sshd_pid" || true
    for user in $owner $outsider $anna $bob $viewer; do userdel "$user" 2>/dev/null || true; done
    rm -rf "$tmp"
}
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; cat "$tmp/sshd.log" >&2 || true; exit 1; }

# '*' is no password, but not a locked account, which sshd would refuse.
useradd --no-create-home --password '*' --shell /bin/sh --groups porthmos $owner
useradd --no-create-home --password '*' --shell /bin/sh $outsider
useradd --no-create-home --password '*' --shell /bin/sh --groups porthmos,porthmos-operator $anna
useradd --no-create-home --password '*' --shell /bin/sh --groups porthmos,porthmos-operator $bob
useradd --no-create-home --password '*' --shell /bin/sh --groups porthmos $viewer

chmod 755 "$tmp" # sshd reads authorized_keys as the user logging in
for key in host user ca certified $anna $bob $viewer; do ssh-keygen -q -t ed25519 -N '' -f "$tmp/$key"; done
cp "$tmp/user.pub" "$tmp/authorized_keys"
# As Porthmos sets servers up: each account lists the users whose certificates may log in to it, never roles.
for user in $owner $anna $bob $viewer; do echo "porthmos-user:$user" >"$tmp/principals.$user"; done
chmod 644 "$tmp/authorized_keys" "$tmp"/principals.*
echo "[127.0.0.1]:2222 $(cat "$tmp/host.pub")" >"$tmp/known_hosts"

mkdir -p /run/sshd
"$(command -v sshd || echo /usr/sbin/sshd)" -D -e -h "$tmp/host" \
    -o ListenAddress=127.0.0.1 -o Port=2222 -o PidFile=none -o StrictModes=no \
    -o AuthorizedKeysFile="$tmp/authorized_keys" -o TrustedUserCAKeys="$tmp/ca.pub" \
    -o AuthorizedPrincipalsFile="$tmp/principals.%u" \
    2>"$tmp/sshd.log" &
sshd_pid=$!
sleep 1
kill -0 $sshd_pid || fail "sshd did not start"

as() { # user key, then ssh options and command; call it in a subshell, it becomes ssh
    local user=$1 key=$2
    shift 2
    exec ssh -F none -i "$tmp/$key" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes \
        -o UserKnownHostsFile="$tmp/known_hosts" -o GlobalKnownHostsFile=/dev/null -p 2222 "$user@127.0.0.1" "$@"
}

# Forwards a fresh local socket to the Node and runs hello.py over it.
through() { # user key [claimed user]
    local user=$1 key=$2 local_socket="$tmp/forward.sock" status=0 forward
    shift 2
    rm -f "$local_socket"
    as "$user" "$key" -N -o ExitOnForwardFailure=yes -L "$local_socket:$node" &
    forward=$!
    for _ in $(seq 50); do [ -S "$local_socket" ] && break; sleep 0.1; done
    [ -S "$local_socket" ] || fail "no forwarding for $user"
    python3 "$here/hello.py" "$local_socket" "$@" || status=$?
    kill $forward
    wait $forward || true
    return $status
}

echo "== the owner reaches the Node, and is known as their own account"
through $owner user $owner || fail "the owner did not reach the Node"
if out=$(through $owner user root 2>&1); then fail "the Node believed a claim to be root"; fi
grep -q node.identity_mismatch <<<"$out" || fail "not refused for the claim: $out"

echo "== an account outside the porthmos group does not"
if out=$(through $outsider user 2>&1); then fail "an outsider reached the Node"; fi
grep -q 'open failed' <<<"$out" || fail "the outsider failed for another reason: $out"

# Runs the bridge as a plain SSH command: says Hello, then claims to be a user.
over_bridge() { # user key claimed-user
    printf '%s\n' '{"type":"hello","api_versions":{"start":1,"end":1},"product_version":"sshd-check"}' \
        "{\"type\":\"asking\",\"subject\":{\"kind\":\"user\",\"id\":\"$3\"}}" |
        (as "$1" "$2" -T porthmos-node bridge "$node")
}

echo "== the bridge: the same account, the same refusals"
out=$(over_bridge $owner user $owner) || fail "the owner did not reach the Node through the bridge"
grep -q '"type":"hello"' <<<"$out" || fail "no Hello through the bridge: $out"
if grep -q '"type":"refused"' <<<"$out"; then fail "the owner was refused: $out"; fi
out=$(over_bridge $owner user root) || fail "the bridge failed on a claim to be root"
grep -q node.identity_mismatch <<<"$out" || fail "not refused for the claim: $out"
if out=$(over_bridge $outsider user $outsider 2>&1); then fail "an outsider reached the Node through the bridge"; fi
grep -q 'Permission denied' <<<"$out" || fail "the outsider failed for another reason: $out"

echo "== plain SSH still works"
[ "$(as $owner user id -un)" = $owner ] || fail "plain SSH is broken"

echo "== a certificate needs permit-port-forwarding to reach the Node"
# Its key is not in authorized_keys, so only the certificate lets it in. ssh picks up <key>-cert.pub.
sign() { ssh-keygen -q -s "$tmp/ca" -I check -n "porthmos-role:operator,porthmos-user:$owner" -V +5m "$@" "$tmp/certified.pub"; }
sign
through $owner certified $owner || fail "a certificate that may forward did not reach the Node"
sign -O no-port-forwarding
if out=$(through $owner certified 2>&1); then fail "a certificate without port forwarding reached the Node"; fi
grep -q 'open failed' <<<"$out" || fail "that certificate failed for another reason: $out"
[ "$(as $owner certified id -un)" = $owner ] || fail "that certificate cannot log in at all"
out=$(over_bridge $owner certified $owner) || fail "that certificate did not reach the Node through the bridge"
grep -q '"type":"hello"' <<<"$out" || fail "no Hello through the bridge: $out"
if grep -q '"type":"refused"' <<<"$out"; then fail "the certificate's account was refused: $out"; fi

echo "== users with their own certificates: each does what their role allows, and the log names them"
for who in "$anna operator" "$bob operator" "$viewer viewer"; do
    read -r user role <<<"$who"
    ssh-keygen -q -s "$tmp/ca" -I "user:$user/check" -n "porthmos-role:$role,porthmos-user:$user" -V +5m "$tmp/$user.pub"
done
# One write through the bridge, as the account its certificate logs in to. Prints the Node's answers.
write() { # user id
    printf '%s\n' '{"type":"hello","api_versions":{"start":1,"end":1},"product_version":"sshd-check"}' \
        "{\"type\":\"set_item\",\"subject\":{\"kind\":\"user\",\"id\":\"$1\"},\"operation_id\":\"$2\",\"epoch\":0,\"kind\":\"desired\",\"name\":\"sshd-check\",\"body\":{}}" |
        (as "$1" "$1" -T porthmos-node bridge "$node")
}
run=$$-$(date +%s)
for user in $anna $bob; do
    out=$(write $user "$run-$user") || fail "$user did not reach the Node"
    grep -q '"type":"changed"' <<<"$out" || fail "$user cannot write: $out"
done
out=$(write $viewer "$run-v") || fail "the viewer did not reach the Node"
grep -q node.needs_operator <<<"$out" || fail "the viewer was not refused a write: $out"
# Bob has the same role as anna, and her account still refuses his certificate.
if out=$(as $anna $bob true 2>&1); then fail "bob's certificate logged in to anna's account"; fi
grep -q 'Permission denied' <<<"$out" || fail "that login failed for another reason: $out"
for user in $anna $bob $viewer; do
    grep -q "Accepted publickey for $user .* ID user:$user/check " "$tmp/sshd.log" ||
        fail "sshd did not log whose certificate logged in to $user"
done
python3 - "$log" "$run" <<'END' || fail "the audit log does not name them"
import json, sys
seen = {(r["action"], r["outcome"], r["payload"].get("subject"), r["payload"].get("role"))
        for r in map(json.loads, open(sys.argv[1]))}
for wanted in [("node.control_set", "ok", "user:pm-anna", "operator"),
               ("node.control_set", "ok", "user:pm-bob", "operator"),
               ("node.control_set", "denied", "user:pm-viewer", "viewer")]:
    assert wanted in seen, wanted
END

echo "== a certificate is accepted until it expires"
sign -V +20s
through $owner certified $owner || fail "a certificate in its lifetime did not reach the Node"
sleep 25
if out=$(over_bridge $owner certified $owner 2>&1); then fail "an expired certificate reached the Node"; fi
grep -q 'Permission denied' <<<"$out" || fail "the expired certificate failed for another reason: $out"
grep -q 'Certificate invalid: expired' "$tmp/sshd.log" || fail "sshd did not refuse it as expired"

echo "OK"
