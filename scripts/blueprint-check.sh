#!/bin/bash
# Built-in blueprints through reconcile, under real systemd and apt: a commit naming `caddy` installs it through
# porthmos-blueprints once approved and its route is served; a file of the repository is refused; a blueprint that
# fails stops the plan. Installs Caddy: only for a throwaway machine without it, with the Node installed (see
# vm-check.sh).
#   sudo scripts/blueprint-check.sh, from a member of the porthmos group
set -euo pipefail

here=$(dirname "$(readlink -f "$0")")
db=/var/lib/porthmos-node/node.db
port=2225
app_port=9402
tmp=$(mktemp -d)
user=pm-blue
sshd_pid=
app_pid=
fail() {
    echo "FAILED: $*" >&2
    node control "$db" status >&2 || true
    journalctl -u porthmos-module-repo -u porthmos-module-proxy -u porthmos-node -u caddy --no-pager | tail -n 40 >&2
    exit 1
}
cleanup() {
    node control "$db" remove repo blog >/dev/null 2>&1 || true
    node control "$db" remove desired blog/dev >/dev/null 2>&1 || true
    node control "$db" remove desired other/dev >/dev/null 2>&1 || true
    [ -z "$sshd_pid" ] || kill "$sshd_pid" || true
    [ -z "$app_pid" ] || kill "$app_pid" || true
    systemctl stop caddy || true
    pkill -KILL -u $user || true
    sleep 1
    userdel -r $user 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
node() { runuser -u porthmos -- porthmos-node "$@"; }
# As root does it: shown the plan, and asked.
approve() { echo yes | porthmos-node approve "$1" >/dev/null; }
events() { runuser -u "$SUDO_USER" -- python3 "$here/notify-check.py" events; }
# `await <seconds> <command...>`: until it succeeds.
await() {
    local left=$1
    shift
    until "$@" >/dev/null 2>&1; do
        sleep 1
        left=$((left - 1))
        [ "$left" -gt 0 ] || fail "never: $*"
    done
}
# `said <jq filter>`: whether it holds for this project's part of the status.
said() { node control "$db" status | jq -e ".reconcile.blog | $1"; }
pending() { node control "$db" status | jq -er '.reconcile.blog.pending.id // empty'; }
served() { grep -qx porthmos <<<"$(curl -fsS -m 5 -H "Host: $1" http://127.0.0.1/)"; }

! command -v caddy >/dev/null || { echo "this check needs a server without Caddy" >&2; exit 1; }
mkdir "$tmp/app"
echo porthmos >"$tmp/app/index.html"
python3 -m http.server --bind 127.0.0.1 --directory "$tmp/app" $app_port >/dev/null 2>&1 &
app_pid=$!
# `events` reads one batch: start with none kept.
systemctl restart porthmos-node

echo "== a server with a private manifest repository"
useradd --create-home --password '*' --shell /bin/sh $user
chmod 755 "$tmp"
for key in host deploy; do ssh-keygen -q -t ed25519 -N '' -C '' -f "$tmp/$key"; done
cp "$tmp/deploy.pub" "$tmp/authorized_keys"
chmod 644 "$tmp/authorized_keys"
cat >"$tmp/sshd_config" <<END
ListenAddress 127.0.0.1:$port
HostKey $tmp/host
AuthorizedKeysFile $tmp/authorized_keys
PasswordAuthentication no
PerSourcePenalties no
StrictModes no
PidFile $tmp/sshd.pid
END
mkdir -p /run/sshd
start_sshd() {
    /usr/sbin/sshd -D -f "$tmp/sshd_config" -E "$tmp/sshd.log" &
    sshd_pid=$!
}
start_sshd
as() { runuser -u $user -- env HOME=/home/$user "$@"; }
git=(git -C /home/$user/work -c user.name=check -c user.email=check@localhost)
as git init -q --bare -b main /home/$user/blog.git
as git init -q -b main /home/$user/work
# `commit <file> <text>`, then pushed.
commit() {
    as mkdir -p "$(dirname "/home/$user/work/$1")"
    printf '%b' "$2" | as tee "/home/$user/work/$1" >/dev/null
    as "${git[@]}" add -A
    as "${git[@]}" commit -qm change
    as "${git[@]}" push -qf /home/$user/blog.git HEAD:main
}
blueprint() { printf '[blueprints.%s]\\nhosts = ["web1"]\\nsource = "%s"\\nversion = %s\\n' "$1" "$2" "$3"; }
# `manifest <host name> <blueprint tables>`: one route to the app, which is run by hand here.
manifest() {
    local text='[apps.web]\nimage = "nginx:1"\nhosts = ["web1"]\nfiles = { key = "secret://blog/dev/key" }\n'
    text+='[routes."'$1'"]\napp = "web"\nport = '$app_port'\ntls = "off"\n'
    commit env/dev.toml "$text$2"
}
commit project.toml 'format = 1\nname = "blog"\nhosts = ["web1"]\n\n[environments.dev]\napply = "auto"\n'
commit blueprints/own.toml 'format = 1\nname = "own"\nversion = 1\n[[steps]]\nid = "a"\ntitle = "a"\nroot = true\ncheck = "false"\naction = "touch /etc/porthmos-own-ran"\nverify = "true"\nreverse = false\n'
caddy=$(blueprint web builtin:caddy 2)
own=$(blueprint own blueprints/own.toml 1)
manifest a.blueprint.test "$caddy\\n$own"
for _ in $(seq 50); do grep -q . <<<"$(ssh-keyscan -p $port 127.0.0.1 2>/dev/null)" && break; sleep 0.2; done
node secret set "$db" secret://node/repo/blog <"$tmp/deploy" >/dev/null
jq -n --arg url "ssh://$user@127.0.0.1:$port/home/$user/blog.git" --arg host "$(cut -d' ' -f1,2 "$tmp/host.pub")" \
    '{url: $url, branch: "main", host_key: $host, key: "secret://node/repo/blog",
      environment: "dev", host: "web1", every: 5}' | node control "$db" set repo blog >/dev/null


echo "== the plan names the built-in blueprint and its steps, and refuses the repository's own"
await 60 pending
said '.pending.blueprints | keys == ["web"]'
said '.pending.blueprints.web.steps | length > 1'
said '.pending.not_applied | index("blueprint/own blueprint.own_refused") != null'
sleep 8
! command -v caddy >/dev/null || fail "run without approval"

echo "== only the Node's user reaches the service"
! runuser -u nobody -- python3 -c 'import socket; socket.socket(socket.AF_UNIX).connect("/run/porthmos-blueprints.sock")' 2>/dev/null ||
    fail "another user connected"

# `ask <plan>`: what porthmos-blueprints answers the Node's user about caddy.
ask() {
    runuser -u porthmos -- python3 - "{\"project\":\"blog\",\"name\":\"caddy\",\"version\":2,\"plan\":\"$1\"}" <<'END'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(700)
s.connect("/run/porthmos-blueprints.sock")
s.sendall(sys.argv[1].encode() + b"\n")
print(s.makefile().readline(), end="")
END
}
refused() { [[ $(ask "$1") == *"\"$2\""* ]] || fail "not refused as $2"; }

echo "== without root's record nothing runs, not even when the Node says it is approved"
rm -rf /var/lib/porthmos-approvals
refused "$(pending)" approval.missing
node control "$db" approve "$(pending)" >/dev/null
await 120 said '.approved.blueprints.web.error == "approval.missing"'
! command -v caddy >/dev/null || fail "run on the Node's word"
await 60 pending

echo "== approved, porthmos-blueprints installs Caddy and the route is served"
plan=$(pending)
approve "$plan"
await 600 said '.approved.state == "applied" and .pending == null'
said '.approved.blueprints.web.state == "applied" and (.approved.blueprints.web.changed | length > 1)'
await 30 served a.blueprint.test
[ ! -e /etc/porthmos-own-ran ] || fail "the repository's blueprint ran"
grep -qx "reconcile.applied blog $plan" <<<"$(events)" || fail "no event"
grep -q '"blueprint.apply"' /var/lib/porthmos-blueprints/audit.jsonl || fail "not audited"

echo "== asked again under the same approval, nothing is run again"
runs=$(grep -c '"blueprint.apply"' /var/lib/porthmos-blueprints/audit.jsonl)
[ "$(ask "$plan")" = '{"done":[]}' ] || fail "ran again"
[ "$(grep -c '"blueprint.apply"' /var/lib/porthmos-blueprints/audit.jsonl)" = "$runs" ] || fail "ran again"
refused "$(printf 'b%.0s' {1..64})" approval.not_approved

echo "== a blueprint that fails stops the plan: the routes stay"
manifest b.blueprint.test "$caddy\\n$(blueprint agent builtin:k3s-agent 2)"
await 60 said '.pending.blueprints | keys == ["agent"]'
approve "$(pending)"
await 120 said '.approved.state == "failed"'
said '.approved.error == "blueprint.command_failed step k3s-join-settings action" and .drifted == false'
served a.blueprint.test || fail "the route that was applied is gone"
! served b.blueprint.test || fail "a route was applied after a failed blueprint"
echo "all blueprint checks passed"
