#!/bin/bash
# Reconcile under real systemd, sshd and Caddy: a commit becomes a plan, nothing is served until it is approved,
# a plan that changed cannot be approved, and a bad commit or a lost repository leaves the routes as they were.
# Adds a user and an sshd of its own, installs Caddy and changes its configuration: only for a throwaway machine
# with the Node installed (see vm-check.sh).
#   sudo scripts/reconcile-check.sh, from a member of the porthmos group
set -euo pipefail

here=$(dirname "$(readlink -f "$0")")
db=/var/lib/porthmos-node/node.db
port=2224
app_port=9401
tmp=$(mktemp -d)
user=pm-rec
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

echo "== Caddy, set up as porthmos-common's caddy blueprint does, and an app behind it"
DEBIAN_FRONTEND=noninteractive apt-get install -yq caddy jq >/dev/null
getent group porthmos-caddy >/dev/null || groupadd --system porthmos-caddy
usermod -aG porthmos-caddy caddy
printf '%s\n' 'd /run/porthmos-caddy 2750 caddy porthmos-caddy' 'd /var/lib/porthmos-caddy 2770 root porthmos-caddy' \
    >/etc/tmpfiles.d/porthmos-caddy.conf
systemd-tmpfiles --create /etc/tmpfiles.d/porthmos-caddy.conf
install -d /etc/systemd/system/caddy.service.d
printf '%s\n' '[Service]' 'UMask=0007' >/etc/systemd/system/caddy.service.d/porthmos.conf
# Left by another check, it would ask a public authority for a certificate.
node control "$db" remove desired shop/test >/dev/null 2>&1 || true
install -o root -g porthmos-caddy -m 640 /dev/null /var/lib/porthmos-caddy/routes.caddy
echo '# Written by the Porthmos Node.' >/var/lib/porthmos-caddy/routes.caddy
printf '{\n\tadmin unix//run/porthmos-caddy/admin.sock\n}\nimport /var/lib/porthmos-caddy/routes.caddy\n' \
    >/etc/caddy/Caddyfile
systemctl daemon-reload
systemctl restart caddy || fail "Caddy did not start"
# `events` reads one batch: start with none kept.
systemctl restart porthmos-node
mkdir "$tmp/app"
echo porthmos >"$tmp/app/index.html"
python3 -m http.server --bind 127.0.0.1 --directory "$tmp/app" $app_port >/dev/null 2>&1 &
app_pid=$!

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
# `routes <host name>...`: each to the app.
routes() {
    # A file of secrets keeps the app out of `deploy`: the routes are to the one run by hand here.
    local text='[apps.web]\nimage = "nginx:1"\nhosts = ["web1"]\nfiles = { key = "secret://blog/dev/key" }\n' name
    for name in "$@"; do
        text+='[routes."'$name'"]\napp = "web"\nport = '$app_port'\ntls = "off"\n'
    done
    commit env/dev.toml "$text"
}
commit project.toml 'format = 1\nname = "blog"\nhosts = ["web1"]\n\n[environments.dev]\napply = "auto"\n'
routes a.reconcile.test
for _ in $(seq 50); do grep -q . <<<"$(ssh-keyscan -p $port 127.0.0.1 2>/dev/null)" && break; sleep 0.2; done
node secret set "$db" secret://node/repo/blog <"$tmp/deploy" >/dev/null
jq -n --arg url "ssh://$user@127.0.0.1:$port/home/$user/blog.git" --arg host "$(cut -d' ' -f1,2 "$tmp/host.pub")" \
    '{url: $url, branch: "main", host_key: $host, key: "secret://node/repo/blog",
      environment: "dev", host: "web1", every: 5}' | node control "$db" set repo blog >/dev/null

echo "== a commit becomes a plan, and nothing is applied, whatever the repository's apply says"
await 60 pending
first=$(pending)
said '.pending.added["a.reconcile.test"].port == '$app_port
said '.pending.not_applied == ["app/web secret files"]'
sleep 8
[ "$(pending)" = "$first" ] || fail "another poll gave another plan"
node control "$db" status | jq -e '.desired["blog/dev"] == null' >/dev/null || fail "applied without approval"
! served a.reconcile.test || fail "served without approval"
grep -qx "reconcile.pending blog $first" <<<"$(events)" || fail "no event"

echo "== a newer commit replaces the plan, and the old id approves nothing"
routes a.reconcile.test b.reconcile.test
replaced() { local now; now=$(pending) && [ "$now" != "$first" ]; }
await 60 replaced
! approve "$first" 2>/dev/null || fail "a replaced plan was approved"
! served a.reconcile.test || fail "served without approval"

echo "== approved, it is served, and said to be applied once Caddy has it"
plan=$(pending)
approve "$plan"
await 30 said '.approved.state == "applied" and .pending == null and .drifted == false'
await 10 served a.reconcile.test
served b.reconcile.test || fail "the second route is not served"
grep -qx "reconcile.applied blog $plan" <<<"$(events)" || fail "no event"

echo "== a bad commit and a host another entry serves leave the routes as they are"
commit env/dev.toml 'nonsense = 1\n'
await 60 said '.error == "repo.invalid" and .pending == null'
echo '{"routes":{"c.reconcile.test":{"app":"x","port":'$app_port',"tls":"off"}}}' |
    node control "$db" set desired other/dev >/dev/null
routes a.reconcile.test c.reconcile.test
await 60 said '.error == "reconcile.host_taken c.reconcile.test" and .pending == null'
served a.reconcile.test && served b.reconcile.test || fail "the routes changed"
node control "$db" remove desired other/dev >/dev/null

echo "== a lost repository keeps what is applied"
routes a.reconcile.test b.reconcile.test
# Until that commit is read, the plan for the one before it is still pending.
await 60 said '.error == null and .pending == null'
kill "$sshd_pid"
sshd_pid=
await 90 said '.error == "repo.unreachable"'
served a.reconcile.test || fail "a lost repository took a route away"
start_sshd

echo "== routes are taken away by the same approval"
routes
await 120 said '.pending.removed | keys? == ["a.reconcile.test", "b.reconcile.test"]'
served a.reconcile.test || fail "removed without approval"
approve "$(pending)"
await 30 said '.approved.state == "applied"'
! served a.reconcile.test || fail "still served"
echo "all reconcile checks passed"
