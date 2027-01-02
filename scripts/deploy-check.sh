#!/bin/bash
# porthmos-deploy under real systemd with a real Docker, and a manifest repository's app through to it: who it
# answers, what it refuses, and that an app runs only once approved. Pulls public images, adds a user and an sshd
# of its own: only for a throwaway machine with the Node, docker.io and jq installed, after reconcile-check.sh
# (see vm-check.sh).
#   sudo scripts/deploy-check.sh, from a member of the porthmos group
set -euo pipefail

db=/var/lib/porthmos-node/node.db
sock=/run/porthmos-deploy.sock
audit=/var/lib/porthmos-deploy/audit.jsonl
port=2225
# A mirror of Docker Hub's own images, without its limit on pulls.
hub=mirror.gcr.io/library
web=porthmos-blog.dev.web
tmp=$(mktemp -d)
user=pm-dep
sshd_pid=
fail() {
    echo "FAILED: $*" >&2
    node control "$db" status >&2 || true
    docker ps -a >&2 || true
    journalctl -u porthmos-deploy -u porthmos-node -u porthmos-module-repo --no-pager | tail -n 40 >&2
    exit 1
}
cleanup() {
    node control "$db" remove repo blog >/dev/null 2>&1 || true
    node control "$db" remove desired blog/dev >/dev/null 2>&1 || true
    [ -z "$sshd_pid" ] || kill "$sshd_pid" || true
    docker rm -f $web porthmos-blog.dev.hand porthmos-blog.dev.extra porthmos-check-holds >/dev/null 2>&1 || true
    pkill -KILL -u $user || true
    sleep 1
    userdel -r $user 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
node() { runuser -u porthmos -- porthmos-node "$@"; }
# As root does it: shown the plan, and asked.
approve() { echo yes | porthmos-node approve "$1" >/dev/null; }
await() {
    local left=$1
    shift
    until "$@" >/dev/null 2>&1; do
        sleep 1
        left=$((left - 1))
        [ "$left" -gt 0 ] || fail "never: $*"
    done
}
said() { node control "$db" status | jq -e ".reconcile.blog | $1"; }
pending() { node control "$db" status | jq -er '.reconcile.blog.pending.id // empty'; }

echo "== the socket is the Node's alone"
[ "$(stat -c '%a %U' "$sock")" = "600 porthmos" ] || fail "socket: $(stat -c '%a %U' "$sock")"
systemd-analyze verify /usr/lib/systemd/system/porthmos-deploy.{service,socket}
connect='import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])'
for who in porthmos-module-repo nobody "$SUDO_USER"; do
    if out=$(runuser -u "$who" -- python3 -c "$connect" "$sock" 2>&1); then fail "$who reached it"; fi
    grep -q PermissionError <<<"$out" || fail "$who: $out"
done
# `ask <user> <line>`: what comes back.
ask() {
    python3 - "$1" "$sock" "$2" <<'END'
import os, pwd, socket, sys
who = pwd.getpwnam(sys.argv[1])
s = socket.socket(socket.AF_UNIX)
s.settimeout(700)
# Root passes the file mode, so that the check of the caller itself is met.
if who.pw_uid:
    os.setgroups([])
    os.setgid(who.pw_gid)
    os.setuid(who.pw_uid)
s.connect(sys.argv[2])
try:
    s.sendall(sys.argv[3].encode() + b"\n")
    print(s.makefile().readline(), end="")
except (BrokenPipeError, ConnectionResetError):
    pass
END
}
[ -z "$(ask root '{"operation":"report"}')" ] || fail "answered root"

echo "== without root's record nothing is run, and the Node's user cannot make one"
approvals=/var/lib/porthmos-approvals
rm -rf $approvals
for line in "{\"operation\":\"apply\",\"project\":\"blog\",\"environment\":\"dev\",\"name\":\"web\",\"app\":{\"image\":\"$hub/nginx:1.27-alpine\"}}" \
    '{"operation":"remove","project":"blog","environment":"dev","name":"web"}'; do
    [ "$(ask porthmos "$line")" = '{"error":"approval.missing"}' ] || fail "unapproved: $line"
done
! runuser -u porthmos -- mkdir $approvals 2>/dev/null || fail "the Node's user made the folder"
! runuser -u porthmos -- porthmos-node approve "$(printf 'a%.0s' {1..64})" 2>/dev/null || fail "the Node's user approved"
[ -z "$(docker ps -aq --filter label=porthmos.app)" ] || fail "ran without a record"
# `allow <name> <app>`: the record root's approval of it would leave, for what is asked of the service by hand here.
allow() {
    install -d -m 700 $approvals
    jq -n --arg name "$1" --argjson app "$2" '{project: "blog", environment: "dev", plan: ("a" * 64),
        blueprints: {}, apps: {($name): {app: $app}}, remove: ["dev/\($name)"]}' |
        (umask 077; cat >$approvals/blog.json)
}

echo "== anything but an app description is refused, and nothing is made"
apply() { echo "{\"operation\":\"apply\",\"project\":\"blog\",\"environment\":\"dev\",\"name\":\"web\",\"app\":$1}"; }
refused() {
    local answer
    answer=$(ask porthmos "$1")
    [ "$answer" = "{\"error\":\"deploy.$2\"}" ] || fail "$1: $answer"
}
refused "$(apply '{"image":"nginx","privileged":true}')" bad_request
refused "$(apply '{"image":"nginx","Binds":["/:/host"]}')" bad_request
refused "$(apply '{"image":"nginx","command":["sh"]}')" bad_request
refused "$(apply '{"image":"localhost:5000/a"}')" image_refused
refused "$(apply '{"image":"nginx","ports":[{"host":80,"container":80}]}')" port_refused
refused 'GET /containers/json HTTP/1.0' bad_request
allow web "{\"image\":\"$hub/redis:7-alpine\"}"
refused "$(apply "{\"image\":\"$hub/redis:7-alpine\"}")" image_volumes
allow web "{\"image\":\"$hub/nginx:no-such-tag\"}"
refused "$(apply "{\"image\":\"$hub/nginx:no-such-tag\"}")" pull_failed
[ -z "$(docker ps -aq --filter label=porthmos.app)" ] || fail "something was made"
good="{\"image\":\"$hub/nginx:1.27-alpine\"}"
allow web "$good"
[ "$(ask porthmos "$(apply "{\"image\":\"$hub/httpd:2.4\"}")")" = '{"error":"approval.not_approved"}' ] || fail "another image"
! runuser -u porthmos -- cat $approvals/blog.json 2>/dev/null || fail "the Node's user reads the record"
for open in "chown porthmos $approvals/blog.json" "chmod 620 $approvals/blog.json" "chmod 755 $approvals" "chown porthmos $approvals"; do
    allow web "$good"
    $open
    [ "$(ask porthmos "$(apply "$good")")" = '{"error":"approval.untrusted"}' ] || fail "trusted after $open"
    chown root $approvals $approvals/blog.json
    chmod 600 $approvals/blog.json
    chmod 700 $approvals
done
rm $approvals/blog.json
[ -z "$(docker ps -aq --filter label=porthmos.app)" ] || fail "something was made"
# `had <image>`
had() { docker image inspect "$1" >/dev/null 2>&1; }
! had $hub/redis:7-alpine || fail "the refused image was kept"
grep -q '"deploy.caller_refused"' "$audit" || fail "not audited"
[ "$(stat -c '%a %U' "$audit")" = "600 root" ] || fail "audit log: $(stat -c '%a %U' "$audit")"

echo "== a commit with an app becomes a plan, and nothing runs until it is approved"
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
/usr/sbin/sshd -D -f "$tmp/sshd_config" -E "$tmp/sshd.log" &
sshd_pid=$!
as() { runuser -u $user -- env HOME=/home/$user "$@"; }
git=(git -C /home/$user/work -c user.name=check -c user.email=check@localhost)
as git init -q --bare -b main /home/$user/blog.git
as git init -q -b main /home/$user/work
commit() {
    as mkdir -p "$(dirname "/home/$user/work/$1")"
    printf '%b' "$2" | as tee "/home/$user/work/$1" >/dev/null
    as "${git[@]}" add -A
    as "${git[@]}" commit -qm change
    as "${git[@]}" push -qf /home/$user/blog.git HEAD:main
}
# `app <image> <greeting>`
app() {
    commit env/dev.toml "[apps.web]\nimage = \"$1\"\nhosts = [\"web1\"]\nports = [\"9402:80\"]\n[apps.web.env]\nGREETING = \"$2\"\n"
}
# The plan for the last commit: an older one may still be pending, such as the retry of an app that failed.
planned() { await 60 said ".pending.commit == \"$(as "${git[@]}" rev-parse HEAD)\""; }
commit project.toml 'format = 1\nname = "blog"\nhosts = ["web1"]\n\n[environments.dev]\n'
app $hub/nginx:1.27-alpine one
for _ in $(seq 50); do grep -q . <<<"$(ssh-keyscan -p $port 127.0.0.1 2>/dev/null)" && break; sleep 0.2; done
node secret set "$db" secret://node/repo/blog <"$tmp/deploy" >/dev/null
jq -n --arg url "ssh://$user@127.0.0.1:$port/home/$user/blog.git" --arg host "$(cut -d' ' -f1,2 "$tmp/host.pub")" \
    '{url: $url, branch: "main", host_key: $host, key: "secret://node/repo/blog",
      environment: "dev", host: "web1", every: 5}' | node control "$db" set repo blog >/dev/null
planned
said '.pending.apps_added.web.env == ["GREETING"]'
# What an operator may write starts nothing.
echo "{\"apps\":{\"evil\":{\"image\":\"$hub/nginx:1.27-alpine\"}}}" | node control "$db" set desired blog/dev >/dev/null
sleep 8
[ -z "$(docker ps -aq --filter label=porthmos.app)" ] || fail "ran without approval"
await 30 pending

echo "== approved by the Node alone, as a compromised one would, it still does not run"
node control "$db" approve "$(pending)" >/dev/null
await 120 said '.approved.apps.web.error == "approval.missing"'
[ -z "$(docker ps -aq --filter label=porthmos.app)" ] || fail "ran on the Node's word"
await 60 pending

echo "== what the repository or the Node puts in a plan cannot hide from root"
app $hub/nginx:1.27-alpine 'x\\u001b[2K\\r\\u007f\\u009b\\u202e'
planned
echo no | porthmos-node approve "$(pending)" >"$tmp/shown" 2>&1 && fail "approved on no"
! LC_ALL=C grep -q '[^ -~]' "$tmp/shown" || fail "control characters reach the terminal"
grep -qF '\u001b[2K\r\u007f\u009b\u202e' "$tmp/shown" || fail "not shown: $(cat "$tmp/shown")"
[ ! -e $approvals/blog.json ] || fail "recorded without a yes"
app $hub/nginx:1.27-alpine one
planned

echo "== approved, it runs, shut in as said, and is served on loopback only"
approve "$(pending)"
await 300 said '.approved.state == "applied" and .approved.apps.web.state == "applied"'
served() { grep -q nginx <<<"$(curl -fsS -m 5 http://127.0.0.1:9402/)"; }
await 30 served
docker inspect $web | jq -e '.[0] | .HostConfig as $h
    | $h.Privileged == false and $h.NetworkMode == "bridge" and $h.Binds == null and .Mounts == []
    and $h.SecurityOpt == ["no-new-privileges"] and $h.PidsLimit == 512 and $h.Memory == 536870912
    and $h.RestartPolicy.Name == "unless-stopped" and $h.PortBindings["80/tcp"] == [{"HostIp":"127.0.0.1","HostPort":"9402"}]' \
    >/dev/null || fail "not the shape: $(docker inspect $web)"
await 30 said '.approved.apps.web.running == "running" and (.approved.apps.web.digest | startswith("sha256:"))'
greeting() { grep -qx "GREETING=$1" <<<"$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $web)"; }
greeting one || fail "no environment"

echo "== a secret variable reaches the app, and its value is nowhere else"
# `secret <value>`
secret() { printf %s "$1" | node secret set "$db" secret://blog/dev/token >/dev/null; }
token() { grep -qx "TOKEN=$1" <<<"$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $web)"; }
secret hush-one
app $hub/nginx:1.27-alpine 'one"\nTOKEN = "secret://blog/dev/token'
planned
said '.pending.warnings | any(contains("TOKEN is secret://blog/dev/token version "))'
approve "$(pending)"
await 300 said '.approved.state == "applied"'
token hush-one || fail "no secret"
# A new value of the same commit is a new plan, and runs only once approved.
secret hush-two
await 60 said '.pending.apps_changed.web != null'
token hush-one || fail "replaced without approval"
approve "$(pending)"
await 300 said '.approved.state == "applied"'
token hush-two || fail "not rotated"
{
    node control "$db" status
    journalctl -b --no-pager
    cat $audit /var/lib/porthmos-node/audit.jsonl "$db"*
    docker inspect -f '{{json .Config.Labels}}' $web
} >"$tmp/everything"
grep -aq secret://blog/dev/token "$tmp/everything" || fail "nothing to search"
! grep -aq hush- "$tmp/everything" || fail "a secret value is kept or shown"
said '.approved.apps.web.app.env == ["GREETING", "TOKEN"]'

echo "== a changed value replaces it; an image that does not stay up brings the old one back"
app $hub/nginx:1.27-alpine two
planned
approve "$(pending)"
await 300 said '.approved.state == "applied"'
greeting two || fail "not replaced"
await 30 served
id=$(docker inspect -f '{{.Id}}' $web)
# Its command is a shell with no terminal, which ends at once.
app $hub/alpine:3 three
planned
approve "$(pending)"
await 300 said '.approved.apps.web.state == "failed" and .approved.apps.web.error == "deploy.start_failed"'
[ "$(docker inspect -f '{{.Id}} {{.State.Running}} {{.Name}}' $web)" = "$id true /$web" ] || fail "the old one is not back"
[ "$(docker ps -aq --filter label=porthmos.app | wc -l)" = 1 ] || fail "something was left"
! had $hub/alpine:3 || fail "the image of the failed try was kept"
await 30 served

echo "== restarted, the service still knows its containers; one removed by hand is noticed"
systemctl restart porthmos-deploy
grep -q '"app":"blog/dev/web","state":"running"' <<<"$(ask porthmos '{"operation":"report"}')" || fail "report"
app $hub/nginx:1.27-alpine two
planned
said '.pending.apps_changed.web != null'
approve "$(pending)"
await 300 said '.approved.apps.web.state == "applied"'
docker rm -f $web >/dev/null
await 60 said '.approved.apps.web.error == "deploy.missing"'

echo "== a container made by hand is left alone"
docker run -d --name porthmos-blog.dev.hand $hub/nginx:1.27-alpine >/dev/null
allow hand "{\"image\":\"$hub/nginx:1.27-alpine\"}"
refused "$(apply "{\"image\":\"$hub/nginx:1.27-alpine\"}" | sed 's/"web"/"hand"/')" name_taken
[ "$(docker inspect -f '{{.State.Running}}' porthmos-blog.dev.hand)" = true ] || fail "touched"

echo "== gone from the manifest, it is removed once approved"
await 60 pending
approve "$(pending)"
await 300 said '.approved.apps.web.state == "applied"'
commit env/dev.toml ''
planned
said '.pending.apps_removed == ["web"]'
docker inspect $web >/dev/null || fail "removed without approval"
approve "$(pending)"
gone() { ! docker inspect $web; }
await 60 gone

echo "== the usual servers start with the few capabilities left, and their logs are capped"
extra=porthmos-blog.dev.extra
# `extra <image>`: applies it as an app of its own; `gone_extra` takes it away.
extra() {
    local answer
    allow extra "{\"image\":\"$1\",\"ports\":[{\"host\":9403,\"container\":80}]}"
    answer=$(ask porthmos "$(apply "{\"image\":\"$1\",\"ports\":[{\"host\":9403,\"container\":80}]}" | sed 's/"web"/"extra"/')")
    [ "$answer" = '{"done":true}' ] || fail "$1: $answer $(docker logs $extra 2>&1 | tail -n 20)"
}
gone_extra() {
    local answer
    answer=$(ask porthmos '{"operation":"remove","project":"blog","environment":"dev","name":"extra"}')
    [ "$answer" = '{"done":true}' ] || fail "remove: $answer"
}
for image in $hub/nginx:1.27 $hub/httpd:2.4 $hub/httpd:2.4-alpine $hub/caddy:2-alpine; do
    extra "$image"
    await 30 curl -fsS -m 5 http://127.0.0.1:9403/
    [ "$(docker exec $extra sed -n 's/^CapBnd:\t//p' /proc/1/status)" = 00000000000004eb ] || fail "capabilities of $image"
    docker inspect $extra | jq -e '.[0].HostConfig.LogConfig
        == {Type: "json-file", Config: {"max-size": "10m", "max-file": "3"}}' >/dev/null || fail "log of $image"
    # Its workers run as another user: it still stops by itself, not by force.
    docker stop -t 30 $extra >/dev/null
    [ "$(docker inspect -f '{{.State.ExitCode}}' $extra)" = 0 ] || fail "$image did not stop cleanly"
    gone_extra
    ! had "$image" || fail "$image was kept"
done
# Node and Python images run a server only with a command, which an app cannot give: the same settings by hand.
caps=(--cap-drop ALL)
for cap in CHOWN DAC_OVERRIDE FOWNER KILL NET_BIND_SERVICE SETGID SETUID; do caps+=(--cap-add "$cap"); done
serves() {
    docker run -d --name $extra --security-opt no-new-privileges "${caps[@]}" -p 127.0.0.1:9403:80 "$@" >/dev/null
    await 30 curl -sS -m 5 http://127.0.0.1:9403/
    docker rm -f $extra >/dev/null
}
serves $hub/node:22-alpine node -e 'require("http").createServer((q, a) => a.end("ok")).listen(80)'
serves $hub/python:3-alpine python3 -m http.server 80

echo "== only images the service pulled, and that nothing uses, are removed"
docker pull -q $hub/busybox:1.36 >/dev/null
docker pull -q $hub/httpd:2.4-alpine >/dev/null
extra $hub/httpd:2.4-alpine
gone_extra
had $hub/httpd:2.4-alpine || fail "removed an image that was there before"
extra $hub/nginx:1.27
docker create --name porthmos-check-holds $hub/nginx:1.27 >/dev/null
gone_extra
had $hub/nginx:1.27 || fail "removed an image that a stopped container uses"
docker rm porthmos-check-holds >/dev/null
gone_extra
! had $hub/nginx:1.27 || fail "not removed once unused"
had $hub/busybox:1.36 || fail "removed somebody else's image"

echo "== the service is root with no capability, no network and no program to run"
pid=$(systemctl show -p MainPID --value porthmos-deploy)
grep -q '^CapEff:[[:space:]]*0*$' "/proc/$pid/status" || fail "has capabilities"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"
[ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/1/ns/net)" ] || fail "shares the network"
nsenter -t "$pid" -m -- /usr/bin/true 2>/dev/null && fail "could run another program"
echo "all deploy checks passed"
