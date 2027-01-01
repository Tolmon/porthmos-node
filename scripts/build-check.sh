#!/bin/bash
# porthmos-build under real systemd with a real rootless Docker: who it answers, what it builds, that a second
# build uses the cache and another name's does not, that a build cannot reach private addresses or the server's loopback, and that its limits
# stop it; then that an app of a manifest repository is built from its Dockerfile, deployed and answers, and
# that an image's own names never reach Docker. Adds addresses, a certificate authority and a Git server of its own, and pulls a public image: only
# for a throwaway machine with the Node, docker.io, docker-buildx, uidmap, slirp4netns, rootlesskit and jq
# and nftables installed, and nothing on port 443 (see vm-check.sh). Also an sshd and a user of its own.
#   sudo scripts/build-check.sh
set -euo pipefail

sock=/run/porthmos-build.sock
state=/var/lib/porthmos-build
dropin=/run/systemd/system/porthmos-build.service.d
# A documentation range stands for the public Internet: it is on no list of private ones. `public` is another
# machine (a network namespace), `own` the server's address on the link to it.
public=203.0.113.1
own=203.0.113.2
private=192.168.77.1
link=169.254.77.1
base=mirror.gcr.io/library/busybox:1.36
tmp=$(mktemp -d)
server_pids=()
user=pm-build
db=/var/lib/porthmos-node/node.db
web=porthmos-built.dev.web
fail() {
    echo "FAILED: $*" >&2
    journalctl -u porthmos-build --no-pager | tail -n 60 >&2
    tail -n 40 "$state/build.log" >&2 || true
    exit 1
}
cleanup() {
    [ ${#server_pids[@]} = 0 ] || kill "${server_pids[@]}" || true
    node control "$db" remove repo built >/dev/null 2>&1 || true
    node control "$db" remove desired built/dev >/dev/null 2>&1 || true
    docker rm -f $web >/dev/null 2>&1 || true
    pkill -KILL -u $user || true
    sleep 1
    userdel -r $user 2>/dev/null || true
    systemctl stop porthmos-build.service 2>/dev/null || true
    rm -rf "$dropin" "$tmp"
    systemctl daemon-reload
    ip link del pmbuild 2>/dev/null || true
    ip netns del pmpublic 2>/dev/null || true
    sed -i '/ git\.example\.com$/d' /etc/hosts
    rm -f /usr/local/share/ca-certificates/build-check.crt
    update-ca-certificates >/dev/null 2>&1 || true
}
trap cleanup EXIT
node() { runuser -u porthmos -- porthmos-node "$@"; }

echo "== the socket is root's alone: porthmos-deploy's"
[ "$(stat -c '%a %U' "$sock")" = "600 root" ] || fail "socket: $(stat -c '%a %U' "$sock")"
systemd-analyze verify /usr/lib/systemd/system/porthmos-build.{service,socket}
[ "$(grep -c '^porthmos-build:' /etc/subuid /etc/subgid | cut -d: -f2 | paste -sd' ')" = "1 1" ] || fail "subordinate ids"
echo "== an id file without a final newline keeps its last line"
for file in /etc/subuid /etc/subgid; do
    cp -p "$file" "$tmp/ids"
    sed -i '/^porthmos-build:/d' "$file"
    printf 'last:900000:1' >>"$file"
    /var/lib/dpkg/info/porthmos-node.postinst configure >/dev/null
    grep -qx 'last:900000:1' "$file" && grep -q '^porthmos-build:' "$file" || fail "$file: $(cat "$file")"
    cp -p "$tmp/ids" "$file"
done
connect='import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])'
for who in porthmos porthmos-module-repo porthmos-build nobody; do
    if out=$(runuser -u "$who" -- python3 -c "$connect" "$sock" 2>&1); then fail "$who reached it"; fi
    grep -q PermissionError <<<"$out" || fail "$who: $out"
done
# `ask <user> <line>`: what comes back.
ask() {
    python3 - "$1" "$sock" "$2" <<'END'
import os, pwd, socket, sys
who = pwd.getpwnam(sys.argv[1])
s = socket.socket(socket.AF_UNIX)
s.settimeout(900)
# Root passes the file mode, so that the check of the caller itself is met.
if who.pw_uid:
    os.setgroups([])
    os.setgid(who.pw_gid)
    os.setuid(who.pw_uid)
s.connect(sys.argv[2])
try:
    s.sendall(sys.argv[3].encode() + b"\n")
    answer = s.makefile("rb")
    line = answer.readline()
    print(line.decode(), end="")
    # The log and the image that follow, whole: as many bytes as the line says.
    if line:
        import json
        said = json.loads(line)
        left = said.get("log", 0) + said.get("image", 0)
        while left:
            part = answer.read(min(left, 1 << 20))
            if not part:
                sys.exit("the answer was cut off")
            left -= len(part)
except (BrokenPipeError, ConnectionResetError):
    pass
END
}
# The unit has stopped, its clean-up too.
idle() {
    for _ in $(seq 60); do
        case $(systemctl show -p ActiveState --value porthmos-build) in inactive | failed) return ;; esac
        sleep 1
    done
    fail "still running"
}
commit=0123456789abcdef0123456789abcdef01234567
# `request <git> <commit> <folder> [name]`
request() {
    echo "{\"operation\":\"build\",\"project\":\"check\",\"environment\":\"dev\",\"name\":\"${4:-web}\",\"build\":{\"git\":\"$1\",\"commit\":\"$2\",\"folder\":\"$3\"}}"
}
# `refused <answer> <code>`
refused() { [ "$(jq -r .error <<<"$1")" = "$2" ] || fail "not $2: $1"; }
# The service checks the caller itself: with the socket opened up, another user still gets nothing.
chmod 666 "$sock"
[ -z "$(ask nobody "$(request https://git.example.com/repo.git $commit web)")" ] || fail "answered nobody"
chmod 600 "$sock"
idle
for line in "$(request https://git.example.com/repo.git $commit web | sed 's/}$/,"privileged":true}/')" \
    'GET /containers/json HTTP/1.0'; do
    refused "$(ask root "$line")" build.bad_request
    idle
done
for source in /var/lib/porthmos-node https://127.0.0.1/repo.git "https://$private/repo.git" ssh://git@github.com/a/b.git; do
    refused "$(ask root "$(request "$source" $commit web)")" build.source_refused
    idle
done
refused "$(ask root "$(request https://git.example.com/repo.git main web)")" build.source_refused
idle

# Started with no one connected, as the package's install does, it ends: the unit's time is a build's alone.
systemctl start porthmos-build.service
sleep 15
[ "$(systemctl show -p ActiveState --value porthmos-build)" = inactive ] || fail "waits for a caller"

echo "== a Git server on a stand-in public address, and servers on addresses a build may not reach"
ip link add pmbuild type dummy
for address in $private $link; do ip addr add "$address/32" dev pmbuild; done
ip link set pmbuild up
ip netns add pmpublic
ip link add pmlink type veth peer name pmpeer netns pmpublic
ip addr add "$own/30" dev pmlink
ip link set pmlink up
ip -n pmpublic addr add "$public/30" dev pmpeer
ip -n pmpublic link set pmpeer up
ip -n pmpublic link set lo up
echo "$public git.example.com" >>/etc/hosts
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=build-check \
    -addext subjectAltName=DNS:git.example.com -keyout "$tmp/tls.key" -out "$tmp/tls.crt" 2>/dev/null
cp "$tmp/tls.crt" /usr/local/share/ca-certificates/build-check.crt
update-ca-certificates >/dev/null
work=$tmp/work
git=(git -C "$work" -c user.name=check -c user.email=check@localhost)
git init -q -b main "$work"
# `case_ <folder> <steps>`
case_() {
    mkdir "$work/$1"
    # Its own value, so that what an earlier run cached does not serve this one.
    printf 'FROM %s\nENV RUN=%s\n%b' "$base" "$RANDOM$RANDOM" "$2" >"$work/$1/Dockerfile"
}
get='wget -T 5 -q -O-'
case_ web "RUN $get http://$public:8080/ | grep -q reached\nRUN ! $get http://$private:8080/\nRUN ! $get http://$link:8080/\n\
RUN ! $get http://10.0.2.2:8080/\nRUN ! $get http://$own:8080/\nRUN ! $get http://10.0.2.3:8080/\nRUN $get http://example.com/ >/dev/null\nRUN date +%s%N >/stamp\n"
case_ memory 'RUN awk '\''BEGIN { s = "x"; while (1) s = s s }'\''\n'
case_ time 'RUN sleep 600\n'
case_ disk 'RUN dd if=/dev/zero of=/big bs=1M count=1500 && sleep 600\n'
case_ files 'RUN mkdir /many && cd /many && seq 300000 | xargs touch && sleep 600\n'
# What one build leaves in a cache mount, for another to find.
case_ plant 'RUN --mount=type=cache,id=mark,target=/c touch /c/mark\n'
case_ probe 'RUN --mount=type=cache,id=mark,target=/c test ! -e /c/mark\n'
case_ big 'RUN dd if=/dev/zero of=/big bs=1M count=600\n'
# A frontend that cannot be had: it is not the Dockerfile's to name.
case_ syntax 'RUN true\n'
sed -i '1i # syntax=git.example.com/frontend:1' "$work/syntax/Dockerfile"
# The sample app: a server that answers with what was built.
case_ app 'RUN mkdir /www && echo built-here >/www/index.html\nCMD ["httpd", "-f", "-p", "80", "-h", "/www"]\n'
"${git[@]}" add -A
"${git[@]}" commit -qm check
commit=$("${git[@]}" rev-parse HEAD)
git clone -q --bare "$work" "$tmp/repo.git"
cat >"$tmp/serve.py" <<'END'
import http.server, os, ssl, subprocess, sys, threading

class Git(http.server.BaseHTTPRequestHandler):
    """git-http-backend, which a shallow fetch needs."""
    def answer(self):
        path, _, query = self.path.partition("?")
        env = dict(os.environ, GIT_PROJECT_ROOT=sys.argv[1], GIT_HTTP_EXPORT_ALL="1", PATH_INFO=path,
                   QUERY_STRING=query, REQUEST_METHOD=self.command, REMOTE_ADDR=self.client_address[0],
                   CONTENT_TYPE=self.headers.get("Content-Type", ""), GIT_PROTOCOL=self.headers.get("Git-Protocol", ""),
                   CONTENT_LENGTH=self.headers.get("Content-Length", "0"),
                   HTTP_CONTENT_ENCODING=self.headers.get("Content-Encoding", ""))
        body = self.rfile.read(int(env["CONTENT_LENGTH"]))
        out = subprocess.run(["git", "-c", "safe.directory=*", "http-backend"], input=body, env=env,
                             capture_output=True).stdout
        head, _, data = out.partition(b"\r\n\r\n")
        fields = dict(line.split(": ", 1) for line in head.decode().split("\r\n"))
        self.send_response(int(fields.pop("Status", "200").split()[0]))
        for name, value in fields.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = answer

class Plain(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"reached\n")

if len(sys.argv) > 1:
    git = http.server.ThreadingHTTPServer((sys.argv[2], 443), Git)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(sys.argv[3], sys.argv[4])
    git.socket = tls.wrap_socket(git.socket, server_side=True)
    threading.Thread(target=git.serve_forever).start()
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Plain).serve_forever()
END
ip netns exec pmpublic python3 -I "$tmp/serve.py" "$tmp" "$public" "$tmp/tls.crt" "$tmp/tls.key" 2>"$tmp/serve.log" &
server_pids+=($!)
python3 -I "$tmp/serve.py" 2>"$tmp/own.log" &
server_pids+=($!)
# Every address answers the server itself, so what a build cannot reach is the sandbox's doing.
for address in $public $own $private $link 127.0.0.1; do
    for _ in $(seq 50); do curl -fsS -m 2 "http://$address:8080/" >/dev/null 2>&1 && break; sleep 0.2; done
    curl -fsS -m 2 "http://$address:8080/" >/dev/null || fail "no server at $address"
done

# `build <folder> [name]`: the answer's first line.
build() { ask root "$(request https://git.example.com/repo.git "$commit" "$1" "${2:-web}")"; }

echo "== a build runs, reaching public addresses and no others"
first=$(build web)
jq -e '.image > 0 and .log > 0 and (has("error") | not)' <<<"$first" >/dev/null || fail "$first"
[ ! -e "$state/image.tar" ] || fail "the image was kept"
grep -A1 ' RUN ' "$state/build.log" | grep -q CACHED && fail "cached at first"
idle

echo "== and a second build of it uses the cache"
second=$(build web)
jq -e '.image > 0' <<<"$second" >/dev/null || fail "$second"
[ "$(grep -c CACHED "$state/build.log")" -ge 8 ] || fail "not from the cache"
idle

# `limits <setting>...`
limits() {
    mkdir -p "$dropin"
    printf '[Service]\n' >"$dropin/check.conf"
    printf '%s\n' "$@" >>"$dropin/check.conf"
    systemctl daemon-reload
}
# `built <folder> <name>`
built() {
    answer=$(build "$1" "$2")
    jq -e '.image > 0' <<<"$answer" >/dev/null || fail "$1 as $2: $answer"
    idle
}

echo "== another name has none of that cache"
built web api
grep -A1 ' RUN ' "$state/build.log" | grep -q CACHED && fail "another name's layers"
built plant web
answer=$(build probe web)
refused "$answer" build.failed
idle
built probe api

echo "== a Dockerfile does not choose what reads it"
built syntax web

echo "== with the folder more than half full, the longest unused name's cache goes first"
built big big
built web web
limits Environment=PORTHMOS_BUILD_DISK_MB=1000
# `api` was used before `big`, and `web` after it: `api` and `big` go, `web` is not needed.
built web new
[ "$(ls "$state/roots" | paste -sd' ')" = "check.dev.new check.dev.web" ] || fail "kept: $(ls "$state/roots")"
rm -rf "$dropin"
systemctl daemon-reload
# Nothing of the build user is left, and its Docker with it.
nothing_left() { ! pgrep -u porthmos-build >/dev/null || fail "left running: $(ps -u porthmos-build -o pid,args)"; }

echo "== while it runs, the unit is shut in"
limits Environment=PORTHMOS_BUILD_SECONDS=60
build time >"$tmp/answer" &
asked=$!
for _ in $(seq 60); do pgrep -f 'sleep 600' >/dev/null && break; sleep 1; done
step=$(pgrep -f 'sleep 600' | head -n 1) || fail "the step never ran"
pid=$(systemctl show -p MainPID --value porthmos-build)
[ "$(ps -o user= -p "$pid")" = porthmos+ ] || [ "$(stat -c %U "/proc/$pid")" = porthmos-build ] || fail "runs as another user"
[ "$(stat -c %u "/proc/$step")" != 0 ] || fail "a step is root on the server"
grep -q '/porthmos-build.service' "/proc/$step/cgroup" || fail "a step is outside the unit"
cgroup=/sys/fs/cgroup$(systemctl show -p ControlGroup --value porthmos-build)
[ "$(cat "$cgroup/memory.max") $(cat "$cgroup/memory.swap.max")" = "2147483648 0" ] || fail "no memory limit"
[ -d /var/lib/porthmos-node-key ] || fail "nothing to hide"
for hidden in /var/lib/porthmos-node /var/lib/porthmos-node-key /var/lib/porthmos-deploy; do
    [ -d "$hidden" ] || continue
    [ "$(nsenter -t "$pid" -m -- stat -c %a "$hidden")" = 0 ] || fail "$hidden is not hidden"
done

echo "== a second request waits for the first"
ask root "$(request https://git.example.com/repo.git "$commit" web a.b)" >"$tmp/queued" &
queued=$!
sleep 3
[ ! -s "$tmp/queued" ] || fail "answered during a build: $(cat "$tmp/queued")"

echo "== past its time, the whole unit is stopped"
wait "$asked"
refused "$(cat "$tmp/answer")" build.time_limit
wait "$queued"
refused "$(cat "$tmp/queued")" build.name_invalid
idle
nothing_left

echo "== and systemd stops the unit even if the service does not keep the time"
limits RuntimeMaxSec=20 Environment=PORTHMOS_BUILD_SECONDS=600
[ -z "$(build time)" ] || fail "answered past RuntimeMaxSec"
idle
nothing_left
systemctl reset-failed porthmos-build

echo "== a step past the memory limit is killed"
limits MemoryMax=512M Environment=PORTHMOS_BUILD_SECONDS=300
answer=$(build memory)
refused "$answer" build.memory_limit
idle
nothing_left

echo "== a build that fills its folder is stopped, and the folder is emptied"
limits Environment=PORTHMOS_BUILD_DISK_MB=1000
answer=$(build disk)
refused "$answer" build.disk_limit
idle
nothing_left
[ "$(du -skx "$state" | cut -f1)" -lt 1024000 ] || fail "still $(du -sh "$state")"

echo "== as is one with more files than the size has room for"
limits Environment=PORTHMOS_BUILD_DISK_MB=1000 Environment=PORTHMOS_BUILD_SECONDS=300
answer=$(build files)
refused "$answer" build.disk_limit
idle
nothing_left
[ "$(du --inodes -sx "$state" | cut -f1)" -lt 256000 ] || fail "still $(du --inodes -sx "$state")"

echo "== a limit the service cannot read is answered, and the socket stays"
limits Environment=PORTHMOS_BUILD_SECONDS=30m
for _ in 1 2 3; do
    answer=$(build web)
    refused "$answer" build.unavailable
    idle
done
[ "$(systemctl is-active porthmos-build.socket)" = active ] || fail "the socket is down"
systemctl reset-failed porthmos-build

echo "== with its own limits again, it builds"
rm -rf "$dropin"
systemctl daemon-reload
built web web
grep -q '"build.source_refused"' "$state/audit.jsonl" || fail "not audited"
grep -q '"build.caller_refused"' "$state/audit.jsonl" || fail "not audited"

echo "== an app of a manifest repository is built from its Dockerfile, once approved, and answers"
await() {
    local left=$1
    shift
    until "$@" >/dev/null 2>&1; do
        sleep 1
        left=$((left - 1))
        [ "$left" -gt 0 ] || { node control "$db" status >&2; journalctl -u porthmos-node -u porthmos-deploy --no-pager | tail -n 40 >&2; fail "never: $*"; }
    done
}
said() { node control "$db" status | jq -e ".reconcile.built | $1"; }
useradd --create-home --password '*' --shell /bin/sh $user
chmod 755 "$tmp"
for key in host deploy; do ssh-keygen -q -t ed25519 -N '' -C '' -f "$tmp/$key"; done
cp "$tmp/deploy.pub" "$tmp/authorized_keys"
chmod 644 "$tmp/authorized_keys"
cat >"$tmp/sshd_config" <<END
ListenAddress 127.0.0.1:2226
HostKey $tmp/host
AuthorizedKeysFile $tmp/authorized_keys
PasswordAuthentication no
PerSourcePenalties no
StrictModes no
PidFile $tmp/sshd.pid
END
mkdir -p /run/sshd
/usr/sbin/sshd -D -f "$tmp/sshd_config" -E "$tmp/sshd.log" &
server_pids+=($!)
as() { runuser -u $user -- env HOME=/home/$user "$@"; }
manifest=(git -C /home/$user/work -c user.name=check -c user.email=check@localhost)
as git init -q --bare -b main /home/$user/built.git
as git init -q -b main /home/$user/work
push() {
    as mkdir -p "$(dirname "/home/$user/work/$1")"
    printf '%b' "$2" | as tee "/home/$user/work/$1" >/dev/null
    as "${manifest[@]}" add -A
    as "${manifest[@]}" commit -qm change
    as "${manifest[@]}" push -qf /home/$user/built.git HEAD:main
}
# `app <greeting>`
app() {
    push env/dev.toml "[apps.web]\nbuild = { git = \"https://git.example.com/repo.git\", commit = \"$commit\", folder = \"app\" }\nhosts = [\"web1\"]\nports = [\"9405:80\"]\n[apps.web.env]\nGREETING = \"$1\"\n"
}
approve() {
    await 60 said ".pending.commit == \"$(as "${manifest[@]}" rev-parse HEAD)\""
    echo yes | porthmos-node approve "$(node control "$db" status | jq -er .reconcile.built.pending.id)" >/dev/null
}
push project.toml 'format = 1\nname = "built"\nhosts = ["web1"]\n\n[environments.dev]\n'
app one
for _ in $(seq 50); do grep -q . <<<"$(ssh-keyscan -p 2226 127.0.0.1 2>/dev/null)" && break; sleep 0.2; done
node secret set "$db" secret://node/repo/built <"$tmp/deploy" >/dev/null
jq -n --arg url "ssh://$user@127.0.0.1:2226/home/$user/built.git" --arg host "$(cut -d' ' -f1,2 "$tmp/host.pub")" \
    '{url: $url, branch: "main", host_key: $host, key: "secret://node/repo/built",
      environment: "dev", host: "web1", every: 5}' | node control "$db" set repo built >/dev/null
builds() { grep -c '"build.request"' "$state/audit.jsonl"; }
before=$(builds)
await 60 said ".pending.apps_added.web.image == \"build https://git.example.com/repo.git commit $commit folder app\""
sleep 8
[ "$(builds)" = "$before" ] || fail "built without approval"
approve
await 600 said '.approved.apps.web.state == "applied"'
answers() { [ "$(curl -fsS -m 5 http://127.0.0.1:9405/)" = built-here ]; }
await 30 answers
named=$(docker inspect -f '{{.Config.Image}}' $web)
[[ $named == porthmos.invalid/built/dev/web:$commit-* ]] || fail "runs $named"
# Taken whole first: `grep -q` would close the pipe on the Node.
grep -q 'www/index.html' <<<"$(node control "$db" build-log built web)" || fail "no log"
[ "$(stat -c '%a %U' /var/lib/porthmos-node/builds/built.dev.web/*.log)" = "600 porthmos" ] || fail "the log's mode"
grep -q '"operation":"build"' /var/lib/porthmos-deploy/audit.jsonl || fail "the build is not audited"
[ ! -e /var/lib/porthmos-deploy/load ] || fail "the blobs were kept"

echo "== a changed variable replaces it without another build"
before=$(builds)
app two
approve
await 120 said '.approved.apps.web.state == "applied" and .approved.commit == .commit'
grep -qx GREETING=two <<<"$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' $web)" || fail "not replaced"
[ "$(builds)" = "$before" ] || fail "built again"

echo "== an archive that names itself as another image gets no such name"
docker image inspect "$base" >/dev/null 2>&1 || docker pull -q "$base" >/dev/null
held=$(docker image inspect -f '{{.Id}}' "$base")
docker save "$named" -o "$tmp/saved.tar"
# `hostile <what>`: the saved image, claiming the base image's name, with a link added for `link`.
hostile() {
    python3 -I - "$tmp/saved.tar" "$tmp/hostile.tar" "$base" "$1" <<'END'
import io, json, sys, tarfile
source, target, name, what = sys.argv[1:]
with tarfile.open(source) as old, tarfile.open(target, "w", format=tarfile.USTAR_FORMAT) as new:
    for entry in old.getmembers():
        data = old.extractfile(entry).read() if entry.isfile() else None
        if entry.name == "manifest.json":
            said = json.loads(data)
            said[0]["RepoTags"] = [name]
            data = json.dumps(said).encode()
        if entry.name == "index.json":
            said = json.loads(data)
            for one in said["manifests"]:
                one["annotations"] = {"io.containerd.image.name": name, "org.opencontainers.image.ref.name": name}
            data = json.dumps(said).encode()
        if data is not None:
            entry.size = len(data)
        new.addfile(entry, io.BytesIO(data) if data is not None else None)
    if what == "link":
        link = tarfile.TarInfo("blobs/sha256/" + "0" * 64)
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
        new.addfile(link)
END
}
# `stand_in`: takes porthmos-build's socket for one build and answers it with hostile.tar, as a build that broke
# out could. Only root can do this.
systemctl stop porthmos-build.socket
stand_in() {
    rm -f "$sock"
    python3 -I - "$tmp/hostile.tar" "$sock" <<'END' &
import socket, sys
data = open(sys.argv[1], "rb").read()
s = socket.socket(socket.AF_UNIX)
s.bind(sys.argv[2])
s.listen()
c = s.accept()[0]
c.makefile("rb").readline()
try:
    c.sendall(b'{"image":%d}\n' % len(data) + data)
except (BrokenPipeError, ConnectionResetError):
    pass
END
    server_pids+=($!)
    await 10 test -S "$sock"
}
# `ask_deploy <operation> <commit>`: as the Node's user, for the approved app.
ask_deploy() {
    sock=/run/porthmos-deploy.sock ask porthmos "{\"operation\":\"$1\",\"project\":\"built\",\"environment\":\"dev\",\"name\":\"web\",\"build\":{\"git\":\"https://git.example.com/repo.git\",\"commit\":\"$2\",\"folder\":\"app\"}}"
}
# The Node cannot hand an image over, nor have another source built than the approved one.
[ "$(ask_deploy load "$commit")" = '{"error":"deploy.bad_request"}' ] || fail "the Node loaded an image"
answer=$(ask_deploy build "$(printf 'f%.0s' {1..40})")
[ "$answer" = '{"error":"approval.not_approved"}' ] || fail "another commit: $answer"
hostile link
stand_in
answer=$(ask_deploy build "$commit")
[ "$answer" = '{"error":"deploy.archive_refused"}' ] || fail "a link: $answer"
hostile name
stand_in
answer=$(ask_deploy build "$commit")
[ "$answer" = '{}' ] || fail "load: $answer"
[ "$(docker image inspect -f '{{.Id}}' "$base")" = "$held" ] || fail "$base was replaced"
rm -f "$sock"
systemctl start porthmos-build.socket

echo "== gone from the manifest, the app and its image go"
push env/dev.toml ''
approve
gone() { ! docker inspect $web && ! grep -q '^porthmos.invalid/' <<<"$(docker image ls --format '{{.Repository}}')"; }
await 120 gone
echo "all build checks passed"
