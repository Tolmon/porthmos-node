#!/bin/bash
# The repo module under real systemd, reading a private repository through a real sshd: what validates is checked
# out, everything else fails with its code and leaves the last checkout, and no byte of a deploy key is left in a
# log, the audit log, the database, an event or a file. Adds a user and an sshd of its own: only for a throwaway
# machine with the Node installed (see vm-check.sh).
#   sudo scripts/repo-check.sh, from a member of the porthmos group
set -euo pipefail

here=$(dirname "$(readlink -f "$0")")
unit=porthmos-module-repo
db=/var/lib/porthmos-node/node.db
state=/var/lib/porthmos-modules/repo
memory=/run/porthmos-module-repo
port=2223
tmp=$(mktemp -d)
user=pm-git
sshd_pid=
fail() {
    echo "FAILED: $*" >&2
    journalctl -u "$unit" -u porthmos-node --no-pager | tail -n 40 >&2
    cat "$tmp/sshd.log" >&2 || true
    exit 1
}
cleanup() {
    [ -z "$sshd_pid" ] || kill "$sshd_pid" || true
    pkill -KILL -u $user || true
    sleep 1
    userdel -r $user 2>/dev/null || true
    userdel $user-late 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT
node() { runuser -u porthmos -- porthmos-node "$@"; }
events() { runuser -u "$SUDO_USER" -- python3 "$here/notify-check.py" events; }
await() {
    local left=$(($1 * 5))
    shift
    until "$@" >/dev/null 2>&1; do
        sleep 0.2
        left=$((left - 1))
        [ "$left" -gt 0 ] || fail "never: $*"
    done
}

echo "== a server with a private repository"
useradd --create-home --password '*' --shell /bin/sh $user
chmod 755 "$tmp"
for key in host deploy stranger other; do ssh-keygen -q -t ed25519 -N '' -C '' -f "$tmp/$key"; done
ssh-keygen -q -t rsa -b 4096 -N '' -C '' -f "$tmp/rsahost"
ssh-keygen -q -t rsa -b 4096 -N '' -C '' -f "$tmp/rsadeploy"
cat "$tmp/deploy.pub" "$tmp/rsadeploy.pub" >"$tmp/authorized_keys"
chmod 644 "$tmp/authorized_keys"
cat >"$tmp/sshd_config" <<END
ListenAddress 127.0.0.1:$port
HostKey $tmp/host
HostKey $tmp/rsahost
AuthorizedKeysFile $tmp/authorized_keys
PasswordAuthentication no
# The failures below are on purpose, and must not get this address shut out.
PerSourcePenalties no
StrictModes no
PidFile $tmp/sshd.pid
END
mkdir -p /run/sshd
/usr/sbin/sshd -D -f "$tmp/sshd_config" -E "$tmp/sshd.log" &
sshd_pid=$!
as() { runuser -u $user -- env HOME=/home/$user "$@"; }
git=(git -C /home/$user/work -c user.name=check -c user.email=check@localhost)
as git init -q --bare -b main /home/$user/shop.git
as git init -q -b main /home/$user/work
# `commit <file> <text>`, then pushed.
commit() {
    as mkdir -p "$(dirname "/home/$user/work/$1")"
    printf '%b' "$2" | as tee "/home/$user/work/$1" >/dev/null
    push
}
push() {
    as "${git[@]}" add -A
    as "${git[@]}" commit -qm change
    as "${git[@]}" push -qf /home/$user/shop.git HEAD:main
}
project='format = 1\nname = "shop"\nhosts = ["web1"]\n\n[environments.dev]\n'
commit project.toml "$project"
commit env/dev.toml '[blueprints.docker-host]\nhosts = ["web1"]\nsource = "builtin:docker-host"\nversion = 1\n'
as dd if=/dev/urandom of=/home/$user/work/noise bs=1M count=8 status=none
as truncate -s 300M /home/$user/work/zeroes
push
for _ in $(seq 50); do grep -q . <<<"$(ssh-keyscan -p $port 127.0.0.1 2>/dev/null)" && break; sleep 0.2; done

secret() { node secret set "$db" secret://node/repo/shop <"$tmp/$1" >/dev/null; }
host=$(cut -d' ' -f1,2 "$tmp/host.pub")
url=ssh://$user@127.0.0.1:$port/home/$user/shop.git
check=0
# `entry [url] [branch] [host key]`: records the repository with a new `check`, so it is fetched.
entry() {
    check=$((check + 1))
    jq -n --arg url "${1:-$url}" --arg branch "${2:-main}" --arg host "${3:-$host}" --argjson check $check \
        '{url: $url, branch: $branch, host_key: $host, key: "secret://node/repo/shop", check: $check}' |
        node control "$db" set repo shop >/dev/null
}
said() { journalctl -u "$unit" --no-pager -o cat | grep -c "repo shop: $1" || true; }
more() { [ "$(said "$1")" -gt "$2" ]; }
# `outcome <seconds> <code or "read commit">`, then the command that changes something.
outcome() {
    local before seconds=$1 what=$2
    shift 2
    before=$(said "$what")
    "$@"
    await "$seconds" more "$what" "$before"
    echo "$what"
}

echo "== an entry that could reach for another's secret is refused"
for bad in '{"url":"ssh://a@b/c","branch":"main","host_key":"ssh-ed25519 AAAA","key":"secret://shop/prod/db"}' \
    '{"url":"file:///etc","branch":"main","host_key":"ssh-ed25519 AAAA","key":"secret://node/repo/shop"}'; do
    if echo "$bad" | node control "$db" set repo shop 2>/dev/null; then fail "accepted $bad"; fi
done

echo "== read, with an ed25519 deploy key"
outcome 60 repo.no_key entry
outcome 60 "read commit" secret deploy
grep -qx "repo.read shop" <<<"$(events)" || fail "no event"
grep -q '"shop"' "$state/checkout/shop/project.toml" || fail "no checkout"
grep -q docker-host "$state/checkout/shop/env/dev.toml" || fail "no environment"
[ "$(find "$state/checkout" -type f | wc -l)" = 2 ] || fail "more than the manifest was written"
[ "$(stat -c '%a %U' "$memory")" = "700 $unit" ] || fail "$memory: $(stat -c '%a %U' "$memory")"
[ -z "$(ls -A "$memory")" ] || fail "left in memory: $(ls "$memory")"
pid=$(systemctl show -p MainPID --value "$unit")

echo "== useradd replaces the user names: the module starts again and reads on"
useradd --no-create-home $user-late
outcome 60 "read commit" entry
[ "$(systemctl show -p MainPID --value $unit)" != "$pid" ] || fail "the module did not start again"
pid=$(systemctl show -p MainPID --value "$unit")

echo "== a new commit is read when check is raised"
commit project.toml "$project"'[environments.prod]\n'
outcome 60 "read commit" entry
grep -q environments.prod "$state/checkout/shop/project.toml" || fail "the checkout is old"
good=$(sha256sum "$state/checkout/shop/project.toml")

echo "== every failure has its code and leaves the last checkout"
outcome 30 repo.host_key entry "$url" main "$(cut -d' ' -f1,2 "$tmp/other.pub")"
outcome 30 repo.no_branch entry "$url" nowhere
outcome 30 repo.unreachable entry ssh://$user@127.0.0.1:1/x
outcome 30 repo.unreachable entry "ssh://$user@169.254.169.254/x"
entry
await 30 more "read commit" 3
outcome 30 repo.auth secret stranger
printf 'not a key\n' >"$tmp/garbage"
outcome 30 repo.auth secret garbage
secret deploy
await 30 more "read commit" 4
commit project.toml 'format = 1\nname = "shop"\nnonsense = 1\n'
outcome 30 repo.invalid entry
commit project.toml 'format = 1\nname = "node"\n'
outcome 30 repo.invalid entry
commit project.toml "${project/shop/blog}"
outcome 30 repo.other_project entry
as ln -sf /etc/passwd /home/$user/work/project.toml
push
outcome 30 repo.unsafe_file entry
as rm /home/$user/work/project.toml
commit project.toml "$project"
as dd if=/dev/urandom of=/home/$user/work/noise bs=1M count=48 status=none
push
outcome 90 repo.too_large entry
[ "$(sha256sum "$state/checkout/shop/project.toml")" = "$good" ] || fail "a failure changed the checkout"
[ ! -e "$state/fetch" ] && [ ! -e "$state/staging" ] || fail "a failed fetch was left behind"
[ -z "$(ls -A "$memory")" ] || fail "left in memory"
grep -qx "repo.failed shop" <<<"$(events)" || fail "no event"

echo "== an RSA host key and deploy key"
as rm /home/$user/work/noise
push
# History does not count: the fetch is shallow. One change at a time, so that each is one fetch.
outcome 60 "read commit" entry "$url" main "$(cut -d' ' -f1,2 "$tmp/rsahost.pub")"
outcome 60 "read commit" secret rsadeploy
empty() { [ -z "$(ls -A "$memory")" ]; }
await 30 empty

[ "$(systemctl show -p MainPID --value "$unit")" = "$pid" ] || fail "the module did not live through it"
if grep -q porthmos-module <<<"$(ss -Hltunp)"; then fail "a module listens"; fi
[ "$(systemctl show -p LimitCORE --value "$unit")" = 0 ] || fail "core dumps"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$pid/status" || fail "no seccomp"
if grep -m3 type=1326 <<<"$(journalctl -k --no-pager)"; then fail "seccomp killed something"; fi

echo "== a manifest too big to parse ends the module twice, and is then given up"
python3 -c 'print("format = 1\nname = \"shop\""); [print("a%d%s=1" % (i, ".b" * 75)) for i in range(5500)]' |
    as tee /home/$user/work/project.toml >/dev/null
push
outcome 240 repo.interrupted entry
commit project.toml "$project"
outcome 90 "read commit" entry

echo "== no byte of a key in the journal, the audit log, the database, the events or any file"
journalctl --no-pager >"$tmp/journal"
events >"$tmp/events"
node control "$db" status >"$tmp/status"
cp "$tmp/sshd.log" "$tmp/sshd.copy"
# The first two lines of a key are its format and public half; the rest hold the private one.
for key in deploy stranger rsadeploy; do sed '1,3d;$d' "$tmp/$key"; done >"$tmp/needles"
[ -s "$tmp/needles" ] || fail "nothing to look for"
if grep -raFf "$tmp/needles" "$tmp/journal" "$tmp/events" "$tmp/status" "$tmp/sshd.copy" /var/lib/porthmos-node \
    "$state" "$memory" /var/lib/porthmos-modules; then
    fail "a key was written down"
fi
grep -q 'porthmos-module-repo' /var/lib/porthmos-node/audit.jsonl || fail "the reads are not audited"
# Read to the end: `grep -m1` would break the pipe, which `pipefail` takes for a failure.
grep node.secret_read /var/lib/porthmos-node/audit.jsonl | grep repo | sed -n 1p
systemctl show -p User -p MemoryPeak "$unit"

echo "== an entry taken away takes its checkout"
node control "$db" remove repo shop >/dev/null
gone() { [ ! -e "$state/checkout/shop" ]; }
await 15 gone
echo "all repo checks passed"
