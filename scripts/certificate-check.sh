#!/bin/bash
# Certificates under real Caddy, systemd and journald: a route's certificate is issued over ACME and renewed, and
# a renewal that fails is an event with its cause. The authority is a Pebble on this machine: no public one is
# ever asked. It installs Caddy and changes its configuration and /etc/hosts: only for a throwaway machine with
# the Node and Docker installed (see vm-check.sh).
#   sudo scripts/certificate-check.sh, from a member of the porthmos group
set -euo pipefail

unit=porthmos-module-logs
db=/var/lib/porthmos-node/node.db
host=shop.example.test
pebble=ghcr.io/letsencrypt/pebble:2.8.0@sha256:d9080f68f6cb6af8d82134ab26de0aaaf312ac9cba42aecc6d3aede6cb63007b
tmp=$(mktemp -d)
chmod 755 "$tmp"
fail() {
    echo "FAILED: $*" >&2
    journalctl -u caddy -u "$unit" -u porthmos-module-proxy -u porthmos-node --no-pager | tail -n 40 >&2
    docker logs pebble 2>&1 | tail -n 20 >&2 || true
    exit 1
}
node() { runuser -u porthmos -- porthmos-node "$@"; }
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

echo "== Caddy, set up as porthmos-common's caddy blueprint does"
DEBIAN_FRONTEND=noninteractive apt-get install -yq caddy openssl >/dev/null
getent group porthmos-caddy >/dev/null || groupadd --system porthmos-caddy
usermod -aG porthmos-caddy caddy
printf '%s\n' 'd /run/porthmos-caddy 2750 caddy porthmos-caddy' 'd /var/lib/porthmos-caddy 2770 root porthmos-caddy' \
    >/etc/tmpfiles.d/porthmos-caddy.conf
systemd-tmpfiles --create /etc/tmpfiles.d/porthmos-caddy.conf
install -d /etc/systemd/system/caddy.service.d
printf '%s\n' '[Service]' 'UMask=0007' >/etc/systemd/system/caddy.service.d/porthmos.conf
install -o root -g porthmos-caddy -m 640 /dev/null /var/lib/porthmos-caddy/routes.caddy
# Caddy does not import an empty file.
echo '# Written by the Porthmos Node.' >/var/lib/porthmos-caddy/routes.caddy

echo "== an authority of our own, whose certificates last 90 seconds"
docker create --name pebble-files "$pebble" >/dev/null
docker cp pebble-files:/test/certs/pebble.minica.pem /etc/caddy/pebble.pem
docker rm pebble-files >/dev/null
chmod 644 /etc/caddy/pebble.pem
cat >"$tmp/pebble.json" <<'END'
{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "test/certs/localhost/cert.pem", "privateKey": "test/certs/localhost/key.pem",
  "httpPort": 80, "tlsPort": 443, "profiles": {"default": {"description": "short", "validityPeriod": 90}}}}
END
chmod 644 "$tmp/pebble.json"
# The host's network and names, so that it finds Caddy.
echo "127.0.0.1 $host" >>/etc/hosts
docker run -d --name pebble --network host -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    -v "$tmp/pebble.json:/pebble.json:ro" "$pebble" -config /pebble.json >/dev/null
trap 'docker rm -f pebble >/dev/null 2>&1; systemctl stop caddy' EXIT
await 30 curl -fsS --cacert /etc/caddy/pebble.pem https://localhost:14000/dir

# The blueprint's, and what points it at the authority: which certificates are asked of, how often looked at.
cat >/etc/caddy/Caddyfile <<'END'
{
	admin unix//run/porthmos-caddy/admin.sock
	acme_ca https://localhost:14000/dir
	acme_ca_root /etc/caddy/pebble.pem
	renew_interval 5s
}
import /var/lib/porthmos-caddy/routes.caddy
END
systemctl daemon-reload
systemctl restart caddy || fail "Caddy did not start"

echo "== a route's certificate is issued"
# The serial number of what is served, if the authority signed it.
serial() {
    local seen
    seen=$(openssl s_client -connect 127.0.0.1:443 -servername "$host" </dev/null 2>/dev/null |
        openssl x509 -noout -issuer -serial)
    grep -q 'issuer=.*Pebble' <<<"$seen" && sed -n 's/^serial=//p' <<<"$seen"
}
echo "{\"routes\":{\"$host\":{\"app\":\"web\",\"port\":9400}}}" | node control "$db" set desired shop/test >/dev/null
await 90 serial
first=$(serial)

echo "== and renewed"
renewed() {
    local now
    now=$(serial) && [ "$now" != "$first" ]
}
await 120 renewed
grep -q '"certificate renewed successfully"' <<<"$(journalctl -u caddy --no-pager)" || fail "Caddy does not say it renewed"

echo "== a renewal that fails is an event, with its cause"
# The events of the logs module, as a client reads them.
events() {
    runuser -u "$SUDO_USER" -- python3 -c '
import getpass, json, socket
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect("/run/porthmos-node/node.sock")
subject = {"kind": "user", "id": getpass.getuser()}
for line in ({"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
             {"type": "events", "subject": subject}):
    s.sendall((json.dumps(line) + "\n").encode())
_, batch = (json.loads(line) for line in s.makefile("r"))
for event in batch["events"]:
    if event["kind"] == "certificate.failed":
        print(event["source"], event["about"])
'
}
[ -z "$(events)" ] || fail "an event before anything failed: $(events)"
docker stop pebble >/dev/null
failed() { grep -q . <<<"$(events)"; }
await 120 failed
events
[ "$(events | wc -l)" = 1 ] || fail "not once: $(events)"
grep -q "^logs $host: .*connection refused" <<<"$(events)" || fail "no cause: $(events)"

echo "== held to its unit, with nothing killed"
grep -q '^Seccomp:[[:space:]]*2' "/proc/$(systemctl show -p MainPID --value "$unit")/status" || fail "no seccomp"
grep -m3 type=1326 <<<"$(journalctl -k --no-pager)" && fail "seccomp killed something"

node control "$db" remove desired shop/test >/dev/null
echo "all certificate checks passed"
