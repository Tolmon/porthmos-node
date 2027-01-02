#!/bin/bash
# The package on a distribution's own kernel, in a throwaway VM booted from its official cloud image:
#   scripts/vm-check.sh <debian-13|ubuntu-26.04|ubuntu-24.04> <node.deb> <sandbox test binary> <probe binary> <discovery_probe binary>
# A container would only test the kernel of the machine running it. Needs KVM, qemu and genisoimage.
# ubuntu-24.04 is not supported: its kernel is too old, and the Node has to say so.
set -euo pipefail

distro=$1 deb=$2 sandbox_test=$3 probe=$4 discovery_probe=$5
case $distro in
    debian-13)
        base=https://cloud.debian.org/images/cloud/trixie/latest
        image=debian-13-genericcloud-amd64.qcow2 sums=SHA512SUMS expect=supported ;;
    ubuntu-26.04 | ubuntu-24.04)
        base=https://cloud-images.ubuntu.com/releases/${distro#ubuntu-}/release
        image=$distro-server-cloudimg-amd64.img sums=SHA256SUMS
        expect=supported
        [ "$distro" = ubuntu-26.04 ] || expect=refused ;;
    *) echo "unknown distribution: $distro" >&2; exit 2 ;;
esac

here=$(dirname "$(readlink -f "$0")")
tmp=$(mktemp -d)
qemu_pid=

cleanup() {
    status=$?
    [ "$status" = 0 ] || tail -n 50 "$tmp/console.log" >&2 || true
    [ -z "$qemu_pid" ] || kill "$qemu_pid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT

curl -fsSL --retry 3 -o "$tmp/$image" "$base/$image"
curl -fsSL --retry 3 -o "$tmp/$sums" "$base/$sums"
sum=${sums%SUMS}sum
(cd "$tmp" && "${sum,,}" --check --ignore-missing "$sums")
qemu-img resize -q "$tmp/$image" 8G

ssh-keygen -q -t ed25519 -N '' -f "$tmp/key"
cat >"$tmp/user-data" <<END
#cloud-config
users:
  - name: check
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys: ['$(cat "$tmp/key.pub")']
END
echo "instance-id: $distro" >"$tmp/meta-data"
genisoimage -quiet -output "$tmp/seed.iso" -volid cidata -joliet -rock "$tmp/user-data" "$tmp/meta-data"

port=${VM_SSH_PORT:-2200}

options=(-F none -i "$tmp/key" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o ConnectTimeout=5
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${options[@]}" -p "$port" check@127.0.0.1 "$@"; }
# `boot <disk>`: a VM from it, ready to log in to.
boot() {
    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -display none -serial "file:$tmp/console.log" \
        -drive "file=$1,if=virtio" -drive "file=$tmp/seed.iso,if=virtio,format=raw,readonly=on" \
        -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" &
    qemu_pid=$!
    for _ in $(seq 60); do
        guest true 2>/dev/null && break
        kill -0 "$qemu_pid"
        sleep 5
    done
    # 2 is "finished, with warnings"
    guest 'cloud-init status --wait' || [ $? = 2 ]
}

# The setup blueprints, on a system of their own: the checks below need one without Docker or Caddy.
if [ "$expect" = supported ]; then
    echo "== docker-host, caddy and node run on the server itself, with no SSH login open, and SSH stays open"
    qemu-img create -q -f qcow2 -b "$tmp/$image" -F qcow2 "$tmp/setup.qcow2"
    boot "$tmp/setup.qcow2"
    scp "${options[@]}" -P "$port" "$here/setup-check.sh" "$here"/../crates/blueprint/blueprints/{docker-host,caddy,node}.toml check@127.0.0.1:
    # As porthmos-blueprints.service runs them; copied out of /home, which that hides.
    guest 'sudo mkdir /opt/setup && sudo cp setup-check.sh ./*.toml /opt/setup &&
        sudo systemd-run -q -p NoNewPrivileges=yes -p ProtectHome=yes -p PrivateTmp=yes -p UMask=0022 bash /opt/setup/setup-check.sh'
    # The result comes over the serial console: a connection now would be an SSH login.
    for _ in $(seq 180); do
        grep -q 'setup-check: ' "$tmp/console.log" && break
        sleep 5
    done
    grep -q 'setup-check: passed' "$tmp/console.log" || { tail -n 150 "$tmp/console.log" >&2; exit 1; }
    # A new connection, through the firewall that is now on.
    guest 'sudo ufw status | grep -E "^22/tcp +ALLOW"'
    kill "$qemu_pid"
    wait "$qemu_pid" || true
fi

boot "$tmp/$image"
guest '. /etc/os-release; echo "$PRETTY_NAME, Linux $(uname -r)"'

cp "$deb" "$tmp/node.deb"
cp "$sandbox_test" "$tmp/sandbox-test"
cp "$probe" "$tmp/probe"
cp "$discovery_probe" "$tmp/discovery_probe"
scp "${options[@]}" -P "$port" "$tmp/node.deb" "$tmp/sandbox-test" "$tmp/probe" "$tmp/discovery_probe" \
    "$here/helper-check.sh" "$here/module-check.sh" "$here/sshd-check.sh" "$here/roles-check.sh" "$here/hello.py" \
    "$here/discovery-check.py" "$here/processes-check.py" "$here/metrics-check.py" "$here/notify-check.sh" "$here/notify-check.py" "$here/checks-check.sh" "$here/checks-check.py" "$here/repo-check.sh" "$here/scrape-check.sh" "$here/logs-check.sh" "$here/logs-search.py" "$here/certificate-check.sh" "$here/reconcile-check.sh" "$here/blueprint-check.sh" "$here/deploy-check.sh" "$here/build-check.sh" check@127.0.0.1:
guest 'sudo apt-get update -q && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./node.deb'
guest 'sleep 2'

if [ "$expect" = supported ]; then
    guest 'systemctl is-active porthmos-node && sudo ./sshd-check.sh'
    echo "== roles: what each may do, and what the log says"
    guest 'sudo ./roles-check.sh'
    # Each call is a new session, so it has the new group.
    guest 'sudo usermod -aG porthmos check'
    discovered() {
        guest "python3 discovery-check.py /run/porthmos-node/node.sock $*" ||
            { guest 'sudo journalctl -u porthmos-node -u porthmos-module-discovery -u porthmos-helper --no-pager | tail -n 40'; return 1; }
    }
    echo "== the discovery module reports the server, and that there is no Docker to ask"
    discovered
    echo "== an operator gets the processes of every user, without their secrets"
    guest 'sudo useradd --no-create-home --groups porthmos,porthmos-operator ps-check &&
        sudo -u ps-check python3 - /run/porthmos-node/node.sock <processes-check.py'
    echo "== and reading it gets nothing killed by seccomp"
    # Two readings more. 1326 is the kernel's audit record of a seccomp kill.
    guest 'sleep 12; ! sudo journalctl -k --no-pager | grep -m3 type=1326'
    echo "== a module shuts itself in"
    guest 'PROBE=$PWD/probe ./sandbox-test'
    echo "== and systemd holds it to its unit"
    guest 'sudo ./module-check.sh ./probe'
    echo "== the privileged helper, with a real Docker"
    guest 'sudo apt-get update -q && sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq docker.io'
    # Debian ships the client apart.
    guest 'command -v docker >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq docker-cli'
    guest 'sudo ./helper-check.sh ./discovery_probe'
    echo "== an image is built by porthmos-build, in a rootless Docker, shut in and within its limits"
    # Before Caddy is installed: the check serves a repository on port 443.
    guest 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq docker-buildx uidmap slirp4netns rootlesskit jq openssl nftables'
    guest 'sudo ./build-check.sh'
    echo "== the installed module reports the containers"
    discovered web idle
    guest 'systemctl show -p User -p MemoryPeak porthmos-module-discovery'
    echo "== the journal, a log file and containers are searched"
    guest 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq jq'
    guest 'sudo ./logs-check.sh'
    # Before the checks that install Caddy by hand.
    echo "== a commit's built-in blueprint installs Caddy once approved, and its routes are served"
    guest 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq jq'
    guest 'sudo ./blueprint-check.sh'
    echo "== a certificate is issued and renewed over ACME, and a failed renewal is an event"
    guest 'sudo ./certificate-check.sh'
    echo "== the metrics module records what discovery reads, and keeps it past a restart"
    recorded() {
        guest 'python3 metrics-check.py /run/porthmos-node/node.sock web idle' ||
            { guest 'sudo journalctl -u porthmos-node -u porthmos-module-metrics --no-pager | tail -n 40'; return 1; }
    }
    # A connection a second to `web`, which nothing listens in: a packet each way.
    traffic=$(guest "ip=\$(sudo docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' web) &&
        { nohup timeout 900 bash -c \"while :; do echo >/dev/tcp/\$ip/80; sleep 1; done\" >/dev/null 2>&1 & echo \$!; }")
    first=$(recorded)
    guest 'sudo systemctl restart porthmos-module-metrics'
    [ "$(recorded)" = "$first" ]
    guest "kill $traffic"
    [ "$(guest "sudo stat -c '%a %U' /var/lib/porthmos-modules/metrics")" = "700 porthmos-module-metrics" ]
    guest 'systemctl show -p User -p MemoryPeak porthmos-module-metrics'
    echo "== a day older than a week is kept by the hour, which the module's sandbox lets it write"
    old=$(($(date +%s) / 86400 - 10))
    kept=/var/lib/porthmos-modules/metrics/$old
    guest "echo '{\"at\":$((old * 86400000)),\"cpu_percent\":7}' | sudo -u porthmos-module-metrics tee $kept.jsonl >/dev/null"
    # It goes when the next minute is written.
    guest "for _ in \$(seq 90); do sudo test -e $kept.jsonl || break; sleep 2; done; sudo grep -q '\"cpu_percent\":7' $kept.hours.jsonl" ||
        { guest 'sudo journalctl -u porthmos-module-metrics --no-pager | tail -n 40'; exit 1; }
    echo "== Prometheus endpoints on loopback are read, and nothing else is reached"
    guest 'sudo ./scrape-check.sh'
    guest 'systemctl show -p User -p MemoryPeak porthmos-module-scrape'
    echo "== without Docker it says so, and recovers, on the same connection"
    pid=$(guest 'systemctl show -p MainPID --value porthmos-module-discovery')
    guest 'sudo systemctl stop docker.socket docker.service'
    discovered
    guest 'sudo systemctl start docker.socket docker.service'
    # `web` is not restarted with Docker, but is still listed.
    discovered web idle
    [ "$(guest 'systemctl show -p MainPID --value porthmos-module-discovery')" = "$pid" ]
    echo "== a lost helper ends the module, and the next one has a new connection"
    guest 'sudo systemctl restart porthmos-helper'
    discovered web idle
    [ "$(guest 'systemctl show -p MainPID --value porthmos-module-discovery')" != "$pid" ]
    guest 'sudo journalctl -u porthmos-module-discovery --no-pager | grep -m1 helper.disconnected'
    echo "== notifications reach ntfy, a webhook and email, and no secret is written down"
    guest 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -yq jq openssl'
    guest 'sudo ./notify-check.sh'
    echo "== HTTP, TCP, certificate, CPU, memory and disk checks run, group their failures and can be silenced"
    guest 'sudo ./checks-check.sh'
    echo "== a private manifest repository is read over SSH, and its deploy key is written nowhere"
    # The image's own sshd is what the repository is served by, on a port of its own.
    guest 'sudo ./repo-check.sh'
    echo "== a commit is planned, applied only once approved, and served by Caddy"
    guest 'sudo ./reconcile-check.sh'
    echo "== an app of the repository runs once approved, through porthmos-deploy, with a real Docker"
    guest 'sudo ./deploy-check.sh'
    echo "== a purge leaves no build state and no subordinate ids behind"
    guest 'sudo DEBIAN_FRONTEND=noninteractive apt-get purge -yq porthmos-node >/dev/null'
    guest '! sudo grep -q "^porthmos-build:" /etc/subuid /etc/subgid && ! sudo test -e /var/lib/porthmos-build && ! sudo test -e /var/lib/porthmos-approvals && ! sudo nft list table inet porthmos_build 2>/dev/null'
else
    echo "== an older kernel is refused, and told why"
    guest '! systemctl is-active porthmos-node'
    guest 'sudo journalctl -u porthmos-node --no-pager | grep -m1 "needs Linux 6.12"'
fi
