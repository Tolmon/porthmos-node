#!/bin/bash
# The package on a distribution's own kernel, in a throwaway VM booted from its official cloud image:
#   scripts/vm-check.sh <debian-13|ubuntu-26.04|ubuntu-24.04> <node.deb> <sandbox test binary>
# A container would only test the kernel of the machine running it. Needs KVM, qemu and genisoimage.
# ubuntu-24.04 is not supported: its kernel is too old, and the Node has to say so.
set -euo pipefail

distro=$1 deb=$2 sandbox_test=$3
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
qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 2048 -display none -serial "file:$tmp/console.log" \
    -drive "file=$tmp/$image,if=virtio" -drive "file=$tmp/seed.iso,if=virtio,format=raw,readonly=on" \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" &
qemu_pid=$!

options=(-F none -i "$tmp/key" -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o ConnectTimeout=5
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
guest() { ssh "${options[@]}" -p "$port" check@127.0.0.1 "$@"; }
for _ in $(seq 60); do
    guest true 2>/dev/null && break
    kill -0 "$qemu_pid"
    sleep 5
done
# 2 is "finished, with warnings"
guest 'cloud-init status --wait' || [ $? = 2 ]
guest '. /etc/os-release; echo "$PRETTY_NAME, Linux $(uname -r)"'

cp "$deb" "$tmp/node.deb"
cp "$sandbox_test" "$tmp/sandbox-test"
scp "${options[@]}" -P "$port" "$tmp/node.deb" "$tmp/sandbox-test" "$here/sshd-check.sh" "$here/hello.py" check@127.0.0.1:
guest 'sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ./node.deb'
guest 'sleep 2'

if [ "$expect" = supported ]; then
    guest 'systemctl is-active porthmos-node && sudo ./sshd-check.sh'
    echo "== a module starts confined"
    guest './sandbox-test'
    echo "== and under the service's own restrictions"
    # All but the network ones: the test listens on TCP to see that the module cannot reach it.
    guest 'sudo install -m 755 sandbox-test /usr/local/bin/ &&
        unit=$(systemctl show -p FragmentPath --value porthmos-node) && properties=() &&
        while read -r line; do properties+=(-p "$line"); done < <(grep -E \
            "^(SystemCallFilter|SystemCallArchitectures|NoNewPrivileges|CapabilityBoundingSet|Protect|ProcSubset|Private(Tmp|Devices)|Restrict(Namespaces|Realtime|SUIDSGID)|LockPersonality|MemoryDenyWriteExecute|TasksMax|User|Group|UMask)[A-Za-z]*=" "$unit") &&
        [[ "${properties[*]}" == *SystemCallFilter* ]] &&
        sudo systemd-run --wait --pipe --quiet "${properties[@]}" /usr/local/bin/sandbox-test'
else
    echo "== an older kernel is refused, and told why"
    guest '! systemctl is-active porthmos-node'
    guest 'sudo journalctl -u porthmos-node --no-pager | grep -m1 "needs Linux 6.12"'
fi
