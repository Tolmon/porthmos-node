#!/usr/bin/env python3
"""Asks the installed Node what it sees of this server and compares it with the server itself.

Run by a member of the porthmos group: python3 discovery-check.py /run/porthmos-node/node.sock [name...]
The names are the containers Docker has; with none, the report must say that Docker could not be asked.
"""
import getpass, json, os, platform, socket, subprocess, sys, time


def ask(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(20)
    s.connect(path)
    lines = [
        {"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
        {"type": "discovery", "subject": {"kind": "user", "id": getpass.getuser()}},
    ]
    s.sendall("".join(json.dumps(line) + "\n" for line in lines).encode())
    hello, answer = (json.loads(line) for line in s.makefile("r"))
    assert "discovery" in hello["capabilities"], hello
    assert answer["type"] == "discovery_report", answer
    return answer.get("report")


def meminfo(key):
    with open("/proc/meminfo") as f:
        return next(int(line.split()[1]) * 1024 for line in f if line.startswith(key + ":"))


def listening(table, state):
    with open("/proc/net/" + table) as f:
        return sum(1 for line in list(f)[1:] if line.split()[3] == state)


# A reading taken from now on, so nothing that has just stopped is still in it; the first one has no rates.
since = time.time() * 1000
names = set(sys.argv[2:])


def listed(report):
    return {c["name"] for c in report["containers"]} if "containers" in report else set()


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.splitlines()


def services():
    """What the desktop's script lists, merged as its parser merges it."""
    args = ["--type=service", "--plain", "--no-legend", "--no-pager"]
    files = dict(line.split()[:2] for line in run("systemctl", "list-unit-files", *args))
    units = {}
    for line in run("systemctl", "list-units", "--all", "--full", *args):
        name, load, active, sub, *description = line.split(None, 4)
        units[name] = (load, active, sub, " ".join(description).strip(), files.get(name))
    for name, state in files.items():
        if name not in units and not name.endswith("@.service"):
            load = "masked" if state.startswith("masked") else "loaded"
            units[name] = (load, "inactive", "dead", "", state)
    return units


def reported(report):
    boot = lambda s: s.get("boot")
    return {s["name"]: (s["load"], s["active"], s["sub"], s.get("description", "").strip(), boot(s))
            for s in report["services"]}


def normal(units):
    """The words the report has for systemd's: states the parser does not know are `other`."""
    boots = {"enabled", "disabled", "static", "masked", "alias", "indirect", "generated", None}
    actives = {"active", "inactive", "failed", "activating", "deactivating"}
    return {name: (load, active if active in actives else "other", sub, description,
                   "masked" if boot == "masked-runtime" else boot if boot in boots else "other")
            for name, (load, active, sub, description, boot) in units.items()}


def addresses():
    found = {}
    for line in run("ip", "-o", "addr"):
        _, name, family, address = line.split()[:4]
        found.setdefault(name.split("@")[0], []).append(address)
    return found


def virtualization():
    with open("/proc/cpuinfo") as f:
        flags = next(line.split() for line in f if line.startswith("flags"))
    found = {"cpu": bool({"vmx", "svm"} & set(flags)), "kvm": os.path.exists("/dev/kvm"),
             "libvirt": any(os.path.exists("/usr/sbin/" + daemon) for daemon in ("libvirtd", "virtqemud"))}
    for module in ("kvm_intel", "kvm_amd"):
        path = f"/sys/module/{module}/parameters/nested"
        if os.path.exists(path):
            with open(path) as f:
                found["nested"] = f.read().strip() in ("Y", "1")
    return found


# A minute passes before Docker is asked again, so longer than that. Services come and go (our own session's
# among them), so wait for a report that agrees with the server read just before or after it.
for _ in range(150):
    before = normal(services())
    report = ask(sys.argv[1])
    after = normal(services())
    if (report and report["at"] > since and "percent" in report["cpu"] and listed(report) == names
            and "services" in report and reported(report) in (before, after)):
        break
    time.sleep(1)
print(json.dumps(report, indent=1))
print(len(report.get("services", [])), "services,", len(json.dumps(report, separators=(",", ":"))), "bytes")

assert report["problems"] == ([] if names else ["containers"]) and not report["truncated"], report
assert listed(report) == names and ("containers" in report) == bool(names), report
assert report["host"]["hostname"] == platform.node()
assert report["host"]["kernel"] == platform.release()
assert report["host"]["os"] == platform.freedesktop_os_release()["PRETTY_NAME"]
assert report["cpu"]["cores"] == os.cpu_count()
assert report["memory"]["total"] == meminfo("MemTotal")
root = os.statvfs("/")
assert next(d for d in report["disks"] if d["mount"] == "/")["total"] == root.f_blocks * root.f_frsize
# Every disk the server itself lists, but for the ones only in memory.
mine = {line.split()[5] for line in os.popen("df -P -k -x tmpfs -x devtmpfs -x efivarfs").read().splitlines()[1:]}
assert mine == {d["mount"] for d in report["disks"]}, (mine, report["disks"])
assert {i["name"] for i in report["interfaces"]} == set(os.listdir("/sys/class/net"))
assert all("mac" in i and "mtu" in i for i in report["interfaces"])
assert report["virtualization"] == virtualization(), (report["virtualization"], virtualization())
# Not read again: a service that stops after the loop, as an idle one does, is not the report's fault.
got = reported(report)
want = before if got == before else after
differs = {name: (got.get(name), want.get(name)) for name in got.keys() | want.keys() if got.get(name) != want.get(name)}
assert not differs, differs
here = addresses()
assert any(a.startswith("10.0.2.") for all_of in here.values() for a in all_of), here
assert {i["name"]: i.get("addresses", []) for i in report["interfaces"] if i.get("addresses")} == here, (here, report)
tcp = [s for s in report["listening"] if s["protocol"] == "tcp"]
assert len(tcp) == listening("tcp", "0A") + listening("tcp6", "0A"), tcp
assert any(s["local"].endswith(":22") for s in tcp), tcp
print("the report matches the server")
