#!/usr/bin/env python3
"""Waits for the installed Node to have recorded a minute with these containers, and checks the history.

Run by a member of the porthmos group: python3 metrics-check.py /run/porthmos-node/node.sock [name...]
Prints the time of the oldest sample.
"""
import getpass, json, os, socket, sys, time


def ask(path, start, end, step=None):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(20)
    s.connect(path)
    lines = [
        {"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
        {"type": "metrics", "subject": {"kind": "user", "id": getpass.getuser()}, "from": start, "to": end, **({"step": step} if step else {})},
    ]
    s.sendall("".join(json.dumps(line) + "\n" for line in lines).encode())
    hello, answer = (json.loads(line) for line in s.makefile("r"))
    assert "metrics" in hello["capabilities"], hello
    assert answer["type"] == "metrics_page", answer
    return answer["samples"]


def meminfo(key):
    with open("/proc/meminfo") as f:
        return next(int(line.split()[1]) * 1024 for line in f if line.startswith(key + ":"))


names = set(sys.argv[2:])
# A sample is written when its minute is over.
for _ in range(180):
    now = int(time.time() * 1000)
    samples = ask(sys.argv[1], 0, now)
    last = samples[-1] if samples else {}
    listed = last.get("containers", [])
    # A container's CPU needs two readings. vm-check.sh sends each running one traffic.
    measured = all("cpu_millicores" in c and c.get("rx_per_second") and c.get("tx_per_second")
                   for c in listed if c["state"] == "running")
    if {c["name"] for c in listed} == names and "cpu_percent" in last and measured:
        break
    time.sleep(1)
print(json.dumps(samples[-1:], indent=1), file=sys.stderr)

last = samples[-1]
assert {c["name"] for c in last["containers"]} == names and last["at"] % 60000 == 0, last
assert 0 <= last["cpu_percent"] <= 100 and last["memory"]["total"] == meminfo("MemTotal"), last
assert any(d["mount"] == "/" for d in last["disks"]), last
assert {i["name"] for i in last["interfaces"]} == {n for n in os.listdir("/sys/class/net") if n != "lo" and not n.startswith("veth")}, last
assert not last["truncated"], last
for c in last["containers"]:
    running = c["state"] == "running"
    assert ("cpu_millicores" in c) == running == ("memory_bytes" in c), c
    assert ("rx_per_second" in c) == running == ("tx_per_second" in c), c
    assert not running or 0 < c["rx_per_second"] < 1 << 20 and 0 < c["tx_per_second"] < 1 << 20, c
    assert not running or 0 < c["memory_bytes"] < 100 << 20 and c["cpu_millicores"] < 100, c
assert ask(sys.argv[1], last["at"], last["at"]) == [last]
hour = ask(sys.argv[1], 0, now, 3600000)
assert hour and len(hour) <= len(samples) and hour[0]["at"] % 3600000 == 0, hour
print(samples[0]["at"])
