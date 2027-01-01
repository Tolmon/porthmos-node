"""Asks the installed Node for the server's processes, as an operator: python3 processes-check.py <socket>.

A process of this script's own user, with a secret on its command line, is what the module must list without it.
"""
import getpass, json, socket, subprocess, sys, time

sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)", "--password", "hunter2"])


def ask(path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(20)
    s.connect(path)
    lines = [
        {"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
        {"type": "processes", "subject": {"kind": "user", "id": getpass.getuser()}},
    ]
    s.sendall("".join(json.dumps(line) + "\n" for line in lines).encode())
    hello, *pages = (json.loads(line) for line in s.makefile("r"))
    assert "processes" in hello["capabilities"], hello
    assert pages and all(page["type"] == "processes_page" for page in pages), pages
    assert [page["more"] for page in pages] == [True] * (len(pages) - 1) + [False], pages
    return pages


try:
    # The module reads every few seconds.
    for _ in range(30):
        pages = ask(sys.argv[1])
        processes = {p["pid"]: p for page in pages for p in page["processes"]}
        if sleeper.pid in processes:
            break
        time.sleep(1)
    assert not any(page.get("problem") for page in pages), pages
    assert processes[1]["user"] == "root" and processes[1]["uid"] == 0, processes.get(1)
    mine = processes[sleeper.pid]
    assert mine["redacted"] and mine["user"] == getpass.getuser(), mine
    assert "hunter2" not in json.dumps(pages), mine
    print(len(processes), "processes, none with the secret")
finally:
    sleeper.kill()
