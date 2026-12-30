#!/usr/bin/env python3
"""Searches the logs of one or more servers and merges what matches by time, newest first.

  logs-search.py [--source journal|file:NAME|container:NAME]... [--contains TEXT] [--minutes N] [--limit N] SERVER...

A SERVER is `ssh://user@host[:port]`, reached through `porthmos-node bridge` over your own ssh, or `local` for
this one. You need the operator role there. Without --source, the journal. Up to --limit lines come from each
source of each server; it says when there were more.
"""

import argparse
import datetime
import getpass
import json
import shlex
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit

SOCKET = "/run/porthmos-node/node.sock"


def exchange(server, ssh, question):
    """One connection: Hello and one question. Returns the Node's answer."""
    user = getpass.getuser() if server == "local" else urlsplit(server).username
    if not user:
        sys.exit(f"{server}: give the account as ssh://user@host")
    lines = ({"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "logs-search.py"},
             {**question, "subject": {"kind": "user", "id": user}})
    sent = "".join(json.dumps(line) + "\n" for line in lines).encode()
    if server == "local":
        with socket.socket(socket.AF_UNIX) as node:
            node.settimeout(20)
            node.connect(SOCKET)
            node.sendall(sent)
            node.shutdown(socket.SHUT_WR)
            got = b"".join(iter(lambda: node.recv(65536), b""))
    else:
        command = [*shlex.split(ssh), "--", server, "porthmos-node", "bridge"]
        got = subprocess.run(command, input=sent, capture_output=True, timeout=60, check=True).stdout
    answers = [json.loads(line) for line in got.splitlines()]
    if not answers:
        sys.exit(f"{server}: no answer")
    return answers[-1]


def search(server, ssh, source, contains, since, until, limit):
    """The newest matching lines of one source, and whether there may be more."""
    kind, _, name = source.partition(":")
    question = {"type": "logs", "source": {"type": kind, **({"name": name} if name else {})},
                "from": since, "to": until, "contains": contains}
    found = []
    while True:
        answer = exchange(server, ssh, question)
        problem = answer.get("problem") or (answer.get("code") if answer.get("type") != "logs_page" else None)
        if problem:
            print(f"{server} {source}: {problem}", file=sys.stderr)
            return found, None
        found += answer["lines"]
        question["cursor"] = answer.get("next")
        if not question["cursor"] or len(found) >= limit:
            return found[:limit], bool(question["cursor"]) or len(found) > limit


def shown(text):
    """A server's words are not to drive this terminal."""
    return "".join(c if c.isprintable() or c == "\t" else "\ufffd" for c in text)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("servers", nargs="+", metavar="SERVER")
    parser.add_argument("--source", action="append", help="journal, file:NAME or container:NAME")
    parser.add_argument("--contains", default="", help="plain text, case and all")
    parser.add_argument("--minutes", type=int, default=60)
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--ssh", default="ssh", help="the ssh command, with any options")
    parser.add_argument("--json", action="store_true", help="one JSON object a line")
    args = parser.parse_args()
    until = int(time.time() * 1000) + 1000
    since = until - args.minutes * 60_000

    lines, failed = [], False
    for server in args.servers:
        for source in args.source or ["journal"]:
            found, more = search(server, args.ssh, source, args.contains, since, until, args.limit)
            failed |= more is None
            if more:
                print(f"{server} {source}: there is more", file=sys.stderr)
            lines += ({**line, "server": server, "source": source} for line in found)
    # Lines without a time go last, in the order their file has them.
    lines.sort(key=lambda line: -line.get("at", 0))
    for line in lines:
        if args.json:
            print(json.dumps(line))
        else:
            at = line.get("at")
            at = datetime.datetime.fromtimestamp(at / 1000).isoformat(timespec="milliseconds") if at else "-"
            where = " ".join(filter(None, [line["server"], line["source"], shown(line.get("origin", ""))]))
            print(f"{at} {where}: {shown(line['text'])}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
