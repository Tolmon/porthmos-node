"""Says Hello to a running Node and fails unless it answers: python3 hello.py <socket>."""

import json
import socket
import sys

with socket.socket(socket.AF_UNIX) as node:
    node.settimeout(5)
    node.connect(sys.argv[1])
    hello = {"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "hello.py"}
    node.sendall(json.dumps(hello).encode() + b"\n")
    reply = json.loads(node.makefile("rb").readline())
    assert reply["type"] == "hello", reply
    print(reply)
