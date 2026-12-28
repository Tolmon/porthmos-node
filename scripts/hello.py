"""Says Hello to a running Node and fails unless it answers: python3 hello.py <socket> [user].

With a user, also claims to be that user and fails if the Node refuses: it believes only the kernel.
"""

import json
import socket
import sys

with socket.socket(socket.AF_UNIX) as node:
    node.settimeout(5)
    node.connect(sys.argv[1])
    replies = node.makefile("rb")
    hello = {"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "hello.py"}
    node.sendall(json.dumps(hello).encode() + b"\n")
    reply = json.loads(replies.readline())
    assert reply["type"] == "hello", reply
    print(reply)
    if len(sys.argv) > 2:
        asking = {"type": "asking", "subject": {"kind": "user", "id": sys.argv[2]}}
        node.sendall(json.dumps(asking).encode() + b"\n")
        node.shutdown(socket.SHUT_WR)
        # An accepted claim gets no reply: the Node just closes.
        refused = replies.readline()
        assert not refused, refused
