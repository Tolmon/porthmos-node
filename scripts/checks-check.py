"""A receiver of notifications, servers to check, and questions to the Node.

  checks-check.py serve <got>              an HTTP server on 9300: POST bodies go to <got>, a JSON line each
  checks-check.py tls <cert> <key> <port>  a TLS server that only shakes hands
  checks-check.py report                   prints the Node's `checks_report`
"""

import getpass, json, socket, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def report():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(20)
    s.connect("/run/porthmos-node/node.sock")
    subject = {"kind": "user", "id": getpass.getuser()}
    for line in ({"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
                 {"type": "checks", "subject": subject}):
        s.sendall((json.dumps(line) + "\n").encode())
    hello, answer = (json.loads(line) for line in s.makefile("r"))
    assert "checks" in hello["capabilities"], hello
    print(json.dumps(answer.get("report") or {"checks": []}))


def serve(got):
    class Web(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            with open(got, "a") as out:
                out.write(body + "\n")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer(("127.0.0.1", 9300), Web).serve_forever()


def tls(cert, key, port):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    listener = socket.create_server(("127.0.0.1", int(port)))
    while True:
        peer, _ = listener.accept()
        peer.settimeout(5)
        try:
            context.wrap_socket(peer, server_side=True).close()
        except OSError:
            pass


{"serve": serve, "tls": tls, "report": report}[sys.argv[1]](*sys.argv[2:])
