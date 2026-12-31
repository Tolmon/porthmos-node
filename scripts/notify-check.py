"""Stand-ins for ntfy, a webhook receiver (also Discord, Slack and Telegram), two mail servers and a name
server, and questions to the Node.

  notify-check.py serve <cert> <key> <got>   serves until killed, writing what arrives to <got>, a JSON line each
  notify-check.py events                     prints the Node's events, one "kind about" a line
"""

import base64, getpass, json, socket, socketserver, ssl, struct, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def events():
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(20)
    s.connect("/run/porthmos-node/node.sock")
    subject = {"kind": "user", "id": getpass.getuser()}
    for line in ({"type": "hello", "api_versions": {"start": 1, "end": 1}, "product_version": "check 0"},
                 {"type": "events", "subject": subject}):
        s.sendall((json.dumps(line) + "\n").encode())
    _, batch = (json.loads(line) for line in s.makefile("r"))
    for event in batch["events"]:
        print(event["kind"], event["about"])


def serve(cert, key, got):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    lock = threading.Lock()

    def note(**what):
        with lock, open(got, "a") as out:
            out.write(json.dumps(what) + "\n")

    class Web(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            note(to="http", path=self.path, authorization=self.headers.get("Authorization"), body=body)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    class Mail(socketserver.StreamRequestHandler):
        implicit = False

        def handle(self):
            if self.implicit:
                self.secure()
            self.say("220 fake")
            login, data = None, None
            while line := self.rfile.readline().decode():
                line = line.rstrip("\r\n")
                if data is not None:
                    if line == ".":
                        note(to="mail", port=self.server.server_address[1], login=login, body="\n".join(data))
                        data = None
                        self.say("250 taken")
                    else:
                        data.append(line.removeprefix("."))
                elif line.startswith("EHLO"):
                    self.say("250-fake\r\n250 AUTH PLAIN")
                elif line == "STARTTLS":
                    self.say("220 go")
                    self.secure()
                elif line.startswith("AUTH PLAIN "):
                    if not isinstance(self.connection, ssl.SSLSocket):
                        note(to="mail", clear_login=True)
                    login = base64.b64decode(line.split()[2]).decode()
                    self.say("235 in")
                elif line == "DATA":
                    data = []
                    self.say("354 end with a dot")
                elif line == "QUIT":
                    self.say("221 bye")
                    return
                else:
                    self.say("250 ok")

        def secure(self):
            self.connection = context.wrap_socket(self.connection, server_side=True)
            self.rfile = self.connection.makefile("rb")
            self.wfile = self.connection.makefile("wb", buffering=0)

        def say(self, line):
            self.wfile.write((line + "\r\n").encode())

    class Implicit(Mail):
        implicit = True

    class Names(socketserver.BaseRequestHandler):
        """127.0.0.1 for every A query, nothing for anything else."""

        def handle(self):
            query, out = self.request
            end = query.index(b"\0", 12) + 5
            question = query[12:end]
            a = question[-4:-2] == b"\0\1"
            head = query[:2] + struct.pack(">HHHHH", 0x8180, 1, int(a), 0, 0)
            answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 0, 4) + bytes([127, 0, 0, 1]) if a else b""
            out.sendto(head + question + answer, self.client_address)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.daemon_threads = True
    web = ThreadingHTTPServer(("127.0.0.1", 8443), Web)
    web.socket = context.wrap_socket(web.socket, server_side=True)
    # Accepts and never answers.
    silent = socket.create_server(("127.0.0.1", 8444))
    servers = [web, socketserver.ThreadingTCPServer(("127.0.0.1", 587), Mail),
               socketserver.ThreadingTCPServer(("127.0.0.1", 465), Implicit),
               socketserver.ThreadingUDPServer(("127.0.0.2", 53), Names)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    held = []
    while True:
        held.append(silent.accept())


if sys.argv[1] == "events":
    events()
else:
    serve(*sys.argv[2:])
