# porthmos-node

The server the [Porthmos](https://github.com/Tolmon/porthmos) desktop app talks to. So far it only answers Hello.

## What it does

`porthmos-node <socket path>` listens on a local Unix socket. It opens no network port.

- One JSON message per line, from [`porthmos-api`](https://github.com/Tolmon/porthmos-common/tree/main/porthmos-api). The client sends Hello, the Node answers with its own, and closes if they share no version.
- Who is asking comes from the socket's peer credentials. A later `asking` message must name that same user, with no roles, device or `on_behalf_of`; it gets no reply, and anything else closes the connection.
- A message is at most 64 KiB, a connection lasts at most 10 seconds, and 64 run at once.
- The socket is mode 0660 in a directory that must be closed to other users.

## Install

```sh
cargo deb -p porthmos-node
sudo apt install ./target/debian/porthmos-node_*.deb
sudo usermod -aG porthmos "$USER"   # who may connect
python3 scripts/hello.py /run/porthmos-node/node.sock   # after logging in again
```

## License

[PolyForm Noncommercial 1.0.0](LICENSE).
