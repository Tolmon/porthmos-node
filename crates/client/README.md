# porthmos-client

Talking to a Porthmos Node, for every client: the desktop, and later the `porthmos` command, the web interface and the MCP server. Not published. The messages are `porthmos-api`.

- A `Transport` is one connection: the Node's socket on this machine (`Socket`, Unix only), or `porthmos-node bridge` run by any `porthmos_exec::Exec`, such as one over SSH. The crate depends on no SSH library.
- `Client::hello` says who is there, `ask` one question, `pages` a long answer, one page per connection.
- A connection is given 20 seconds. No line longer than a message may be is read as one.
- What to do with an answer, and what to ask, stays with the client.
