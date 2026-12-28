//! `porthmos-node bridge`: relays stdin and stdout to the Node's socket, so a plain SSH command reaches it.
//!
//! It runs as whoever ran it and reads nothing it relays, so the Node sees that account in the socket's peer
//! credentials and judges every message itself.

use std::{
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::Path,
    sync::mpsc,
    thread,
    time::Duration,
};

use crate::CONNECTION_LIMIT;

/// Where the packaged service listens.
pub const SOCKET: &str = "/run/porthmos-node/node.sock";

/// Returns when the Node closes, or fails a second after it should have: a client that stops reading, or a
/// socket that nothing serves, does not keep the process.
/// The threads left behind end with the process, so call this only just before exiting.
pub fn run(socket: &Path) -> io::Result<()> {
    let node = UnixStream::connect(socket)?;
    let mut to_node = node.try_clone()?;
    thread::spawn(move || {
        // The Node may have closed already; what it said is still relayed.
        let _ = io::copy(&mut io::stdin(), &mut to_node);
        let _ = to_node.shutdown(Shutdown::Write);
    });
    let (done, end) = mpsc::channel();
    thread::spawn(move || done.send(relay(node)));
    end.recv_timeout(CONNECTION_LIMIT + Duration::from_secs(1))
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "the connection outlasted its limit")))
}

fn relay(mut node: UnixStream) -> io::Result<()> {
    let mut stdout = io::stdout();
    let mut buffer = [0; 8192];
    loop {
        let read = match node.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            // How a close looks when the Node had not read all we sent.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Ok(()),
            Err(error) => return Err(error),
        };
        stdout.write_all(&buffer[..read])?;
        stdout.flush()?;
    }
}
