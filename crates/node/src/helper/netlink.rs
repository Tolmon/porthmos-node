//! The host's interface addresses, asked of the kernel with one fixed `RTM_GETADDR` dump.
//!
//! The helper has no network of its own to ask about and cannot make this socket: systemd makes it in the
//! host's network namespace (`ListenNetlink=route`) and hands it over. A netlink socket is a datagram
//! socket, so std's type for one sends and receives on it.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    os::unix::net::UnixDatagram,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use serde::{Deserialize, Serialize};

const NEW_ADDRESS: u16 = 20;
const GET_ADDRESS: u16 = 22;
const DONE: u16 = 3;
const ERROR: u16 = 2;
/// A request, for all of them.
const DUMP: u16 = 0x301;
const HEADER: usize = 16;
/// The kernel's dumps come in pieces of at most 32 KiB.
const PIECE: usize = 64 * 1024;
const PIECES: usize = 256;
const MAX_ADDRESSES: usize = 1024;
const WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    /// The interface's number, `/sys/class/net/*/ifindex`.
    pub index: u32,
    pub address: String,
    /// Left out, as `ip -o addr` does, where the other end of a link has an address of its own.
    pub prefix: Option<u8>,
}

pub(super) fn addresses(socket: &UnixDatagram) -> io::Result<Vec<Address>> {
    static ASKED: AtomicU32 = AtomicU32::new(1);
    let asked = ASKED.fetch_add(1, Ordering::Relaxed);
    // What an earlier question left unread.
    socket.set_nonblocking(true)?;
    let mut piece = vec![0; PIECE];
    for _ in 0..PIECES {
        if socket.recv(&mut piece).is_err() {
            break;
        }
    }
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(WAIT))?;
    socket.set_write_timeout(Some(WAIT))?;

    let mut request = Vec::with_capacity(HEADER + 8);
    request.extend((HEADER as u32 + 8).to_ne_bytes());
    request.extend(GET_ADDRESS.to_ne_bytes());
    request.extend(DUMP.to_ne_bytes());
    request.extend(asked.to_ne_bytes());
    // To the kernel, about every family and interface.
    request.extend([0; 12]);
    socket.send(&request)?;

    let mut found = Vec::new();
    for _ in 0..PIECES {
        let length = socket.recv(&mut piece)?;
        let mut rest = &piece[..length];
        while rest.len() >= HEADER {
            let size = u32::from_ne_bytes(rest[..4].try_into().expect("four bytes")) as usize;
            let kind = u16::from_ne_bytes(rest[4..6].try_into().expect("two bytes"));
            let serial = u32::from_ne_bytes(rest[8..12].try_into().expect("four bytes"));
            let Some(message) = rest.get(HEADER..size) else {
                return Err(io::Error::other("a netlink message is cut off"));
            };
            if serial == asked {
                match kind {
                    DONE => return Ok(found),
                    ERROR => return Err(io::Error::other("the kernel refused to list addresses")),
                    NEW_ADDRESS if found.len() < MAX_ADDRESSES => found.extend(address(message)),
                    _ => {}
                }
            }
            rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
        }
    }
    Err(io::Error::other("the list of addresses does not end"))
}

/// An `ifaddrmsg` and its attributes.
fn address(message: &[u8]) -> Option<Address> {
    let (&[family, prefix, _, _], index) = (message.get(..4)?.try_into().ok()?, message.get(4..8)?);
    let index = u32::from_ne_bytes(index.try_into().ok()?);
    let (mut remote, mut local) = (None, None);
    let mut rest = &message[8..];
    while rest.len() >= 4 {
        let size = usize::from(u16::from_ne_bytes([rest[0], rest[1]]));
        let value = rest.get(4..size)?;
        let parsed = match family {
            2 => <[u8; 4]>::try_from(value).ok().map(|bytes| Ipv4Addr::from(bytes).to_string()),
            10 => <[u8; 16]>::try_from(value).ok().map(|bytes| Ipv6Addr::from(bytes).to_string()),
            _ => None,
        };
        // IFA_ADDRESS and IFA_LOCAL.
        match u16::from_ne_bytes([rest[2], rest[3]]) {
            1 => remote = parsed,
            2 => local = parsed,
            _ => {}
        }
        rest = rest.get(size.next_multiple_of(4)..).unwrap_or_default();
    }
    let peer = local.is_some() && remote.is_some() && local != remote;
    Some(Address { index, address: local.or(remote)?, prefix: (!peer).then_some(prefix) })
}
