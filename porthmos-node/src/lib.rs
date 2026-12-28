//! The Porthmos Node: answers on a local Unix socket, one JSON message per line.
//!
//! It opens no network port; a remote client arrives through the server's sshd. The peer is not trusted: who it
//! is comes from the socket's peer credentials, and every message is bounded in size and time.

pub mod bus;
mod sandbox;
pub mod secrets;
pub mod store;
pub mod supervisor;

use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use nix::unistd::{Uid, User};
use porthmos_api::{API_VERSIONS, Hello, MAX_MESSAGE_BYTES, Message, decode, encode, negotiate};
use porthmos_error::Error;
use porthmos_ops::{Subject, SubjectKind};
use rusqlite::Connection;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::{sleep, timeout},
};

/// shortcut: one cap for all users, so one of them can fill it for a time limit; count per uid once there are roles.
const MAX_CONNECTIONS: usize = 64;
/// How long a peer that does not read may hold up our `refused`.
const REFUSAL_LIMIT: Duration = Duration::from_secs(1);

/// Listens at `path`, open to our own user and group only. The directory must be ours and closed to others,
/// so nobody can connect before the mode is set, or swap the socket afterwards.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    let refuse = |why| Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
    let Some(parent) = path.parent() else { return refuse("the socket path has no directory") };
    let directory = fs::symlink_metadata(parent)?;
    if !directory.is_dir() || directory.uid() != Uid::effective().as_raw() || directory.mode() & 0o027 != 0 {
        return refuse("the socket directory must be ours, not group writable and closed to others");
    }
    match fs::symlink_metadata(path) {
        Ok(found) if !found.file_type().is_socket() => return refuse("something that is not a socket is in the way"),
        Ok(_) if std::os::unix::net::UnixStream::connect(path).is_ok() => {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "another Node is listening"));
        }
        Ok(_) => fs::remove_file(path)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

/// Accepts connections for ever.
pub async fn serve<T>(listener: UnixListener, limit: Duration, db: Arc<Mutex<Connection>>) -> T {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let slot = slots.clone().acquire_owned().await.expect("the semaphore is never closed");
        match listener.accept().await {
            Ok((stream, _)) => {
                let db = db.clone();
                tokio::spawn(async move {
                    let uid = stream.peer_cred().map(|peer| peer.uid()).ok();
                    // Only the code: the rest of an error can repeat what the peer sent.
                    if let Err(error) = handle(stream, limit, &db).await {
                        eprintln!("refused uid {uid:?}: {}", error.code);
                    }
                    drop(slot);
                });
            }
            Err(error) => {
                eprintln!("accept failed: {error}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serves one connection, which lasts at most `limit`. A peer we refuse is told the code before the close.
/// shortcut: one deadline for the whole connection; needs idle and per-message limits once there are operations.
pub async fn handle(stream: UnixStream, limit: Duration, db: &Mutex<Connection>) -> Result<(), Error> {
    let mut stream = BufReader::new(stream);
    // The id of the request being looked at, so its refusal can name it.
    let mut operation = None;
    let end = timeout(limit, converse(&mut stream, db, &mut operation)).await;
    let end = end.unwrap_or_else(|_| Err(Error::new("node.timeout")));
    if let Err(error) = &end {
        let refused = Message::Refused { code: error.code.to_string(), operation_id: operation };
        // The peer may be gone already; the refusal we report is the one above either way.
        let _ = timeout(REFUSAL_LIMIT, send(&mut stream, &refused)).await;
    }
    end
}

async fn converse(
    stream: &mut BufReader<UnixStream>, db: &Mutex<Connection>, operation: &mut Option<String>,
) -> Result<(), Error> {
    let uid = stream.get_ref().peer_cred().map_err(io_error)?.uid();
    let user = User::from_uid(Uid::from_raw(uid)).ok().flatten().ok_or_else(|| Error::new("node.unknown_peer"))?;

    let peer = match read(stream).await? {
        Some(Message::Hello(peer)) => peer,
        // A refusal is never answered.
        Some(Message::Refused { .. }) => return Ok(()),
        _ => return Err(Error::new("node.hello_expected")),
    };
    // Ours goes out before the versions are compared, so the peer can tell which side to update.
    send(stream, &Message::Hello(Hello::new(concat!("porthmos-node ", env!("CARGO_PKG_VERSION"))))).await?;
    negotiate(&API_VERSIONS, &peer)?;

    while let Some(message) = read(stream).await? {
        match message {
            Message::Asking { subject } => check_claim(&subject, &user.name)?,
            // No operation exists yet, so an accepted request ends here. `revision` has no rule yet.
            Message::Request { operation_id, subject, epoch, .. } => {
                let id = operation.insert(operation_id);
                check_claim(&subject, &user.name)?;
                store::accept(&mut db.lock().expect("no holder of the lock panics"), id, epoch)?;
                *operation = None;
            }
            Message::Refused { .. } => break,
            Message::Hello(_) => return Err(Error::new("node.unexpected_message")),
        }
    }
    Ok(())
}

async fn send(stream: &mut BufReader<UnixStream>, message: &Message) -> Result<(), Error> {
    let mut line = encode(message)?;
    line.push(b'\n');
    stream.write_all(&line).await.map_err(io_error)
}

/// The peer may only say it is the user the kernel says it is.
/// shortcut: agents and devices are refused until certificates can vouch for them.
fn check_claim(claim: &Subject, user: &str) -> Result<(), Error> {
    if claim.kind != SubjectKind::User || claim.id != user || claim.on_behalf_of.is_some() || claim.device.is_some() {
        return Err(Error::new("node.identity_mismatch"));
    }
    Ok(())
}

/// The next message, or `None` when the peer has finished. Reads no further than the size cap.
async fn read(stream: &mut BufReader<UnixStream>) -> Result<Option<Message>, Error> {
    let mut line = Vec::new();
    let mut capped = stream.take(MAX_MESSAGE_BYTES as u64 + 1);
    capped.read_until(b'\n', &mut line).await.map_err(io_error)?;
    if line.is_empty() {
        return Ok(None);
    }
    if line.last() == Some(&b'\n') {
        line.pop();
    } else if line.len() <= MAX_MESSAGE_BYTES {
        return Err(Error::new("api.invalid_message").cause("the message has no end"));
    }
    decode(&line).map(Some)
}

fn io_error(error: io::Error) -> Error {
    Error::new("node.connection_failed").cause(error)
}
