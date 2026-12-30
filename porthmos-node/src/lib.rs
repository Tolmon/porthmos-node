//! The Porthmos Node: answers on a local Unix socket, one JSON message per line.
//!
//! It opens no network port; a remote client arrives through the server's sshd. The peer is not trusted: who it
//! is comes from the socket's peer credentials, and every message is bounded in size and time.

pub mod bridge;
pub mod bus;
pub mod control;
pub mod handler;
pub mod helper;
pub mod module;
pub mod refusals;
pub mod secrets;
pub mod store;
pub mod supervisor;
pub mod tasks;

/// The modules the package ships, each with its units in `debian/`.
pub const MODULES: [&str; 1] = [DISCOVERY];
const DISCOVERY: &str = "discovery";

pub use module::check_kernel;

use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use bus::Bus;
use nix::unistd::{Uid, User};
use porthmos_api::{
    API_VERSIONS, EVENTS_CAPABILITY, Hello, MAX_MESSAGE_BYTES, Message, control as wire, decode, discovery, encode,
    negotiate,
};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_ops::{Subject, SubjectKind};
use refusals::Refusals;
use rusqlite::Connection;
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::{Instant, sleep, timeout},
};

/// The longest the service lets a connection stay open.
pub const CONNECTION_LIMIT: Duration = Duration::from_secs(10);
/// shortcut: one cap for all users, so one of them can fill it for a time limit; count per uid once there are roles.
const MAX_CONNECTIONS: usize = 64;
/// How long a peer that does not read may hold up our `refused`.
const REFUSAL_LIMIT: Duration = Duration::from_secs(1);
/// Room for the items of a page, leaving the rest of the message for its frame.
const PAGE_BYTES: usize = MAX_MESSAGE_BYTES - 1024;
/// Left of a connection when a waiting read is answered, to get the answer out.
const ANSWER_MARGIN: Duration = Duration::from_secs(1);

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
pub async fn serve<T>(
    listener: UnixListener, limit: Duration, db: Arc<Mutex<Connection>>, log: AuditLog, bus: Bus,
) -> T {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let log = Refusals::new(log);
    loop {
        let slot = slots.clone().acquire_owned().await.expect("the semaphore is never closed");
        match listener.accept().await {
            Ok((stream, _)) => {
                let (db, log, bus) = (db.clone(), log.clone(), bus.clone());
                tokio::spawn(async move {
                    let uid = stream.peer_cred().map(|peer| peer.uid()).ok();
                    // Only the code: the rest of an error can repeat what the peer sent.
                    if let Err(error) = handle(stream, limit, &db, &log, &bus).await {
                        tracing::warn!("refused uid {uid:?}: {}", error.code);
                    }
                    drop(slot);
                });
            }
            Err(error) => {
                tracing::warn!("accept failed: {error}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Serves one connection, which lasts at most `limit`. A peer we refuse is told the code before the close.
/// A refused request, claim or unknown peer is audited, as far as `log` allows one peer.
/// A successful read is not audited: a desktop asks every few seconds and would bury the log.
/// shortcut: one deadline for the whole connection; needs idle and per-message limits once there are operations.
pub async fn handle(
    stream: UnixStream, limit: Duration, db: &Mutex<Connection>, log: &Refusals, bus: &Bus,
) -> Result<(), Error> {
    let answer_by = Instant::now() + limit.saturating_sub(ANSWER_MARGIN);
    let mut stream = BufReader::new(stream);
    let uid = stream.get_ref().peer_cred().map(|peer| peer.uid()).ok();
    let mut pending = None;
    let end = timeout(limit, converse(&mut stream, db, bus, answer_by, &mut pending)).await;
    let end = end.unwrap_or_else(|_| Err(Error::new("node.timeout")));
    if let Err(error) = &end {
        if pending.is_some() || error.code == "node.unknown_peer" {
            audit_refusal(log, uid, pending.as_ref(), &error.code);
        }
        let operation_id = pending.and_then(|asked| asked.operation_id);
        let refused = Message::Refused { code: error.code.to_string(), operation_id };
        // The peer may be gone already; the refusal we report is the one above either way.
        let _ = timeout(REFUSAL_LIMIT, send(&mut stream, &refused)).await;
    }
    end
}

/// The claim or request being judged, so its refusal can name it.
struct Pending {
    action: String,
    operation_id: Option<String>,
    claim: Subject,
    /// The user the kernel says the peer is.
    user: String,
}

fn audit_refusal(log: &Refusals, uid: Option<u32>, pending: Option<&Pending>, code: &str) {
    let subject = pending.map_or_else(|| Subject::new(SubjectKind::User, "unknown"), |p| Subject::user(&p.user));
    let payload = json!({
        "subject": pending.map(|_| subject.label()),
        "uid": uid,
        "claimed": pending.map(|p| p.claim.label()),
        "on_behalf_of": pending.and_then(|p| p.claim.on_behalf_of.as_deref()),
        "device": pending.and_then(|p| p.claim.device.as_deref()),
        "operation_id": pending.and_then(|p| p.operation_id.as_deref()),
        "code": code,
    });
    let action = pending.map_or("node.connect", |p| &p.action);
    // The refusal stands whether or not it could be written down.
    let peer = uid.map_or_else(|| "uid:unknown".into(), |uid| format!("uid:{uid}"));
    if let Err(error) = log.append(&peer, &subject, action, Outcome::Denied, payload) {
        tracing::error!("audit of a refusal failed: {}", error.code);
    }
}

async fn converse(
    stream: &mut BufReader<UnixStream>, db: &Mutex<Connection>, bus: &Bus, answer_by: Instant,
    pending: &mut Option<Pending>,
) -> Result<(), Error> {
    let uid = stream.get_ref().peer_cred().map_err(io_error)?.uid();
    let user = User::from_uid(Uid::from_raw(uid)).ok().flatten().ok_or_else(|| Error::new("node.unknown_peer"))?;

    let peer = match read(stream).await? {
        Some(Incoming::Node(Message::Hello(peer))) => peer,
        // A refusal is never answered.
        Some(Incoming::Node(Message::Refused { .. })) => return Ok(()),
        _ => return Err(Error::new("node.hello_expected")),
    };
    // Ours goes out before the versions are compared, so the peer can tell which side to update.
    let mut hello = Hello::new(concat!("porthmos-node ", env!("CARGO_PKG_VERSION")));
    hello.capabilities.extend([EVENTS_CAPABILITY.into(), wire::CAPABILITY.into(), discovery::CAPABILITY.into()]);
    send(stream, &Message::Hello(hello)).await?;
    negotiate(&API_VERSIONS, &peer)?;

    while let Some(incoming) = read(stream).await? {
        let message = match incoming {
            Incoming::Node(message) => message,
            Incoming::Discovery(discovery::Message::Discovery { subject }) => {
                let action = "node.discovery_read".into();
                let asked =
                    pending.insert(Pending { action, operation_id: None, claim: subject, user: user.name.clone() });
                check_claim(&asked.claim, &user.name)?;
                *pending = None;
                let report = latest_discovery(bus);
                let answer = discovery::Message::DiscoveryReport { report };
                return send_line(stream, discovery::encode(&answer)?).await;
            }
            Incoming::Discovery(discovery::Message::DiscoveryReport { .. }) => {
                return Err(Error::new("node.unexpected_message"));
            }
            // As for events: one page, then the connection ends.
            Incoming::Control(wire::Message::Control { subject, after }) => {
                let action = "node.control_read".into();
                let asked =
                    pending.insert(Pending { action, operation_id: None, claim: subject, user: user.name.clone() });
                check_claim(&asked.claim, &user.name)?;
                *pending = None;
                let (revision, items, next) =
                    control::page(&mut db.lock().expect("no holder of the lock panics"), after.as_ref(), PAGE_BYTES)?;
                return send_control(stream, &wire::Message::ControlPage { revision, items, next }).await;
            }
            Incoming::Control(wire::Message::Tasks { subject, after }) => {
                let action = "node.tasks_read".into();
                let asked =
                    pending.insert(Pending { action, operation_id: None, claim: subject, user: user.name.clone() });
                check_claim(&asked.claim, &user.name)?;
                *pending = None;
                let (tasks, next) =
                    tasks::page(&db.lock().expect("no holder of the lock panics"), after.unwrap_or(0), PAGE_BYTES)?;
                return send_control(stream, &wire::Message::TaskPage { tasks, next }).await;
            }
            Incoming::Control(wire::Message::ControlPage { .. } | wire::Message::TaskPage { .. }) => {
                return Err(Error::new("node.unexpected_message"));
            }
        };
        match message {
            Message::Asking { subject } => {
                let action = "node.asking".into();
                let asked =
                    pending.insert(Pending { action, operation_id: None, claim: subject, user: user.name.clone() });
                check_claim(&asked.claim, &user.name)?;
                *pending = None;
            }
            // No operation exists yet, so an accepted request ends here. `revision` has no rule yet.
            Message::Request { operation_id, operation, subject, epoch, .. } => {
                let id = Some(operation_id.clone());
                let asked = pending.insert(Pending {
                    action: operation,
                    operation_id: id,
                    claim: subject,
                    user: user.name.clone(),
                });
                check_claim(&asked.claim, &user.name)?;
                store::accept(&mut db.lock().expect("no holder of the lock panics"), &operation_id, epoch)?;
                *pending = None;
            }
            // The answer ends the connection: the client asks again on a new one.
            Message::Events { subject, boot, after } => {
                let action = "node.events".into();
                let asked =
                    pending.insert(Pending { action, operation_id: None, claim: subject, user: user.name.clone() });
                check_claim(&asked.claim, &user.name)?;
                *pending = None;
                let until = answer_by.min(Instant::now() + bus::MAX_WAIT);
                return send(stream, &bus.read(boot.as_deref(), after, until).await).await;
            }
            Message::Refused { .. } => break,
            Message::Hello(_) | Message::EventBatch { .. } => return Err(Error::new("node.unexpected_message")),
        }
    }
    Ok(())
}

/// What the discovery module last read. It runs apart from us, so what it says is checked like a peer's.
fn latest_discovery(bus: &Bus) -> Option<Box<discovery::Report>> {
    let report = discovery::decode_report(&bus.report(DISCOVERY)?);
    report
        .map_err(|error| tracing::warn!("module {DISCOVERY} sent a report we cannot read: {}", error.code))
        .ok()
        .map(Box::new)
}

async fn send(stream: &mut BufReader<UnixStream>, message: &Message) -> Result<(), Error> {
    send_line(stream, encode(message)?).await
}

async fn send_control(stream: &mut BufReader<UnixStream>, message: &wire::Message) -> Result<(), Error> {
    send_line(stream, wire::encode(message)?).await
}

async fn send_line(stream: &mut BufReader<UnixStream>, mut line: Vec<u8>) -> Result<(), Error> {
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
async fn read(stream: &mut BufReader<UnixStream>) -> Result<Option<Incoming>, Error> {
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
    match decode(&line) {
        Ok(message) => Ok(Some(Incoming::Node(message))),
        // No set reads it: the first reason stands.
        Err(error) => wire::decode(&line)
            .map(Incoming::Control)
            .or_else(|_| discovery::decode(&line).map(Incoming::Discovery))
            .map(Some)
            .map_err(|_| error),
    }
}

/// A message of any set.
enum Incoming {
    Node(Message),
    Control(wire::Message),
    Discovery(discovery::Message),
}

fn io_error(error: io::Error) -> Error {
    Error::new("node.connection_failed").cause(error)
}
