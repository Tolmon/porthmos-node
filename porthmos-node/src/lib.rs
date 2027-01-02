//! The Porthmos Node: answers on a local Unix socket, one JSON message per line.
//!
//! It opens no network port; a remote client arrives through the server's sshd. The peer is not trusted: who it
//! is comes from the socket's peer credentials, and every message is bounded in size and time.

pub mod approval;
mod archive;
pub mod blueprints;
pub mod bridge;
pub mod build;
pub mod bus;
pub mod checks;
pub mod control;
pub mod deploy;
pub mod handler;
pub mod helper;
pub mod logs;
pub mod module;
pub mod notify;
pub mod owners;
pub mod reconcile;
pub mod refusals;
pub mod repo;
pub mod roles;
pub mod routes;
pub mod secrets;
pub mod store;
pub mod supervisor;
pub mod tasks;

/// The modules the package ships, each with its units in `debian/`.
pub const MODULES: [&str; 8] = [DISCOVERY, METRICS, PROXY, SCRAPE, NOTIFY, CHECKS, REPO, LOGS];
const DISCOVERY: &str = "discovery";
const METRICS: &str = "metrics";
const PROXY: &str = "proxy";
const SCRAPE: &str = "scrape";
const NOTIFY: &str = "notify";
const CHECKS: &str = "checks";
const REPO: &str = "repo";
const LOGS: &str = "logs";

pub use module::check_kernel;

use std::{
    collections::HashMap,
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use bus::Bus;
use nix::unistd::{Uid, User};
use porthmos_api::{
    API_VERSIONS, EVENTS_CAPABILITY, Hello, MAX_MESSAGE_BYTES, Message, apps, checks as checks_wire,
    control::{self as wire, ItemKind},
    decode, discovery, encode, logs as logs_wire, metrics, negotiate, processes, secret as secret_wire, silence, write,
};
use porthmos_audit::Outcome;
use porthmos_error::Error;
use porthmos_manifest::SecretRef;
use porthmos_ops::{Subject, SubjectKind};
use refusals::Refusals;
use roles::{Gate, Role};
use rusqlite::{Connection, Transaction};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::{Instant, sleep, timeout, timeout_at},
};
use zeroize::Zeroizing;

/// The longest the service lets a connection stay open.
pub const CONNECTION_LIMIT: Duration = Duration::from_secs(10);
/// Open at once, in all and for one user, so that one user cannot take every place.
const MAX_CONNECTIONS: usize = 256;
const MAX_USER_CONNECTIONS: u32 = 64;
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
pub async fn serve<T>(listener: UnixListener, limit: Duration, db: Arc<Mutex<Connection>>, gate: Gate, bus: Bus) -> T {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let open = Arc::new(Mutex::new(HashMap::new()));
    loop {
        let slot = slots.clone().acquire_owned().await.expect("the semaphore is never closed");
        match listener.accept().await {
            Ok((stream, _)) => {
                let uid = stream.peer_cred().map(|peer| peer.uid()).ok();
                // Closed unanswered: answering would cost a task, which is what the cap is for.
                let Some(place) = uid.and_then(|uid| Place::take(&open, uid)) else {
                    tracing::warn!("closed a connection of uid {uid:?}: too many open");
                    continue;
                };
                let (db, gate, bus) = (db.clone(), gate.clone(), bus.clone());
                tokio::spawn(async move {
                    // Only the code: the rest of an error can repeat what the peer sent.
                    if let Err(error) = handle(stream, limit, &db, &gate, &bus).await {
                        tracing::warn!("refused uid {uid:?}: {}", error.code);
                    }
                    drop((slot, place));
                });
            }
            Err(error) => {
                tracing::warn!("accept failed: {error}");
                sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

type Open = Arc<Mutex<HashMap<u32, u32>>>;

/// One of a user's open connections, given back when dropped.
struct Place(Open, u32);

impl Place {
    fn take(open: &Open, uid: u32) -> Option<Self> {
        let mut counts = open.lock().expect("no holder of the lock panics");
        let count = counts.entry(uid).or_insert(0);
        (*count < MAX_USER_CONNECTIONS).then(|| {
            *count += 1;
            Self(open.clone(), uid)
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut counts = self.0.lock().expect("no holder of the lock panics");
        if let Some(count) = counts.get_mut(&self.1) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.1);
            }
        }
    }
}

/// Serves one connection, which lasts at most `limit`. A peer we refuse is told the code before the close.
/// A refused request, claim, role or unknown peer is audited, as far as the allowance lets one peer.
/// A successful read is not audited: a desktop asks every few seconds and would bury the log.
/// shortcut: one deadline for the whole connection; needs idle and per-message limits once there are longer operations.
pub async fn handle(
    stream: UnixStream, limit: Duration, db: &Mutex<Connection>, gate: &Gate, bus: &Bus,
) -> Result<(), Error> {
    let answer_by = Instant::now() + limit.saturating_sub(ANSWER_MARGIN);
    let mut stream = BufReader::new(stream);
    let uid = stream.get_ref().peer_cred().map(|peer| peer.uid()).ok();
    let (mut peer, mut pending) = (None, None);
    let talk = converse(&mut stream, db, gate, bus, answer_by, &mut peer, &mut pending);
    let end = timeout(limit, talk).await;
    let end = end.unwrap_or_else(|_| Err(Error::new("node.timeout")));
    if let Err(error) = &end {
        let unasked = ["node.unknown_peer", "node.no_role", "node.role_unknown"].contains(&error.code.as_ref());
        if pending.is_some() || unasked {
            audit_refusal(&gate.refusals, uid, peer.as_ref(), pending.as_ref(), &error.code);
        }
        let operation_id = pending.and_then(|asked| asked.operation_id);
        let refused = Message::Refused { code: error.code.to_string(), operation_id };
        // The peer may be gone already; the refusal we report is the one above either way.
        let _ = timeout(REFUSAL_LIMIT, send(&mut stream, &refused)).await;
    }
    end
}

/// The account the kernel says the peer is, and its role.
struct Peer {
    user: String,
    role: Option<Role>,
}

impl Peer {
    /// Who the audit log names, with the role it acted in.
    fn subject(&self) -> Subject {
        Subject::user(&self.user).with_roles(self.role.map(Role::word))
    }
}

/// The claim or request being judged, so its refusal can name it.
struct Pending {
    action: String,
    operation_id: Option<String>,
    resource: Option<String>,
    claim: Subject,
}

/// The codes that mean the peer may not; any other is audited as a failure.
const DENIALS: [&str; 8] = [
    "node.unknown_peer",
    "node.no_role",
    "node.needs_operator",
    "node.needs_owner",
    "node.identity_mismatch",
    "node.unexpected_message",
    "node.secret_ref",
    "node.write_limit",
];

fn audit_refusal(log: &Refusals, uid: Option<u32>, peer: Option<&Peer>, pending: Option<&Pending>, code: &str) {
    let subject = peer.map_or_else(|| Subject::new(SubjectKind::User, "unknown"), Peer::subject);
    let payload = json!({
        "subject": peer.map(|_| subject.label()),
        "role": peer.and_then(|peer| peer.role).map(Role::word),
        "uid": uid,
        "claimed": pending.map(|p| p.claim.label()),
        "on_behalf_of": pending.and_then(|p| p.claim.on_behalf_of.as_deref()),
        "device": pending.and_then(|p| p.claim.device.as_deref()),
        "operation_id": pending.and_then(|p| p.operation_id.as_deref()),
        "resource": pending.and_then(|p| p.resource.as_deref()),
        "code": code,
    });
    let action = pending.map_or("node.connect", |p| &p.action);
    // The refusal stands whether or not it could be written down.
    let key = uid.map_or_else(|| "uid:unknown".into(), |uid| format!("uid:{uid}"));
    let outcome = if DENIALS.contains(&code) { Outcome::Denied } else { Outcome::Failed };
    if let Err(error) = log.append(&key, &subject, action, outcome, payload) {
        tracing::error!("audit of a refusal failed: {}", error.code);
    }
}

/// Every message a peer may send, the lowest role that may send it, and what a refusal names. A message
/// that is not here is refused.
fn permit(incoming: &Incoming) -> Option<(Role, Pending)> {
    use Role::{Operator, Owner, Viewer};
    let asked = |role, action: &str, claim: &Subject, operation_id: Option<&String>, resource: Option<String>| {
        let pending =
            Pending { action: action.into(), operation_id: operation_id.cloned(), resource, claim: claim.clone() };
        Some((role, pending))
    };
    // A text that is not a reference may be a value put where the name goes.
    let secret = |reference: &str| SecretRef::parse(reference).map(|_| reference.to_owned());
    let item = |kind: &ItemKind, name: &str| Some(format!("{}/{name}", control::Kind::from(*kind).word()));
    match incoming {
        Incoming::Node(Message::Asking { subject }) => asked(Viewer, "node.asking", subject, None, None),
        Incoming::Node(Message::Events { subject, .. }) => asked(Viewer, "node.events", subject, None, None),
        // Not a read: it takes an operation id. The action is ours, so a peer cannot write what it likes there.
        Incoming::Node(Message::Request { operation_id, operation, subject, .. }) => {
            asked(Owner, "node.request", subject, Some(operation_id), Some(operation.clone()))
        }
        Incoming::Discovery(discovery::Message::Discovery { subject }) => {
            asked(Viewer, "node.discovery_read", subject, None, None)
        }
        // A command line can hold what only some should see, and the patterns that remove secrets miss some.
        Incoming::Processes(processes::Message::Processes { subject }) => {
            asked(Operator, "node.processes_read", subject, None, None)
        }
        Incoming::Apps(apps::Message::Apps { subject, .. }) => asked(Viewer, "node.apps_read", subject, None, None),
        Incoming::Checks(checks_wire::Message::Checks { subject }) => {
            asked(Viewer, "node.checks_read", subject, None, None)
        }
        // Lines can hold what only some should see, and the patterns that remove secrets miss some.
        Incoming::Logs(logs_wire::Message::Logs { subject, source, .. }) => {
            asked(Operator, "node.logs_search", subject, None, Some(logs::resource(source)))
        }
        Incoming::Metrics(metrics::Message::Metrics { subject, .. }) => {
            asked(Viewer, "node.metrics_read", subject, None, None)
        }
        Incoming::Control(wire::Message::Control { subject, .. }) => {
            asked(Viewer, "node.control_read", subject, None, None)
        }
        Incoming::Control(wire::Message::Tasks { subject, .. }) => {
            asked(Viewer, "node.tasks_read", subject, None, None)
        }
        Incoming::Write(write::Message::SetItem { subject, operation_id, kind, name, .. }) => {
            asked(Operator, "node.control_set", subject, Some(operation_id), item(kind, name))
        }
        Incoming::Write(write::Message::RemoveItem { subject, operation_id, kind, name, .. }) => {
            asked(Operator, "node.control_remove", subject, Some(operation_id), item(kind, name))
        }
        Incoming::Write(write::Message::QueueTask { subject, operation_id, operation, .. }) => {
            asked(Operator, "node.task_queue", subject, Some(operation_id), Some(operation.clone()))
        }
        Incoming::Silence(silence::Message::SilenceCheck { subject, operation_id, name, .. }) => {
            asked(Owner, "node.check_silence", subject, Some(operation_id), Some(format!("check/{name}")))
        }
        Incoming::Secret(secret_wire::Message::SetSecret { subject, operation_id, reference, .. }) => {
            asked(Owner, secrets::SET, subject, Some(operation_id), secret(reference))
        }
        Incoming::Secret(secret_wire::Message::DeleteSecret { subject, operation_id, reference, .. }) => {
            asked(Owner, secrets::DELETE, subject, Some(operation_id), secret(reference))
        }
        Incoming::Secret(secret_wire::Message::ListSecrets { subject, .. }) => {
            asked(Owner, "node.secret_list", subject, None, None)
        }
        Incoming::Node(Message::Hello(_) | Message::Refused { .. } | Message::EventBatch { .. })
        | Incoming::Discovery(discovery::Message::DiscoveryReport { .. })
        | Incoming::Processes(processes::Message::ProcessesPage { .. })
        | Incoming::Metrics(metrics::Message::MetricsPage { .. })
        | Incoming::Logs(logs_wire::Message::LogsPage { .. })
        | Incoming::Checks(checks_wire::Message::ChecksReport { .. })
        | Incoming::Apps(apps::Message::AppsPage { .. })
        | Incoming::Control(wire::Message::ControlPage { .. } | wire::Message::TaskPage { .. })
        | Incoming::Write(write::Message::Changed { .. } | write::Message::TaskQueued { .. })
        | Incoming::Silence(silence::Message::CheckSilenced { .. })
        | Incoming::Secret(
            secret_wire::Message::SecretSet { .. }
            | secret_wire::Message::SecretDeleted { .. }
            | secret_wire::Message::SecretList { .. },
        ) => None,
    }
}

async fn converse(
    stream: &mut BufReader<UnixStream>, db: &Mutex<Connection>, gate: &Gate, bus: &Bus, answer_by: Instant,
    peer: &mut Option<Peer>, pending: &mut Option<Pending>,
) -> Result<(), Error> {
    let uid = stream.get_ref().peer_cred().map_err(io_error)?.uid();
    let user = gate.look_up(move || User::from_uid(Uid::from_raw(uid))).await?.ok().flatten();
    let user = user.ok_or_else(|| Error::new("node.unknown_peer"))?;
    let peer = peer.insert(Peer { user: user.name.clone(), role: None });
    peer.role = gate.role(user).await?;

    let theirs = match read(stream).await? {
        Some(Incoming::Node(Message::Hello(theirs))) => theirs,
        // A refusal is never answered.
        Some(Incoming::Node(Message::Refused { .. })) => return Ok(()),
        _ => return Err(Error::new("node.hello_expected")),
    };
    // Only now: closing on a peer that is still writing its Hello could lose it our refusal.
    let Some(role) = peer.role else { return Err(Role::Viewer.missing()) };
    // Ours goes out before the versions are compared, so the peer can tell which side to update.
    let mut hello = Hello::new(concat!("porthmos-node ", env!("CARGO_PKG_VERSION")));
    let capabilities = [
        EVENTS_CAPABILITY,
        wire::CAPABILITY,
        discovery::CAPABILITY,
        write::CAPABILITY,
        metrics::CAPABILITY,
        checks_wire::CAPABILITY,
        apps::CAPABILITY,
        logs_wire::CAPABILITY,
        silence::CAPABILITY,
        processes::CAPABILITY,
    ];
    hello.capabilities.extend(capabilities.map(String::from));
    let secret_capabilities = [secret_wire::CAPABILITY, secret_wire::LIST_CAPABILITY];
    hello.capabilities.extend(gate.secrets().iter().flat_map(|_| secret_capabilities).map(String::from));
    send(stream, &Message::Hello(hello)).await?;
    negotiate(&API_VERSIONS, &theirs)?;

    let mut accepted = false;
    loop {
        // An accepted request has no reply, so a refusal after it would read as its failure: a peer that then
        // says nothing more is closed without one, before the connection's deadline.
        if accepted {
            let Ok(more) = timeout_at(answer_by, stream.fill_buf()).await else { break };
            more.map_err(io_error)?;
        }
        let Some(incoming) = read(stream).await? else { break };
        if matches!(incoming, Incoming::Node(Message::Refused { .. })) {
            break;
        }
        let Some((needed, asked)) = permit(&incoming) else { return Err(Error::new("node.unexpected_message")) };
        let asked = pending.insert(asked);
        check_claim(&asked.claim, &peer.user)?;
        if role < needed {
            return Err(needed.missing());
        }
        let database = || db.lock().expect("no holder of the lock panics");
        match incoming {
            Incoming::Node(Message::Asking { .. }) => *pending = None,
            // No operation exists yet, so an accepted request ends here. `revision` has no rule yet.
            Incoming::Node(Message::Request { operation_id, operation, epoch, .. }) => {
                gate.take_write(uid)?;
                let by = peer.subject();
                let payload = json!({
                    "subject": by.label(), "role": by.roles.first(),
                    "operation_id": operation_id, "resource": operation,
                });
                once(&mut database(), &by, &operation_id, epoch, |_| {
                    handler::append(&gate.log, &by, "node.request", Outcome::Ok, payload)
                })?;
                *pending = None;
                accepted = true;
            }
            // Each of these answers ends the connection: the client asks again on a new one.
            Incoming::Node(Message::Events { boot, after, .. }) => {
                *pending = None;
                let until = answer_by.min(Instant::now() + bus::MAX_WAIT);
                return send(stream, &bus.read(boot.as_deref(), after, until).await).await;
            }
            Incoming::Discovery(_) => {
                *pending = None;
                let answer = discovery::Message::DiscoveryReport { report: latest_discovery(bus) };
                return send_line(stream, discovery::encode(&answer)?).await;
            }
            Incoming::Processes(_) => {
                *pending = None;
                for page in process_pages(bus, uid) {
                    send_line(stream, processes::encode(&page)?).await?;
                }
                return Ok(());
            }
            Incoming::Apps(apps::Message::Apps { after, .. }) => {
                *pending = None;
                let (entries, next) = reconcile::page(&database(), after.as_ref(), PAGE_BYTES)?;
                let page = apps::Message::AppsPage { entries, next };
                return send_line(stream, apps::encode(&page)?).await;
            }
            Incoming::Checks(_) => {
                *pending = None;
                let answer = checks_wire::Message::ChecksReport { report: latest_checks(bus) };
                return send_line(stream, checks_wire::encode(&answer)?).await;
            }
            Incoming::Control(wire::Message::Control { after, .. }) => {
                *pending = None;
                let (revision, items, next) = control::page(&mut database(), after.as_ref(), PAGE_BYTES)?;
                return send_control(stream, &wire::Message::ControlPage { revision, items, next }).await;
            }
            Incoming::Control(wire::Message::Tasks { after, .. }) => {
                *pending = None;
                let (tasks, next) = tasks::page(&database(), after.unwrap_or(0), PAGE_BYTES)?;
                return send_control(stream, &wire::Message::TaskPage { tasks, next }).await;
            }
            Incoming::Logs(question) => {
                // Still pending while it may be refused, so that one is audited.
                let page = logs::search(bus, gate, &peer.subject(), uid, &question, answer_by).await?;
                *pending = None;
                return send_line(stream, logs_wire::encode(&page)?).await;
            }
            Incoming::Metrics(question) => {
                *pending = None;
                let page = metrics_page(bus, &question, answer_by).await?;
                return send_line(stream, metrics::encode(&page)?).await;
            }
            Incoming::Write(message) => {
                // Still pending while it runs: a change that fails is audited as refused.
                gate.take_write(uid)?;
                let answer = apply(&mut database(), gate, &peer.subject(), message)?;
                *pending = None;
                return send_line(stream, write::encode(&answer)?).await;
            }
            Incoming::Silence(silence::Message::SilenceCheck { operation_id, epoch, name, until, .. }) => {
                // Still pending while it runs, as a `Write`.
                gate.take_write(uid)?;
                let by = peer.subject();
                let revision = once(&mut database(), &by, &operation_id, epoch, |entry| {
                    control::silence_in(entry, &gate.log, &by, &name, &until)
                })?;
                *pending = None;
                let answer = silence::Message::CheckSilenced { operation_id, revision };
                return send_line(stream, silence::encode(&answer)?).await;
            }
            Incoming::Secret(secret_wire::Message::ListSecrets { after, .. }) => {
                let secrets = gate.secrets().ok_or_else(|| Error::new("node.unexpected_message"))?;
                let answer = secrets.list(after.as_deref())?;
                *pending = None;
                return send_line(stream, secret_wire::encode(&answer)?).await;
            }
            Incoming::Secret(message) => {
                gate.take_write(uid)?;
                let answer = apply_secret(&mut database(), gate, &peer.subject(), message)?;
                *pending = None;
                return send_line(stream, secret_wire::encode(&answer)?).await;
            }
            // `permit` let none of the others through.
            Incoming::Node(_) | Incoming::Apps(_) | Incoming::Control(_) | Incoming::Silence(_) => {
                return Err(Error::new("node.unexpected_message"));
            }
        }
    }
    Ok(())
}

/// Does `work` once per user and `operation_id`, in one transaction with taking it. There is no control plane to have
/// a term, and taking one from a user would fence every later write out.
fn once<T>(
    db: &mut Connection, by: &Subject, operation_id: &str, epoch: u64,
    work: impl FnOnce(&Transaction) -> Result<T, Error>,
) -> Result<T, Error> {
    if epoch != 0 {
        return Err(Error::new("node.epoch_unsupported"));
    }
    // A user name holds no `:`, so two users' ids never meet.
    store::accept(db, &format!("{}:{operation_id}", by.id), 0, work)
}

/// Makes the change a permitted `write` message asks for, once per `operation_id`, audited in the same step.
fn apply(db: &mut Connection, gate: &Gate, by: &Subject, message: write::Message) -> Result<write::Message, Error> {
    match message {
        write::Message::SetItem { operation_id, epoch, kind, name, body, .. } => {
            let body = serde_json::Value::Object(body).to_string();
            let revision = once(db, by, &operation_id, epoch, |entry| {
                control::change_in(entry, &gate.log, by, kind.into(), &name, Some(&body))
            })?;
            Ok(write::Message::Changed { operation_id, revision })
        }
        write::Message::RemoveItem { operation_id, epoch, kind, name, .. } => {
            let revision = once(db, by, &operation_id, epoch, |entry| {
                control::change_in(entry, &gate.log, by, kind.into(), &name, None)
            })?;
            Ok(write::Message::Changed { operation_id, revision })
        }
        write::Message::QueueTask { operation_id, epoch, operation, .. } => {
            let task = once(db, by, &operation_id, epoch, |entry| tasks::queue_in(entry, &gate.log, by, &operation))?;
            Ok(write::Message::TaskQueued { operation_id, task })
        }
        write::Message::Changed { .. } | write::Message::TaskQueued { .. } => {
            Err(Error::new("node.unexpected_message"))
        }
    }
}

/// `apply` for a `secret` message.
fn apply_secret(
    db: &mut Connection, gate: &Gate, by: &Subject, message: secret_wire::Message,
) -> Result<secret_wire::Message, Error> {
    let secrets = gate.secrets().ok_or_else(|| Error::new("node.unexpected_message"))?;
    match message {
        secret_wire::Message::SetSecret { operation_id, epoch, reference, value, .. } => {
            // `set_in`, not `set`: the caller holds the database's lock.
            let version = once(db, by, &operation_id, epoch, |entry| {
                secrets.set_in(entry, &reference, value.expose().as_bytes(), by)
            })?;
            secrets.audit_done(by, secrets::SET, &reference, Some(&operation_id), Some(version));
            Ok(secret_wire::Message::SecretSet { operation_id, version })
        }
        secret_wire::Message::DeleteSecret { operation_id, epoch, reference, .. } => {
            once(db, by, &operation_id, epoch, |entry| secrets.delete_in(entry, &reference, by))?;
            secrets.audit_done(by, secrets::DELETE, &reference, Some(&operation_id), None);
            Ok(secret_wire::Message::SecretDeleted { operation_id })
        }
        secret_wire::Message::SecretSet { .. }
        | secret_wire::Message::SecretDeleted { .. }
        // `converse` answers this one itself, as it changes nothing.
        | secret_wire::Message::ListSecrets { .. }
        | secret_wire::Message::SecretList { .. } => {
            Err(Error::new("node.unexpected_message"))
        }
    }
}

/// What the discovery module last read. It runs apart from us, so what it says is checked like a peer's.
fn latest_discovery(bus: &Bus) -> Option<Box<discovery::Report>> {
    let report = discovery::decode_report(&bus.report(DISCOVERY)?);
    report
        .map_err(|error| tracing::warn!("module {DISCOVERY} sent a report we cannot read: {}", error.code))
        .ok()
        .map(Box::new)
}

/// The list the discovery module last sent, as `uid` is answered it. Names are put to the users here: the module
/// may not read `/etc/passwd`.
fn process_pages(bus: &Bus, uid: u32) -> Vec<processes::Message> {
    let mut pages = bus.processes().to_vec();
    if pages.is_empty() {
        pages.push(processes::Message::ProcessesPage {
            at: 0,
            uid,
            processes: Vec::new(),
            more: false,
            truncated: false,
            problem: Some("processes.unavailable".into()),
        });
    }
    let users = user_names(&std::fs::read_to_string("/etc/passwd").unwrap_or_default());
    for page in &mut pages {
        if let processes::Message::ProcessesPage { uid: asking, processes, .. } = page {
            *asking = uid;
            for process in processes {
                process.user = users.get(&process.uid).cloned();
            }
        }
    }
    pages
}

/// The first name of each user id, cut as the desktop's probe cuts it.
fn user_names(passwd: &str) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for line in passwd.lines() {
        let mut fields = line.split(':');
        let (Some(name), Some(Ok(uid))) = (fields.next(), fields.nth(1).map(str::parse)) else { continue };
        let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
        if !name.is_empty() {
            names.entry(uid).or_insert(name);
        }
    }
    names
}

/// How the checks module last said its checks stand, checked like `latest_discovery`.
fn latest_checks(bus: &Bus) -> Option<checks_wire::Report> {
    let report = checks_wire::decode_report(&bus.report(CHECKS)?);
    report.map_err(|error| tracing::warn!("module {CHECKS} sent a report we cannot read: {}", error.code)).ok()
}

/// The metrics module's answer. It runs apart from us, so what it says is checked like a peer's.
async fn metrics_page(bus: &Bus, question: &metrics::Message, until: Instant) -> Result<metrics::Message, Error> {
    let unavailable = || Error::new("node.metrics_unavailable");
    let answer = bus.ask(METRICS, &metrics::encode(question)?, until).await.ok_or_else(unavailable)?;
    match metrics::decode(&answer) {
        Ok(page @ metrics::Message::MetricsPage { .. }) => Ok(page),
        _ => Err(unavailable()),
    }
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
    // It may hold a secret value. Sized once, so that growing leaves no copy behind.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_MESSAGE_BYTES + 1));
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
            .or_else(|_| write::decode(&line).map(Incoming::Write))
            .or_else(|_| secret_wire::decode(&line).map(Incoming::Secret))
            .or_else(|_| metrics::decode(&line).map(Incoming::Metrics))
            .or_else(|_| checks_wire::decode(&line).map(Incoming::Checks))
            .or_else(|_| apps::decode(&line).map(Incoming::Apps))
            .or_else(|_| logs_wire::decode(&line).map(Incoming::Logs))
            .or_else(|_| silence::decode(&line).map(Incoming::Silence))
            .or_else(|_| processes::decode(&line).map(Incoming::Processes))
            .map(Some)
            .map_err(|_| error),
    }
}

/// A message of any set.
enum Incoming {
    Node(Message),
    Control(wire::Message),
    Discovery(discovery::Message),
    Write(write::Message),
    Secret(secret_wire::Message),
    Metrics(metrics::Message),
    Checks(checks_wire::Message),
    Apps(apps::Message),
    Logs(logs_wire::Message),
    Silence(silence::Message),
    Processes(processes::Message),
}

fn io_error(error: io::Error) -> Error {
    Error::new("node.connection_failed").cause(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_users_may_use_the_same_operation_id() {
        let mut db = Connection::open_in_memory().unwrap();
        store::MIGRATIONS.iter().for_each(|step| db.execute_batch(step).unwrap());
        let mut run = |user| once(&mut db, &Subject::user(user), "a", 0, |_| Ok(()));
        run("ann").unwrap();
        run("bob").unwrap();
        assert_eq!(run("ann").unwrap_err().code, "node.operation_repeated");
    }
}
