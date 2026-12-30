//! The privileged helper: it runs as root and answers four questions, without arguments, for exactly one
//! user. The discovery module may ask which containers Docker has, what the running ones use, which services
//! systemd has and which addresses the interfaces have; nothing else can be asked, and nothing is changed.
//!
//! systemd holds its socket, open to that user only, and the kernel's peer credentials are checked again
//! here. A request is one line, `{"operation":"containers.list"}`; anything else is refused and audited. Each
//! answer is made from fixed requests: HTTP requests on Docker's socket (the list, and for usage one more for
//! each running container it names), D-Bus calls (`systemd`) or one netlink dump (`netlink`). No program or
//! shell is ever run.

use std::{
    io,
    os::{
        fd::{FromRawFd, OwnedFd, RawFd},
        unix::net::UnixDatagram,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_ops::{Subject, SubjectKind};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    time::{sleep, timeout},
};

use crate::refusals::Refusals;

mod netlink;
mod systemd;

pub use netlink::Address;
pub use systemd::{Services, Unit, UnitFile};

/// Where the helper listens.
pub const SOCKET: &str = "/run/porthmos-helper.sock";
/// The only user it answers.
pub const CALLER: &str = "porthmos-module-discovery";
const DOCKER: &str = "/run/docker.sock";
const CONTAINERS: &str = "containers.list";
const USAGE: &str = "containers.usage";
const SERVICES: &str = "services.list";
const INTERFACES: &str = "interfaces.list";
/// The first descriptor systemd passes.
const PASSED: RawFd = 3;
/// HTTP/1.0, so the answer is not chunked and ends with the connection. No API version: a Docker release
/// drops old ones, and the fields read here are in all of them.
const DOCKER_REQUEST: &[u8] = b"GET /containers/json?all=true HTTP/1.0\r\nHost: docker\r\n\r\n";
/// shortcut: some thousands of containers; page the list if a server ever has more.
const DOCKER_BYTES: usize = 4 << 20;
/// shortcut: the running ones past this go without figures; a report holds no more containers either.
const MAX_USAGE: usize = 256;
/// Well under the module's watchdog and a handler's deadline. systemd is given the same.
const DOCKER_TIME: Duration = Duration::from_secs(5);
const REQUEST_BYTES: usize = 256;
/// The answer is never larger than what Docker sent, give or take the names of the fields.
const REPLY_BYTES: usize = 2 * DOCKER_BYTES;
/// How long a caller that does not read may hold up an answer.
const SEND_TIME: Duration = Duration::from_secs(5);
/// The module keeps one connection; the rest is room for one that is being replaced.
const MAX_CONNECTIONS: usize = 4;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: Vec<Port>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Port {
    /// The host address it is published on, if it is.
    pub ip: Option<String>,
    pub private: u16,
    pub public: Option<u16>,
    pub protocol: String,
}

/// What a running container has used, as Docker counts it. Only a difference between two says how busy it is.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub id: String,
    /// CPU time it has had, in nanoseconds.
    pub cpu_ns: u64,
    /// CPU time all of the server has had, in nanoseconds, and across how many CPUs.
    pub system_ns: u64,
    pub cpus: u32,
    /// Without the file cache the kernel can take back, as `docker stats` counts it.
    pub memory_bytes: u64,
}

/// Docker's `stats`, of which only this is read. A container that has just stopped leaves parts out.
#[derive(Deserialize)]
struct Stats {
    cpu_stats: CpuStats,
    memory_stats: MemoryStats,
}

#[derive(Deserialize)]
struct CpuStats {
    cpu_usage: CpuUsage,
    system_cpu_usage: Option<u64>,
    online_cpus: Option<u32>,
}

#[derive(Deserialize)]
struct CpuUsage {
    total_usage: u64,
}

#[derive(Deserialize)]
struct MemoryStats {
    usage: Option<u64>,
    stats: Option<MemoryParts>,
}

#[derive(Deserialize)]
struct MemoryParts {
    #[serde(default)]
    inactive_file: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reply {
    Containers(Vec<Container>),
    Usage(Vec<Usage>),
    Services(Services),
    Addresses(Vec<Address>),
    /// A code.
    Error(String),
}

/// What Docker says, of which only this is read: not the labels, the command line or the environment.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Listed {
    id: String,
    names: Option<Vec<String>>,
    image: String,
    state: String,
    status: String,
    ports: Option<Vec<ListedPort>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ListedPort {
    #[serde(rename = "IP")]
    ip: Option<String>,
    private_port: u16,
    public_port: Option<u16>,
    r#type: String,
}

impl From<Listed> for Container {
    fn from(listed: Listed) -> Self {
        let name = listed.names.into_iter().flatten().next().unwrap_or_default();
        let ports = listed.ports.into_iter().flatten().map(|port| Port {
            ip: port.ip,
            private: port.private_port,
            public: port.public_port,
            protocol: port.r#type,
        });
        Self {
            id: listed.id,
            name: name.strip_prefix('/').map(str::to_owned).unwrap_or(name),
            image: listed.image,
            state: listed.state,
            status: listed.status,
            ports: ports.collect(),
        }
    }
}

/// Where the answers come from.
pub struct Sources {
    /// Docker's socket.
    pub docker: PathBuf,
    /// The system D-Bus.
    pub bus: PathBuf,
    /// A netlink route socket in the host's network namespace.
    pub routes: Option<UnixDatagram>,
}

/// The `count` descriptors systemd passed to this process.
fn passed() -> io::Result<Vec<OwnedFd>> {
    let number = |name| std::env::var(name).ok().and_then(|value| value.parse::<u32>().ok());
    let count = match (number("LISTEN_PID"), number("LISTEN_FDS")) {
        (Some(pid), Some(count @ 1..=2)) if pid == std::process::id() => count,
        _ => return Err(io::Error::other("no socket was passed: the helper is started by systemd")),
    };
    // SAFETY: systemd opened these for this process alone, and this is called once, at its start.
    Ok((0..count).map(|at| unsafe { OwnedFd::from_raw_fd(PASSED + at as RawFd) }).collect())
}

/// Serves on the sockets systemd passes, for ever, writing refusals to `audit`.
pub async fn run(audit: &Path) -> io::Result<std::convert::Infallible> {
    let caller =
        nix::unistd::User::from_name(CALLER)?.ok_or_else(|| io::Error::other(format!("there is no user {CALLER}")))?;
    let mut passed = passed()?.into_iter();
    let listener = std::os::unix::net::UnixListener::from(passed.next().expect("at least one was passed"));
    listener.local_addr().map_err(|_| io::Error::other("the first socket passed is not a Unix socket"))?;
    listener.set_nonblocking(true)?;
    // Missing only while a socket unit from before it is still running; addresses are then unavailable.
    let routes = passed.next().map(UnixDatagram::from);
    let log = AuditLog::open(audit, chrono::Utc::now).map_err(io::Error::other)?;
    let listener = UnixListener::from_std(listener)?;
    let sources = Sources { docker: DOCKER.into(), bus: systemd::BUS.into(), routes };
    serve(listener, caller.uid.as_raw(), sources, Refusals::new(log)).await
}

/// Answers the user `caller` from `sources`, and refuses everyone else.
pub async fn serve<T>(listener: UnixListener, caller: u32, sources: Sources, log: Refusals) -> T {
    let sources = Arc::new(sources);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // One question at a time, however often we are asked.
    let turn = Arc::new(Semaphore::new(1));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!("accept failed: {error}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Judged before it can take a slot from the caller.
        let uid = stream.peer_cred().map(|peer| peer.uid()).ok();
        if uid != Some(caller) {
            refuse(&log, uid, "helper.caller_refused", None);
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            refuse(&log, uid, "helper.busy", None);
            continue;
        };
        let (sources, log, turn) = (sources.clone(), log.clone(), turn.clone());
        tokio::spawn(async move {
            converse(stream, uid, &sources, &turn, &log).await;
            drop(slot);
        });
    }
}

/// Answers one request after another until the caller leaves or asks for something else.
async fn converse(stream: UnixStream, uid: Option<u32>, sources: &Sources, turn: &Semaphore, log: &Refusals) {
    let mut stream = BufReader::new(stream);
    loop {
        let mut line = Vec::new();
        let mut capped = (&mut stream).take(REQUEST_BYTES as u64 + 1);
        if !matches!(capped.read_until(b'\n', &mut line).await, Ok(1..)) {
            return;
        }
        let asked = match serde_json::from_slice::<Request>(&line) {
            // `take` leaves a longer line without its end.
            _ if line.last() != Some(&b'\n') => Err(("helper.bad_request", None)),
            Ok(request) => match request.operation.as_str() {
                CONTAINERS => Ok(CONTAINERS),
                USAGE => Ok(USAGE),
                SERVICES => Ok(SERVICES),
                INTERFACES => Ok(INTERFACES),
                _ => Err(("helper.unknown_operation", Some(request.operation))),
            },
            Err(_) => Err(("helper.bad_request", None)),
        };
        let reply = match asked {
            Ok(operation) => {
                let _turn = turn.acquire().await.expect("the semaphore is never closed");
                answer(operation, sources).await.unwrap_or_else(|(code, why)| {
                    tracing::warn!("cannot answer {operation}: {why}");
                    audit(log, uid, code, None, Outcome::Failed);
                    Reply::Error(code.into())
                })
            }
            Err((code, operation)) => {
                refuse(log, uid, code, operation);
                let _ = send(&mut stream, &Reply::Error(code.into())).await;
                return;
            }
        };
        if send(&mut stream, &reply).await.is_err() {
            return;
        }
    }
}

/// The answer to one of the four operations, or the code that says it could not be had.
async fn answer(operation: &str, sources: &Sources) -> Result<Reply, (&'static str, io::Error)> {
    match operation {
        CONTAINERS => {
            containers(&sources.docker).await.map(Reply::Containers).map_err(|why| ("helper.docker_unavailable", why))
        }
        USAGE => usage(&sources.docker).await.map(Reply::Usage).map_err(|why| ("helper.usage_unavailable", why)),
        SERVICES => timeout(DOCKER_TIME, systemd::services(&sources.bus))
            .await
            .map_err(io::Error::from)
            .and_then(|listed| listed)
            .map(Reply::Services)
            .map_err(|why| ("helper.services_unavailable", why)),
        _ => sources
            .routes
            .as_ref()
            .ok_or_else(|| io::Error::other("no netlink socket was passed"))
            .and_then(netlink::addresses)
            .map(Reply::Addresses)
            .map_err(|why| ("helper.interfaces_unavailable", why)),
    }
}

async fn send(stream: &mut BufReader<UnixStream>, reply: &Reply) -> io::Result<()> {
    let mut line = serde_json::to_vec(reply)?;
    line.push(b'\n');
    timeout(SEND_TIME, stream.write_all(&line)).await?
}

fn refuse(log: &Refusals, uid: Option<u32>, code: &str, operation: Option<String>) {
    audit(log, uid, code, operation, Outcome::Denied);
}

/// What is not answered goes into the audit log, as far as `log` allows one peer.
fn audit(log: &Refusals, uid: Option<u32>, code: &str, operation: Option<String>, outcome: Outcome) {
    let caller = uid.map_or_else(|| "uid:unknown".into(), |uid| format!("uid:{uid}"));
    let subject = Subject::new(SubjectKind::System, &caller);
    // A source that is down has a share of its own: it must not use up the one for refusals.
    let peer = if outcome == Outcome::Failed { code } else { &caller };
    let payload = json!({ "uid": uid, "code": code, "operation": operation });
    if let Err(error) = log.append(peer, &subject, "helper.request", outcome, payload) {
        tracing::error!("audit of a refusal failed: {}", error.code);
    }
}

/// The body of Docker's answer to one fixed request, within a limit of size. `None` when it does not say 200.
async fn get(docker: &Path, request: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut stream = UnixStream::connect(docker).await?;
    stream.write_all(request).await?;
    let mut answer = Vec::new();
    stream.take(DOCKER_BYTES as u64 + 1).read_to_end(&mut answer).await?;
    if answer.len() > DOCKER_BYTES {
        return Err(io::Error::other("the answer is too large"));
    }
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n");
    let end = end.ok_or_else(|| io::Error::other("not an HTTP answer"))?;
    let status = answer.split(|byte| *byte == b'\r').next().unwrap_or_default();
    let ok = status.starts_with(b"HTTP/1.0 200 ") || status.starts_with(b"HTTP/1.1 200 ");
    Ok(ok.then(|| answer.split_off(end + 4)))
}

async fn list(docker: &Path) -> io::Result<Vec<Container>> {
    let body = get(docker, DOCKER_REQUEST).await?.ok_or_else(|| io::Error::other("Docker did not say 200"))?;
    let listed: Vec<Listed> = serde_json::from_slice(&body)?;
    Ok(listed.into_iter().map(Container::from).collect())
}

/// Asks Docker, within a limit of size and of time.
async fn containers(docker: &Path) -> io::Result<Vec<Container>> {
    timeout(DOCKER_TIME, list(docker)).await?
}

/// What each running container has used. All within one limit of time, or nothing.
async fn usage(docker: &Path) -> io::Result<Vec<Usage>> {
    timeout(DOCKER_TIME, async {
        let mut used = Vec::new();
        // An id goes into a request line, so only what Docker's ids are made of may.
        let running = list(docker).await?.into_iter().filter(|container| {
            container.state == "running"
                && !container.id.is_empty()
                && container.id.bytes().all(|b| b.is_ascii_hexdigit())
        });
        for Container { id, .. } in running.take(MAX_USAGE) {
            // `one-shot`: the counters as they are, without Docker waiting a second to compare.
            let request =
                format!("GET /containers/{id}/stats?stream=false&one-shot=true HTTP/1.0\r\nHost: docker\r\n\r\n");
            // One that has gone since it was listed has nothing to say.
            let Some(body) = get(docker, request.as_bytes()).await? else { continue };
            let Stats { cpu_stats, memory_stats } = serde_json::from_slice(&body)?;
            let (Some(system_ns), Some(memory)) = (cpu_stats.system_cpu_usage, memory_stats.usage) else { continue };
            used.push(Usage {
                id,
                cpu_ns: cpu_stats.cpu_usage.total_usage,
                system_ns,
                cpus: cpu_stats.online_cpus.unwrap_or(1),
                memory_bytes: memory.saturating_sub(memory_stats.stats.map_or(0, |parts| parts.inactive_file)),
            });
        }
        Ok(used)
    })
    .await?
}

/// The discovery module's connection, made before it shut itself in (`module::run_discovery`).
pub struct Client(Option<BufReader<UnixStream>>);

impl Client {
    pub fn new(stream: UnixStream) -> Self {
        Self(Some(BufReader::new(stream)))
    }

    /// The containers Docker has, running or not.
    ///
    /// `helper.docker_unavailable` leaves the connection usable. After any other error, or a call that was
    /// dropped before it ended, it is gone for good (`helper.disconnected`): end the module, and systemd
    /// starts it again with a new one.
    pub async fn containers(&mut self) -> Result<Vec<Container>, Error> {
        match self.ask(CONTAINERS, "helper.docker_unavailable").await? {
            Reply::Containers(containers) => Ok(containers),
            _ => Err(self.lost()),
        }
    }

    /// What the running containers have used. `helper.usage_unavailable` leaves the connection usable.
    pub async fn usage(&mut self) -> Result<Vec<Usage>, Error> {
        match self.ask(USAGE, "helper.usage_unavailable").await? {
            Reply::Usage(usage) => Ok(usage),
            _ => Err(self.lost()),
        }
    }

    /// systemd's services. `helper.services_unavailable` leaves the connection usable, as in `containers`.
    pub async fn services(&mut self) -> Result<Services, Error> {
        match self.ask(SERVICES, "helper.services_unavailable").await? {
            Reply::Services(services) => Ok(services),
            _ => Err(self.lost()),
        }
    }

    /// The interfaces' addresses. `helper.interfaces_unavailable` leaves the connection usable.
    pub async fn addresses(&mut self) -> Result<Vec<Address>, Error> {
        match self.ask(INTERFACES, "helper.interfaces_unavailable").await? {
            Reply::Addresses(addresses) => Ok(addresses),
            _ => Err(self.lost()),
        }
    }

    /// The connection is not to be used again.
    fn lost(&mut self) -> Error {
        self.0 = None;
        Error::new("helper.disconnected")
    }

    async fn ask(&mut self, operation: &str, unavailable: &'static str) -> Result<Reply, Error> {
        let lost = || Error::new("helper.disconnected");
        // Out of `self` while in use, so a half-read answer is never taken for the next one.
        let mut stream = self.0.take().ok_or_else(lost)?;
        let request = format!("{{\"operation\":\"{operation}\"}}\n");
        stream.write_all(request.as_bytes()).await.map_err(|_| lost())?;
        let mut line = Vec::new();
        let mut capped = (&mut stream).take(REPLY_BYTES as u64);
        capped.read_until(b'\n', &mut line).await.map_err(|_| lost())?;
        if line.last() != Some(&b'\n') {
            return Err(lost());
        }
        match serde_json::from_slice(&line).map_err(|_| lost())? {
            Reply::Error(code) if code != unavailable => Err(lost()),
            reply => {
                self.0 = Some(stream);
                match reply {
                    Reply::Error(_) => Err(Error::new(unavailable)),
                    reply => Ok(reply),
                }
            }
        }
    }
}
