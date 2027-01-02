//! The privileged helper: it runs as root and answers five questions, each for exactly one user. The
//! discovery module may ask which containers Docker has, what the running ones use, which services systemd
//! has and which addresses the interfaces have, without arguments. The logs module may ask the newest lines
//! of one container's log (`containers.logs`), and nothing else. Nothing is changed.
//!
//! systemd holds its socket, open to those users only, and the kernel's peer credentials are checked again
//! here. A request is one line, `{"operation":"containers.list"}`; anything else is refused and audited. Each
//! answer is made from fixed requests: HTTP requests on Docker's socket (the list, and for usage one more for
//! each running container it names), D-Bus calls (`systemd`) or one netlink dump (`netlink`). No program or
//! shell is ever run.
//!
//! The one request with arguments takes a name, two times and a count. The name must be a container's and is
//! only compared with those Docker lists: what goes into a request line is the id Docker gave, and numbers.

use std::{
    collections::{HashMap, VecDeque},
    io,
    os::{
        fd::{FromRawFd, OwnedFd, RawFd},
        unix::net::UnixDatagram,
    },
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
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
/// The user that may ask the questions without arguments.
pub const CALLER: &str = "porthmos-module-discovery";
/// The user that may ask `containers.logs`.
pub const LOGS_CALLER: &str = "porthmos-module-logs";
const DOCKER: &str = "/run/docker.sock";
const CONTAINERS: &str = "containers.list";
const USAGE: &str = "containers.usage";
const SERVICES: &str = "services.list";
const INTERFACES: &str = "interfaces.list";
const LOGS: &str = "containers.logs";
/// The most lines of a log in one answer, and the most kept of one.
pub const MAX_LOG_LINES: u16 = 500;
const MAX_LOG_LINE_BYTES: usize = porthmos_module_logs::CONTAINER_LINE_BYTES;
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
const REQUEST_BYTES: usize = 512;
/// The answer is never larger than what Docker sent, give or take the names of the fields.
const REPLY_BYTES: usize = 2 * DOCKER_BYTES;
/// How long a caller that does not read may hold up an answer.
const SEND_TIME: Duration = Duration::from_secs(5);
/// The module keeps one connection; the rest is room for one that is being replaced.
const MAX_CONNECTIONS: usize = 4;
/// The logs module has its own, so that it cannot take the discovery module's.
const MAX_LOG_CONNECTIONS: usize = 2;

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
    /// Received and sent over all of its networks. Left out for one Docker counts none for, such as one that
    /// shares the server's network.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
}

/// Docker's `stats`, of which only this is read. A container that has just stopped leaves parts out.
#[derive(Deserialize)]
struct Stats {
    cpu_stats: CpuStats,
    memory_stats: MemoryStats,
    /// By interface.
    #[serde(default)]
    networks: HashMap<String, Network>,
}

#[derive(Deserialize)]
struct Network {
    rx_bytes: u64,
    tx_bytes: u64,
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
    /// These four only with `containers.logs`, which needs all of them.
    container: Option<String>,
    since_ns: Option<u64>,
    until_ns: Option<u64>,
    lines: Option<u16>,
}

/// What `containers.logs` asks for, checked.
struct LogQuery {
    container: String,
    since_ns: u64,
    until_ns: u64,
    lines: u16,
}

/// A permitted operation with its arguments, or a refusal's code with the operation it names.
type Asked = (&'static str, Option<LogQuery>);
type Refused = (&'static str, Option<String>);

impl Request {
    /// The operation and its arguments, if this user may ask it just so; else the code of the refusal.
    fn judge(self, logs: bool) -> Result<Asked, Refused> {
        let Self { operation, container, since_ns, until_ns, lines } = self;
        let known = [CONTAINERS, USAGE, SERVICES, INTERFACES, LOGS].into_iter().find(|known| *known == operation);
        let Some(known) = known else { return Err(("helper.unknown_operation", Some(operation))) };
        if (known == LOGS) != logs {
            return Err(("helper.not_allowed", Some(operation)));
        }
        let query = match (container, since_ns, until_ns, lines) {
            (None, None, None, None) if !logs => None,
            (Some(container), Some(since_ns), Some(until_ns), Some(lines))
                if logs
                    && porthmos_api::logs::container_name(&container)
                    && since_ns <= until_ns
                    && (1..=MAX_LOG_LINES).contains(&lines) =>
            {
                Some(LogQuery { container, since_ns, until_ns, lines })
            }
            _ => return Err(("helper.bad_request", None)),
        };
        Ok((known, query))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reply {
    Containers(Vec<Container>),
    Usage(Vec<Usage>),
    Services(Services),
    Addresses(Vec<Address>),
    /// Lines of a container's log, oldest first, each starting with Docker's time.
    Logs(Vec<String>),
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

/// The users it answers, by id.
#[derive(Clone, Copy, Debug)]
pub struct Callers {
    pub discovery: u32,
    /// Absent where there is no such user.
    pub logs: Option<u32>,
}

/// The `count` descriptors systemd passed to this process.
pub(crate) fn passed() -> io::Result<Vec<OwnedFd>> {
    let number = |name| std::env::var(name).ok().and_then(|value| value.parse::<u32>().ok());
    let count = match (number("LISTEN_PID"), number("LISTEN_FDS")) {
        (Some(pid), Some(count @ 1..=2)) if pid == std::process::id() => count,
        _ => return Err(io::Error::other("no socket was passed: this is started by systemd")),
    };
    // SAFETY: systemd opened these for this process alone, and this is called once, at its start.
    Ok((0..count).map(|at| unsafe { OwnedFd::from_raw_fd(PASSED + at as RawFd) }).collect())
}

/// Serves on the sockets systemd passes, for ever, writing refusals to `audit`.
pub async fn run(audit: &Path) -> io::Result<std::convert::Infallible> {
    let user =
        |name| nix::unistd::User::from_name(name)?.ok_or_else(|| io::Error::other(format!("there is no user {name}")));
    let callers = Callers { discovery: user(CALLER)?.uid.as_raw(), logs: Some(user(LOGS_CALLER)?.uid.as_raw()) };
    let mut passed = passed()?.into_iter();
    let listener = std::os::unix::net::UnixListener::from(passed.next().expect("at least one was passed"));
    listener.local_addr().map_err(|_| io::Error::other("the first socket passed is not a Unix socket"))?;
    listener.set_nonblocking(true)?;
    // Missing only while a socket unit from before it is still running; addresses are then unavailable.
    let routes = passed.next().map(UnixDatagram::from);
    let log = AuditLog::open(audit, chrono::Utc::now).map_err(io::Error::other)?;
    let listener = UnixListener::from_std(listener)?;
    let sources = Sources { docker: DOCKER.into(), bus: systemd::BUS.into(), routes };
    serve(listener, callers, sources, Refusals::new(log)).await
}

/// Answers `callers` from `sources`, and refuses everyone else.
pub async fn serve<T>(listener: UnixListener, callers: Callers, sources: Sources, log: Refusals) -> T {
    let sources = Arc::new(sources);
    // One question at a time for each, however often we are asked: neither waits for the other's.
    let share = |connections| (Arc::new(Semaphore::new(connections)), Arc::new(Semaphore::new(1)));
    let (discovery, logs) = (share(MAX_CONNECTIONS), share(MAX_LOG_CONNECTIONS));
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
        let asks_logs = uid.is_some() && uid == callers.logs;
        if uid != Some(callers.discovery) && !asks_logs {
            refuse(&log, uid, "helper.caller_refused", None);
            continue;
        }
        let (slots, turn) = if asks_logs { &logs } else { &discovery };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            refuse(&log, uid, "helper.busy", None);
            continue;
        };
        let (sources, log, turn) = (sources.clone(), log.clone(), turn.clone());
        tokio::spawn(async move {
            converse(stream, uid, asks_logs, &sources, &turn, &log).await;
            drop(slot);
        });
    }
}

/// Answers one request after another until the caller leaves or asks for something else.
async fn converse(
    stream: UnixStream, uid: Option<u32>, logs: bool, sources: &Sources, turn: &Semaphore, log: &Refusals,
) {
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
            Ok(request) => request.judge(logs),
            Err(_) => Err(("helper.bad_request", None)),
        };
        let reply = match asked {
            Ok((operation, query)) => {
                let container = query.as_ref().map(|query| query.container.clone());
                let _turn = turn.acquire().await.expect("the semaphore is never closed");
                let reply = answer(operation, query, sources).await.unwrap_or_else(|(code, why)| {
                    tracing::warn!("cannot answer {operation}: {why}");
                    audit(log, uid, code, None, Outcome::Failed);
                    Reply::Error(code.into())
                });
                // The one request that says what it wants is written down before its lines leave, or they stay.
                // Only a container that exists gets here, so made-up names take no allowance.
                match reply {
                    Reply::Logs(_) if !audit(log, uid, "helper.log_read", container, Outcome::Ok) => {
                        Reply::Error("helper.logs_unavailable".into())
                    }
                    reply => reply,
                }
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

/// The answer to one of the five operations, or the code that says it could not be had.
async fn answer(
    operation: &str, query: Option<LogQuery>, sources: &Sources,
) -> Result<Reply, (&'static str, io::Error)> {
    if let Some(query) = query {
        let read = timeout(DOCKER_TIME, logs(&sources.docker, &query)).await;
        return match read.map_err(io::Error::from).and_then(|read| read) {
            Ok(Some(lines)) => Ok(Reply::Logs(lines)),
            Ok(None) => Err(("helper.no_container", io::Error::other("there is no such container"))),
            Err(why) if why.kind() == io::ErrorKind::TimedOut => Err(("helper.logs_too_slow", why)),
            Err(why) => Err(("helper.logs_unavailable", why)),
        };
    }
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

/// What is not answered, and each read of a log, goes into the audit log, as far as `log` allows one peer.
/// `false` when it could not be written.
fn audit(log: &Refusals, uid: Option<u32>, code: &str, operation: Option<String>, outcome: Outcome) -> bool {
    let caller = uid.map_or_else(|| "uid:unknown".into(), |uid| format!("uid:{uid}"));
    let subject = Subject::new(SubjectKind::System, &caller);
    // A source that is down has a share of its own: it must not use up the one for refusals. So has each
    // container read, so that reads of one never leave another unnamed.
    let peer = match (outcome, &operation) {
        (Outcome::Failed, _) => code.to_owned(),
        (Outcome::Ok, Some(container)) => format!("{caller} {container}"),
        _ => caller.clone(),
    };
    let payload = json!({ "uid": uid, "code": code, "operation": operation });
    let written = log.append(&peer, &subject, "helper.request", outcome, payload);
    written.inspect_err(|error| tracing::error!("audit of a request failed: {}", error.code)).is_ok()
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
            let Stats { cpu_stats, memory_stats, networks } = serde_json::from_slice(&body)?;
            let (Some(system_ns), Some(memory)) = (cpu_stats.system_cpu_usage, memory_stats.usage) else { continue };
            let total = |count: fn(&Network) -> u64| networks.values().map(count).reduce(u64::saturating_add);
            used.push(Usage {
                id,
                cpu_ns: cpu_stats.cpu_usage.total_usage,
                system_ns,
                cpus: cpu_stats.online_cpus.unwrap_or(1),
                memory_bytes: memory.saturating_sub(memory_stats.stats.map_or(0, |parts| parts.inactive_file)),
                rx_bytes: total(|network| network.rx_bytes),
                tx_bytes: total(|network| network.tx_bytes),
            });
        }
        Ok(used)
    })
    .await?
}

/// Splits what Docker sends into lines, keeping the newest `most` and the start of each.
struct Tail {
    most: usize,
    lines: VecDeque<String>,
    line: Vec<u8>,
}

impl Tail {
    fn push(&mut self, mut bytes: &[u8]) {
        while let Some(end) = bytes.iter().position(|byte| *byte == b'\n') {
            self.part(&bytes[..end]);
            self.end();
            bytes = &bytes[end + 1..];
        }
        self.part(bytes);
    }

    fn part(&mut self, bytes: &[u8]) {
        let room = MAX_LOG_LINE_BYTES - self.line.len();
        self.line.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    fn end(&mut self) {
        if self.lines.len() == self.most {
            self.lines.pop_front();
        }
        let line = String::from_utf8_lossy(&self.line);
        // A byte that was not text grew to three: keep to the bound.
        let mut end = line.len().min(MAX_LOG_LINE_BYTES);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        self.lines.push_back(line[..end].into());
        self.line.clear();
    }
}

/// The newest lines the query asks for, or `None` when Docker lists no container of that name.
async fn logs(docker: &Path, query: &LogQuery) -> io::Result<Option<Vec<String>>> {
    let Some(container) = list(docker).await?.into_iter().find(|listed| listed.name == query.container) else {
        return Ok(None);
    };
    let id = container.id;
    if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(io::Error::other("Docker gave an id that is not one"));
    }
    let time = |ns: u64| format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000);
    // Docker takes the `tail` first and only then drops what is past `until`, which would leave nothing of an
    // older time. So it is asked for the newest only when the time asked about runs up to now; for an older one
    // it sends all of it, and only the newest are kept here, within the time limit.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?;
    let upto = if u128::from(query.until_ns) >= now.as_nanos() {
        format!("tail={}", query.lines)
    } else {
        format!("until={}&tail=all", time(query.until_ns))
    };
    let request = format!(
        "GET /containers/{id}/logs?stdout=1&stderr=1&timestamps=1&since={}&{upto} HTTP/1.0\r\nHost: docker\r\n\r\n",
        time(query.since_ns),
    );
    let mut stream = UnixStream::connect(docker).await?;
    stream.write_all(request.as_bytes()).await?;
    let mut stream = BufReader::new(stream);

    let mut head = Vec::new();
    loop {
        let before = head.len();
        if (&mut stream).take(8192).read_until(b'\n', &mut head).await? == 0 || head.len() > 8192 {
            return Err(io::Error::other("not an HTTP answer"));
        }
        if &head[before..] == b"\r\n" {
            break;
        }
    }
    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
    if !head.starts_with("http/1.0 200 ") && !head.starts_with("http/1.1 200 ") {
        return Err(io::Error::other("Docker did not say 200"));
    }
    // A container with a terminal has one stream; any other has the two, in frames.
    let framed = head.contains("application/vnd.docker.multiplexed-stream");
    if !framed && !head.contains("application/vnd.docker.raw-stream") {
        return Err(io::Error::other("an answer of a kind not known: Docker is too old"));
    }

    let mut tail = Tail { most: query.lines.into(), lines: VecDeque::new(), line: Vec::new() };
    let mut chunk = vec![0; 8192];
    let mut left = 0;
    loop {
        if framed && left == 0 {
            if stream.fill_buf().await?.is_empty() {
                break;
            }
            let mut frame = [0; 8];
            stream.read_exact(&mut frame).await?;
            left = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
            continue;
        }
        let want = if framed { left.min(chunk.len()) } else { chunk.len() };
        let read = stream.read(&mut chunk[..want]).await?;
        if read == 0 {
            break;
        }
        left = left.saturating_sub(read);
        tail.push(&chunk[..read]);
    }
    if !tail.line.is_empty() {
        tail.end();
    }
    Ok(Some(tail.lines.into()))
}

/// The discovery module's connection, made before it shut itself in (`module::run_discovery`).
pub struct Client(Option<BufReader<UnixStream>>);

impl Client {
    pub fn new(stream: UnixStream) -> Self {
        Self(Some(BufReader::new(stream)))
    }

    /// Returns once the helper has closed the connection, for one that is idle for long: nothing else would
    /// say so before the next question. It says nothing unasked, so whatever arrives is the end.
    pub async fn closed(&self) {
        let Some(stream) = &self.0 else { return };
        loop {
            if stream.get_ref().readable().await.is_err() {
                return;
            }
            match stream.get_ref().try_read(&mut [0]) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                _ => return,
            }
        }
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

    /// The newest lines of a container's log between two times, oldest first. `helper.no_container`,
    /// `helper.logs_too_slow` and `helper.logs_unavailable` leave the connection usable. Only the logs module is answered.
    pub async fn logs(
        &mut self, container: &str, since_ns: u64, until_ns: u64, lines: u16,
    ) -> Result<Vec<String>, Error> {
        let request = json!({
            "operation": LOGS, "container": container, "since_ns": since_ns, "until_ns": until_ns, "lines": lines,
        });
        match self
            .exchange(&request.to_string(), &["helper.logs_unavailable", "helper.logs_too_slow", "helper.no_container"])
            .await?
        {
            Reply::Logs(lines) => Ok(lines),
            _ => Err(self.lost()),
        }
    }

    async fn ask(&mut self, operation: &str, unavailable: &'static str) -> Result<Reply, Error> {
        self.exchange(&format!("{{\"operation\":\"{operation}\"}}"), &[unavailable]).await
    }

    /// Sends one request. An answer of one of the `usable` errors leaves the connection as it was.
    async fn exchange(&mut self, request: &str, usable: &[&'static str]) -> Result<Reply, Error> {
        let lost = || Error::new("helper.disconnected");
        // Out of `self` while in use, so a half-read answer is never taken for the next one.
        let mut stream = self.0.take().ok_or_else(lost)?;
        stream.write_all(format!("{request}\n").as_bytes()).await.map_err(|_| lost())?;
        let mut line = Vec::new();
        let mut capped = (&mut stream).take(REPLY_BYTES as u64);
        capped.read_until(b'\n', &mut line).await.map_err(|_| lost())?;
        if line.last() != Some(&b'\n') {
            return Err(lost());
        }
        match serde_json::from_slice(&line).map_err(|_| lost())? {
            Reply::Error(code) => match usable.iter().find(|usable| **usable == code) {
                Some(&code) => {
                    self.0 = Some(stream);
                    Err(Error::new(code))
                }
                None => Err(lost()),
            },
            reply => {
                self.0 = Some(stream);
                Ok(reply)
            }
        }
    }
}
