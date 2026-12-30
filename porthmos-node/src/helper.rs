//! The privileged helper: it runs as root and does exactly one thing for exactly one user. The discovery
//! module may ask it which containers Docker has; nothing else can be asked, and nothing is changed.
//!
//! systemd holds its socket, open to that user only, and the kernel's peer credentials are checked again
//! here. A request is one line, `{"operation":"containers.list"}`; anything else is refused and audited. The
//! answer is made from one fixed HTTP request on Docker's socket. No program or shell is ever run.

use std::{
    io,
    os::fd::AsFd,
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

/// Where the helper listens.
pub const SOCKET: &str = "/run/porthmos-helper.sock";
/// The only user it answers.
pub const CALLER: &str = "porthmos-module-discovery";
const DOCKER: &str = "/run/docker.sock";
const OPERATION: &str = "containers.list";
/// HTTP/1.0, so the answer is not chunked and ends with the connection. No API version: a Docker release
/// drops old ones, and the fields read here are in all of them.
const DOCKER_REQUEST: &[u8] = b"GET /containers/json?all=true HTTP/1.0\r\nHost: docker\r\n\r\n";
/// shortcut: some thousands of containers; page the list if a server ever has more.
const DOCKER_BYTES: usize = 4 << 20;
/// Well under the module's watchdog and a handler's deadline.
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reply {
    Containers(Vec<Container>),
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

/// Serves on the socket systemd passes as stdin, for ever, writing refusals to `audit`.
pub async fn run(audit: &Path) -> io::Result<std::convert::Infallible> {
    let caller =
        nix::unistd::User::from_name(CALLER)?.ok_or_else(|| io::Error::other(format!("there is no user {CALLER}")))?;
    let listener = std::os::unix::net::UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?);
    listener.local_addr().map_err(|_| io::Error::other("stdin is not a socket: the helper is started by systemd"))?;
    listener.set_nonblocking(true)?;
    let log = AuditLog::open(audit, chrono::Utc::now).map_err(io::Error::other)?;
    let listener = UnixListener::from_std(listener)?;
    serve(listener, caller.uid.as_raw(), DOCKER.into(), Refusals::new(log)).await
}

/// Answers the user `caller` from the Docker at `docker`, and refuses everyone else.
pub async fn serve<T>(listener: UnixListener, caller: u32, docker: PathBuf, log: Refusals) -> T {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    // One question to Docker at a time, however often we are asked.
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
        let (docker, log, turn) = (docker.clone(), log.clone(), turn.clone());
        tokio::spawn(async move {
            converse(stream, uid, &docker, &turn, &log).await;
            drop(slot);
        });
    }
}

/// Answers one request after another until the caller leaves or asks for something else.
async fn converse(stream: UnixStream, uid: Option<u32>, docker: &Path, turn: &Semaphore, log: &Refusals) {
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
            Ok(request) if request.operation == OPERATION => Ok(()),
            Ok(request) => Err(("helper.unknown_operation", Some(request.operation))),
            Err(_) => Err(("helper.bad_request", None)),
        };
        let reply = match asked {
            Ok(()) => {
                let _turn = turn.acquire().await.expect("the semaphore is never closed");
                match containers(docker).await {
                    Ok(containers) => Reply::Containers(containers),
                    Err(why) => {
                        tracing::warn!("cannot list containers: {why}");
                        audit(log, uid, "helper.docker_unavailable", None, Outcome::Failed);
                        Reply::Error("helper.docker_unavailable".into())
                    }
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
    // Docker being down has a share of its own: it must not use up the one for refusals.
    let peer = if outcome == Outcome::Failed { "docker" } else { &caller };
    let payload = json!({ "uid": uid, "code": code, "operation": operation });
    if let Err(error) = log.append(peer, &subject, "helper.request", outcome, payload) {
        tracing::error!("audit of a refusal failed: {}", error.code);
    }
}

/// Asks Docker, within a limit of size and of time.
async fn containers(docker: &Path) -> io::Result<Vec<Container>> {
    let answer = timeout(DOCKER_TIME, async {
        let mut stream = UnixStream::connect(docker).await?;
        stream.write_all(DOCKER_REQUEST).await?;
        let mut answer = Vec::new();
        stream.take(DOCKER_BYTES as u64 + 1).read_to_end(&mut answer).await?;
        io::Result::Ok(answer)
    })
    .await??;
    if answer.len() > DOCKER_BYTES {
        return Err(io::Error::other("the answer is too large"));
    }
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n");
    let end = end.ok_or_else(|| io::Error::other("not an HTTP answer"))?;
    let status = answer.split(|byte| *byte == b'\r').next().unwrap_or_default();
    if !(status.starts_with(b"HTTP/1.0 200 ") || status.starts_with(b"HTTP/1.1 200 ")) {
        return Err(io::Error::other("Docker did not say 200"));
    }
    let listed: Vec<Listed> = serde_json::from_slice(&answer[end + 4..])?;
    Ok(listed.into_iter().map(Container::from).collect())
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
        let lost = || Error::new("helper.disconnected");
        // Out of `self` while in use, so a half-read answer is never taken for the next one.
        let mut stream = self.0.take().ok_or_else(lost)?;
        let request = format!("{{\"operation\":\"{OPERATION}\"}}\n");
        stream.write_all(request.as_bytes()).await.map_err(|_| lost())?;
        let mut line = Vec::new();
        let mut capped = (&mut stream).take(REPLY_BYTES as u64);
        capped.read_until(b'\n', &mut line).await.map_err(|_| lost())?;
        if line.last() != Some(&b'\n') {
            return Err(lost());
        }
        match serde_json::from_slice(&line).map_err(|_| lost())? {
            Reply::Containers(containers) => {
                self.0 = Some(stream);
                Ok(containers)
            }
            Reply::Error(code) => {
                if code != "helper.docker_unavailable" {
                    return Err(lost());
                }
                self.0 = Some(stream);
                Err(Error::new("helper.docker_unavailable"))
            }
        }
    }
}
