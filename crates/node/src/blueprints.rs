//! `porthmos-blueprints`: it runs as root and applies a built-in blueprint for exactly one user, the Node's.
//!
//! It is asked one thing: apply the blueprint of this name and version, under this plan id. The blueprint is one
//! of those compiled into this program (`NAMES`); there is no field for a command, a file or a blueprint's text,
//! so a manifest repository's own blueprints can never run here.
//!
//! This is not contained: a blueprint installs packages and changes the system, so the service is as good as
//! full root. What limits it is which blueprints it has, and that it runs only what root has recorded as
//! approved (see `approval`), once for each record: the Node's word is not enough.
//!
//! systemd holds its socket, open to the Node's user only, and the kernel's peer credentials are checked again
//! here. Every run is written to its own audit log before it starts. One runs at a time, each command and the
//! whole run within a time limit, after which the command's processes are stopped.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_blueprint::{BUILT_IN, Blueprint, Checks};
use porthmos_error::Error;
use porthmos_exec::{Command, CommandOutput, Exec, ExecError, Invocation};
use porthmos_ops::{Subject, SubjectKind};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    time::{Instant, sleep, timeout},
};

use crate::{approval::Store, handler, refusals::Refusals};

/// Where the service listens.
pub const SOCKET: &str = "/run/porthmos-blueprints.sock";

/// The blueprints a manifest may name. `node` and `node-remove` are left out: they replace or remove the
/// running Node, and this service with it, and `node` installs whatever release is newest, not a version.
pub const NAMES: [&str; 7] = ["docker-host", "caddy", "k3s-server", "k3s-agent", "argocd", "vm-host", "ssh-ca"];

const COMMAND_TIME: Duration = Duration::from_secs(15 * 60);
const RUN_TIME: Duration = Duration::from_secs(30 * 60);
/// Between asking a command's processes to end and killing them.
const GRACE: Duration = Duration::from_secs(10);
/// The longest one request takes, for who waits for the answer.
const ASK_TIME: Duration = Duration::from_secs(35 * 60);
const SEND_TIME: Duration = Duration::from_secs(10);
const REQUEST_BYTES: usize = 1024;
const ANSWER_BYTES: usize = 64 * 1024;
/// Of each of a command's two outputs, the end that is kept.
const OUTPUT_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 4;

/// The compiled-in blueprint `name`, if a manifest may name it, and its place in the order they run in: one
/// that needs another comes after it.
pub fn builtin(name: &str) -> Option<(usize, Blueprint)> {
    let all = BUILT_IN.iter().filter_map(|text| Blueprint::parse(text).ok());
    all.enumerate().find(|(_, one)| one.name() == name && NAMES.contains(&name))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub project: String,
    pub name: String,
    pub version: u32,
    /// The approved plan.
    pub plan: String,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Reply {
    /// The ids of the steps that changed something.
    Done(Vec<String>),
    Failed {
        /// A code, and the step it is about.
        code: String,
        changed: Vec<String>,
    },
}

fn failed(code: impl Into<String>) -> Reply {
    Reply::Failed { code: code.into(), changed: Vec::new() }
}

/// Runs commands on this machine, as whoever this process is, until `deadline`.
struct Bounded {
    deadline: Instant,
    command: Duration,
    grace: Duration,
}

async fn tail(mut from: impl AsyncRead + Unpin) -> Vec<u8> {
    let (mut kept, mut part) = (Vec::new(), [0; 8192]);
    while let Ok(read @ 1..) = from.read(&mut part).await {
        kept.extend_from_slice(&part[..read]);
        if kept.len() > 2 * OUTPUT_BYTES {
            kept.drain(..kept.len() - OUTPUT_BYTES);
        }
    }
    kept.drain(..kept.len().saturating_sub(OUTPUT_BYTES));
    kept
}

#[async_trait]
impl Exec for Bounded {
    /// `Privilege` is not looked at: the service is root, and so is every command. No input is taken, as the
    /// engine gives none.
    async fn run_with_input(&self, command: &Command, _input: &[u8]) -> Result<CommandOutput, ExecError> {
        let mut process = match &command.invocation {
            Invocation::Program { program, args } => {
                let mut process = tokio::process::Command::new(program);
                process.args(args);
                process
            }
            Invocation::Shell(line) => {
                let mut process = tokio::process::Command::new("/bin/sh");
                process.arg("-c").arg(line);
                process
            }
        };
        let left = self.deadline.saturating_duration_since(Instant::now()).min(self.command);
        if left.is_zero() {
            return Err(Error::new("blueprint.timeout"));
        }
        // A group of its own, so that what it started is stopped with it.
        process.process_group(0).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        let mut child = process.spawn().map_err(|_| Error::new("blueprint.cannot_start"))?;
        let group = child.id().and_then(|id| i32::try_from(id).ok()).map(Pid::from_raw);
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        // The outputs too: something left in the background can hold them open after the command.
        let whole = async { tokio::join!(child.wait(), tail(stdout), tail(stderr)) };
        tokio::pin!(whole);
        let Ok((status, stdout, stderr)) = timeout(left, &mut whole).await else {
            let signal = |signal| group.map(|group| killpg(group, signal));
            signal(Signal::SIGTERM);
            let _ = timeout(self.grace, &mut whole).await;
            signal(Signal::SIGKILL);
            return Err(Error::new("blueprint.timeout"));
        };
        let status = status.ok().and_then(|status| status.code()).map(|code| code as u32);
        Ok(CommandOutput { stdout, stderr, status })
    }
}

/// Plans and applies, and says what came of it. A command's error output is never kept.
async fn apply(exec: &dyn Exec, blueprint: &Blueprint) -> Reply {
    let why = |error: &Error| format!("{} {}", error.code, error.affects).trim_end().to_owned();
    let plan = match porthmos_blueprint::plan(exec, blueprint, Checks::Approved).await {
        Ok(plan) => plan,
        Err(error) => return failed(why(&error)),
    };
    let report = porthmos_blueprint::apply(exec, &plan).await;
    let changed = report
        .outcomes()
        .filter(|(_, outcome)| **outcome == porthmos_blueprint::Outcome::Changed)
        .map(|(step, _)| step.to_owned())
        .collect();
    let stopped = report.outcomes().find_map(|(step, outcome)| match outcome {
        porthmos_blueprint::Outcome::Failed(error, _) => {
            // An error of the command itself does not say which step it was.
            let at = if error.affects.is_empty() { format!("step {step}") } else { error.affects.clone() };
            Some(format!("{} {at}", error.code))
        }
        _ => None,
    });
    match stopped {
        Some(code) => Reply::Failed { code, changed },
        None => Reply::Done(changed),
    }
}

struct Service {
    log: AuditLog,
    approvals: Store,
    /// One file for each blueprint run under each record.
    ran: PathBuf,
    refusals: Refusals,
    changing: Mutex<()>,
}

impl Service {
    async fn answer(&self, uid: u32, request: Request) -> Reply {
        let plan_ok = request.plan.len() == 64 && request.plan.bytes().all(|b| b.is_ascii_hexdigit());
        let Some((_, blueprint)) = builtin(&request.name).filter(|(_, one)| one.version() == request.version) else {
            refuse(&self.refusals, Some(uid), "blueprint.unknown");
            return failed("blueprint.unknown");
        };
        if !plan_ok {
            refuse(&self.refusals, Some(uid), "blueprint.bad_request");
            return failed("blueprint.bad_request");
        }
        let _one = self.changing.lock().await;
        let mark = match self.approved(&request) {
            Ok(mark) => mark,
            Err(code) => {
                refuse(&self.refusals, Some(uid), code);
                return failed(code);
            }
        };
        match fs::read(&mark).ok().as_deref() {
            // Two entries of a manifest may name one blueprint.
            Some(b"done") => return Reply::Done(Vec::new()),
            Some(_) => {
                refuse(&self.refusals, Some(uid), "approval.used");
                return failed("approval.used");
            }
            None => {}
        }
        let subject = Subject::new(SubjectKind::System, "node");
        let mut payload = json!({
            "project": request.project, "blueprint": blueprint.name(), "version": blueprint.version(),
            "plan": request.plan,
        });
        let write = |outcome, payload| handler::append(&self.log, &subject, "blueprint.apply", outcome, payload);
        if let Err(error) = write(Outcome::Requested, payload.clone()) {
            tracing::error!("audit failed: {}", error.code);
            return failed("blueprint.audit_failed");
        }
        // Before it runs: once, whatever comes of it.
        if fs::create_dir_all(&self.ran).and_then(|()| fs::write(&mark, "")).is_err() {
            return failed("blueprint.audit_failed");
        }
        let exec = Bounded { deadline: Instant::now() + RUN_TIME, command: COMMAND_TIME, grace: GRACE };
        let reply = apply(&exec, &blueprint).await;
        // The proxy module's unit shows it Caddy's socket only if that was there when it started. The one command
        // the service runs of its own, and a fixed one.
        if blueprint.name() == "caddy" && matches!(&reply, Reply::Done(changed) if !changed.is_empty()) {
            let restart = Command::new("systemctl").arg("try-restart").arg("porthmos-module-proxy.service");
            if !exec.run(&restart).await.is_ok_and(|output| output.status == Some(0)) {
                tracing::warn!("cannot restart the proxy module: routes are served once it is restarted");
            }
        }
        if matches!(reply, Reply::Done(_)) && fs::write(&mark, "done").is_err() {
            tracing::warn!("cannot note that the blueprint ran");
        }
        let outcome = match &reply {
            Reply::Done(changed) => {
                payload["changed"] = json!(changed);
                Outcome::Ok
            }
            Reply::Failed { code, changed } => {
                (payload["changed"], payload["code"]) = (json!(changed), json!(code));
                Outcome::Failed
            }
        };
        if let Err(error) = write(outcome, payload) {
            tracing::error!("audit failed: {}", error.code);
        }
        reply
    }

    /// Where this run is noted, if root's record of the project has it.
    fn approved(&self, request: &Request) -> Result<PathBuf, &'static str> {
        let (record, digest) = self.approvals.load(&request.project)?;
        let listed = record.blueprints.get(&request.name) == Some(&request.version);
        if record.plan != request.plan || !listed {
            return Err("approval.not_approved");
        }
        Ok(self.ran.join(format!("{digest}-{}", request.name)))
    }
}

fn refuse(log: &Refusals, uid: Option<u32>, code: &str) {
    let caller = uid.map_or_else(|| "uid:unknown".into(), |uid| format!("uid:{uid}"));
    let subject = Subject::new(SubjectKind::System, &caller);
    let payload = json!({ "uid": uid, "code": code });
    if let Err(error) = log.append(&caller, &subject, "blueprint.request", Outcome::Denied, payload) {
        tracing::error!("audit of a refusal failed: {}", error.code);
    }
}

/// Answers `caller`, and refuses everyone else.
pub async fn serve<T>(listener: UnixListener, caller: u32, log: AuditLog, approvals: Store, ran: PathBuf) -> T {
    let refusals = Refusals::new(log.clone());
    let service = Arc::new(Service { log, approvals, ran, refusals, changing: Mutex::new(()) });
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(why) => {
                tracing::warn!("accept failed: {why}");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        // Judged before it can take a slot from the caller.
        let uid = stream.peer_cred().map(|peer| peer.uid()).ok();
        if uid != Some(caller) {
            refuse(&service.refusals, uid, "blueprint.caller_refused");
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            refuse(&service.refusals, uid, "blueprint.busy");
            continue;
        };
        let service = service.clone();
        // A run goes on to its end even if the caller leaves.
        tokio::spawn(async move {
            converse(stream, caller, &service).await;
            drop(slot);
        });
    }
}

/// One request, one answer.
async fn converse(stream: UnixStream, uid: u32, service: &Service) {
    let mut stream = BufReader::new(stream);
    let mut line = Vec::new();
    let mut capped = (&mut stream).take(REQUEST_BYTES as u64 + 1);
    if !matches!(timeout(SEND_TIME, capped.read_until(b'\n', &mut line)).await, Ok(Ok(1..))) {
        return;
    }
    // `take` leaves a longer line without its end.
    let request = serde_json::from_slice::<Request>(&line).ok().filter(|_| line.last() == Some(&b'\n'));
    let reply = match request {
        Some(request) => service.answer(uid, request).await,
        None => {
            refuse(&service.refusals, Some(uid), "blueprint.bad_request");
            failed("blueprint.bad_request")
        }
    };
    let Ok(mut reply) = serde_json::to_vec(&reply) else { return };
    reply.push(b'\n');
    let _ = timeout(SEND_TIME, stream.write_all(&reply)).await;
}

/// Serves on the socket systemd passes, for ever, writing to `audit`.
pub async fn run(audit: &Path) -> io::Result<std::convert::Infallible> {
    let user = nix::unistd::User::from_name(crate::deploy::CALLER)?;
    let caller = user.ok_or_else(|| io::Error::other("there is no user porthmos"))?.uid.as_raw();
    let listener = crate::helper::passed()?.into_iter().next().expect("at least one was passed");
    let listener = std::os::unix::net::UnixListener::from(listener);
    listener.local_addr().map_err(|_| io::Error::other("what was passed is not a Unix socket"))?;
    listener.set_nonblocking(true)?;
    let log = AuditLog::open(audit, chrono::Utc::now).map_err(io::Error::other)?;
    serve(UnixListener::from_std(listener)?, caller, log, Store::default(), audit.with_file_name("ran")).await
}

/// Why there is no answer.
#[derive(Debug, PartialEq)]
pub enum NoReply {
    /// Nothing was asked: it may be asked again.
    Away,
    /// Asked, and the answer never came: part of it may have run.
    Lost,
}

/// One request on a connection of its own.
pub async fn ask(socket: &Path, request: &Request) -> Result<Reply, NoReply> {
    let mut stream = BufReader::new(UnixStream::connect(socket).await.map_err(|_| NoReply::Away)?);
    let exchange = async {
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        stream.write_all(&line).await?;
        line.clear();
        (&mut stream).take(ANSWER_BYTES as u64).read_until(b'\n', &mut line).await?;
        Ok::<Reply, io::Error>(serde_json::from_slice(&line)?)
    };
    match timeout(ASK_TIME, exchange).await {
        Ok(Ok(reply)) => Ok(reply),
        _ => Err(NoReply::Lost),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn exec(command: Duration, run: Duration) -> Bounded {
        Bounded { deadline: Instant::now() + run, command, grace: Duration::from_millis(100) }
    }

    #[test]
    fn only_these_blueprints_can_be_named() {
        for name in NAMES {
            assert!(builtin(name).is_some(), "{name}");
        }
        for name in ["node", "node-remove", "blueprints/x.toml", "builtin:caddy", ""] {
            assert!(builtin(name).is_none(), "{name}");
        }
        // One that needs another runs after it.
        assert!(builtin("docker-host").unwrap().0 < builtin("argocd").unwrap().0);
        assert!(builtin("k3s-server").unwrap().0 < builtin("argocd").unwrap().0);
    }

    #[test]
    fn a_request_has_no_room_for_a_command() {
        let plan = "a".repeat(64);
        let ok = format!(r#"{{"project":"shop","name":"caddy","version":2,"plan":"{plan}"}}"#);
        assert!(serde_json::from_str::<Request>(&ok).is_ok());
        for extra in [r#""command":"id""#, r#""text":"x""#, r#""source":"blueprints/x.toml""#] {
            let line = ok.replacen('{', &format!("{{{extra},"), 1);
            assert!(serde_json::from_str::<Request>(&line).is_err(), "{line}");
        }
    }

    #[tokio::test]
    async fn a_command_past_its_time_is_stopped_with_what_it_started() {
        let dir = tempfile::tempdir().unwrap();
        let late = dir.path().join("late");
        let line = format!("(sleep 2; touch {}) & sleep 30", late.display());
        let short = Duration::from_millis(200);
        for exec in [exec(short, RUN_TIME), exec(COMMAND_TIME, short)] {
            let error = exec.run(&Command::shell(&line)).await.unwrap_err();
            assert_eq!(error.code, "blueprint.timeout");
        }
        // Left in the background, holding the outputs open.
        let error = exec(short, RUN_TIME).run(&Command::shell("sleep 30 &")).await.unwrap_err();
        assert_eq!(error.code, "blueprint.timeout");
        sleep(Duration::from_secs(3)).await;
        assert!(!late.exists(), "a grandchild outlived the limit");
        let output = exec(short, RUN_TIME).run(&Command::shell("echo out; echo err >&2; exit 3")).await.unwrap();
        assert_eq!((output.status, &output.stdout[..], &output.stderr[..]), (Some(3), &b"out\n"[..], &b"err\n"[..]));
    }

    #[tokio::test]
    async fn a_blueprint_runs_only_with_root_s_record_and_once() {
        let dir = tempfile::tempdir().unwrap();
        let me = nix::unistd::getuid().as_raw();
        let approvals = Store { dir: dir.path().join("approvals"), owner: me };
        std::fs::create_dir(&approvals.dir).unwrap();
        std::fs::set_permissions(&approvals.dir, PermissionsExt::from_mode(0o700)).unwrap();
        let file = approvals.dir.join("shop.json");
        let plan = "a".repeat(64);
        let record = json!({ "project": "shop", "environment": "prod", "plan": plan,
            "blueprints": { "caddy": builtin("caddy").unwrap().1.version() }, "apps": {}, "remove": [] });
        std::fs::write(&file, record.to_string()).unwrap();
        std::fs::set_permissions(&file, PermissionsExt::from_mode(0o600)).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let (refusals, changing) = (Refusals::new(log.clone()), Mutex::new(()));
        let service = Service { log, approvals, ran: dir.path().join("ran"), refusals, changing };
        let request = |name: &str, version, plan: &str| Request {
            project: "shop".into(),
            name: name.into(),
            version,
            plan: plan.into(),
        };
        for (name, version, of) in [("caddy", 0, &plan), ("docker-host", 2, &plan), ("caddy", 0, &"b".repeat(64))] {
            assert_eq!(service.approved(&request(name, version, of)), Err("approval.not_approved"), "{name}");
        }
        let mark = service.approved(&request("caddy", builtin("caddy").unwrap().1.version(), &plan)).unwrap();
        std::fs::create_dir(&service.ran).unwrap();
        let caddy = builtin("caddy").unwrap().1.version();
        // As far as the run itself, which a test must not start.
        std::fs::write(&mark, "done").unwrap();
        assert_eq!(service.answer(me, request("caddy", caddy, &plan)).await, Reply::Done(Vec::new()));
        std::fs::write(&mark, "").unwrap();
        assert_eq!(service.answer(me, request("caddy", caddy, &plan)).await, failed("approval.used"));
    }

    #[tokio::test]
    async fn only_the_node_is_answered_and_a_version_it_does_not_have_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let (socket, other) = (dir.path().join("s"), dir.path().join("o"));
        let me = nix::unistd::getuid().as_raw();
        let approvals = Store { dir: dir.path().join("approvals"), owner: me };
        let ran = dir.path().join("ran");
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(serve::<()>(listener, me, log.clone(), approvals.clone(), ran.clone()));
        tokio::spawn(serve::<()>(UnixListener::bind(&other).unwrap(), me + 1, log, approvals, ran));
        let request = |name: &str, version| {
            let (project, name) = ("shop".into(), name.into());
            Request { project, name, version, plan: "a".repeat(64) }
        };
        assert_eq!(ask(&socket, &request("caddy", 999)).await, Ok(failed("blueprint.unknown")));
        assert_eq!(ask(&socket, &request("node", 3)).await, Ok(failed("blueprint.unknown")));
        // Nothing of it is run without root's record, whatever the Node asks.
        let caddy = builtin("caddy").unwrap().1.version();
        assert_eq!(ask(&socket, &request("caddy", caddy)).await, Ok(failed("approval.missing")));
        assert_eq!(ask(&other, &request("caddy", 2)).await, Err(NoReply::Lost));
        assert_eq!(ask(&dir.path().join("none"), &request("caddy", 2)).await, Err(NoReply::Away));
        let audit = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("blueprint.caller_refused") && !audit.contains("blueprint.apply"));
    }
}
