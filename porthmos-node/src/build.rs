//! `porthmos-build`: builds one image with a rootless Docker, under its own user and its unit's limits.
//!
//! systemd starts it for one connection, which only root's `porthmos-deploy` makes, and it ends with that build.
//! So the time limit, a crash and a stop all take the whole unit with them: Docker, BuildKit and every build
//! step. The cache stays in the unit's state folder, a Docker data root for each build name.
//!
//! The answer is one line, then the end of the build's log, then the image as `docker save` writes it; the line says
//! how long the two are. The image is then removed here: its cache stays.
//!
//! A build runs what the repository says, so it is held by the unit, not by this code: no address of a private
//! or link-local network, none of the server's loopback, none of the Node's files, and no Docker but its own.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, SystemTime},
};

use porthmos_audit::{AuditLog, Outcome};
use porthmos_module_repo::Build;
use porthmos_ops::{Subject, SubjectKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    time::{Instant, sleep, timeout},
};

use crate::{deploy, handler};

/// Where the distribution's `docker.io` puts it.
const DOCKERD: &str = "/usr/share/docker.io/contrib/dockerd-rootless.sh";
/// How long Docker has to answer after its start.
const READY: Duration = Duration::from_secs(60);
const SEND_TIME: Duration = Duration::from_secs(10);
/// For each part of an image, which the reader may be writing down.
const PART_TIME: Duration = Duration::from_secs(120);
const REQUEST_BYTES: u64 = 4 * 1024;
/// Where the service listens.
pub const SOCKET: &str = "/run/porthmos-build.sock";
/// The most of a build's log that is sent: its end.
pub const LOG_BYTES: u64 = 1 << 20;
/// In the state folder, a data root for each build name: what one name's build caches, no other's reads or writes.
const ROOTS: &str = "roots";
/// In the state folder: the last build's log, and its image until it is sent.
const LOG: &str = "build.log";
const SAVED: &str = "image.tar";
/// What a build is called in its own data root until it is sent: each app has a root, so one name does.
const TAG: &str = "porthmos-build/image";
/// The one data root that all names shared before.
const SHARED: &str = "docker";

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Build { project: String, environment: String, name: String, build: Build },
}

/// The first line of an answer. With `error`, the code, no image follows.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The bytes of the log that follow the line.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub log: u64,
    /// The bytes of the image that follow the log.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub image: u64,
}

/// A code as ours are written; anything else the builder says is not repeated.
pub(crate) fn code(said: &str) -> String {
    let ours = said.len() <= 64 && said.bytes().all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.');
    if ours && !said.is_empty() { said.into() } else { "build.failed".into() }
}

fn is_zero(bytes: &u64) -> bool {
    *bytes == 0
}

/// A public repository and nothing that means anything else to Git, BuildKit or a shell.
fn source(text: &str) -> bool {
    let plain = |text: &str, more: &[u8]| text.bytes().all(|b| b.is_ascii_alphanumeric() || more.contains(&b));
    let Some(rest) = text.strip_prefix("https://").filter(|_| text.len() <= 512) else { return false };
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    let Some((host, path)) = rest.split_once('/') else { return false };
    // The rule for a registry's name: public by its look. Where it resolves to is the unit's to deny.
    host.contains('.')
        && plain(host, b".-")
        && deploy::image(&format!("{host}/x")).is_some()
        && path.ends_with(".git")
        && plain(path, b"._-/")
        && plain(fragment, b"._-/:")
        && !fragment.starts_with('-')
        && !text.contains("..")
}

/// What BuildKit is given for `build`, if it is a public repository at a whole commit and nothing else.
pub(crate) fn git_source(build: &Build) -> Option<String> {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    let commit = matches!(build.commit.len(), 40 | 64) && build.commit.bytes().all(hex);
    let folder = build.folder.as_deref().map(|folder| format!(":{folder}")).unwrap_or_default();
    let text = format!("{}#{}{folder}", build.git, build.commit);
    let relative = build.folder.as_deref().is_none_or(|folder| !folder.is_empty() && !folder.starts_with(['-', '/']));
    (commit && relative && !build.git.contains('#') && source(&text)).then_some(text)
}

/// What the unit says a build may take.
struct Limits {
    time: Duration,
    /// Of everything in the state folder, the cache included.
    disk_kib: u64,
}

impl Limits {
    fn from_env() -> io::Result<Self> {
        let number = |name: &str| {
            let value = std::env::var(name).ok().and_then(|value| value.parse::<u64>().ok());
            value.filter(|&value| value > 0).ok_or_else(|| io::Error::other(format!("{name} is not set")))
        };
        Ok(Self {
            time: Duration::from_secs(number("PORTHMOS_BUILD_SECONDS")?),
            disk_kib: number("PORTHMOS_BUILD_DISK_MB")?.saturating_mul(1024),
        })
    }
}

/// What `du` says of `folder`, counted inside the user namespace: a build's files belong to subordinate ids that
/// this user cannot look into.
fn du(folder: &Path, count: &[&str]) -> Option<u64> {
    let output = Command::new("rootlesskit").arg("du").args(count).arg(folder).output().ok()?;
    // Files that vanish while counted make `du` fail after it has said the sum.
    String::from_utf8_lossy(&output.stdout).split_whitespace().next()?.parse().ok()
}

/// Whether `folder` is over `disk_kib`, or holds more files than one for each 4 KiB of it: empty files take
/// almost no size and all the filesystem's inodes. `None`: it could not be counted.
fn too_big(folder: &Path, disk_kib: u64) -> Option<bool> {
    // shortcut: two walks of the folder; one `find` would do both if the walk ever shows in a build's time.
    Some(du(folder, &["-skx"])? > disk_kib || du(folder, &["--inodes", "-sx"])? > disk_kib / 4)
}

/// How often the kernel has killed a process of this unit for its memory.
fn oom_kills() -> u64 {
    let read = || {
        let cgroup = fs::read_to_string("/proc/self/cgroup").ok()?;
        let path = cgroup.lines().find_map(|line| line.strip_prefix("0::/"))?;
        let events = fs::read_to_string(Path::new("/sys/fs/cgroup").join(path).join("memory.events")).ok()?;
        events.lines().find_map(|line| line.strip_prefix("oom_kill "))?.parse().ok()
    };
    read().unwrap_or(0)
}

struct Builder {
    state: PathBuf,
    runtime: PathBuf,
    limits: Limits,
    /// The frontend every Dockerfile is read with: without it, a `# syntax=` line picks one to download and run.
    syntax: String,
}

impl Builder {
    fn docker(&self) -> Command {
        let mut docker = Command::new("docker");
        docker.arg("-H").arg(format!("unix://{}", self.runtime.join("docker.sock").display()));
        docker.env("DOCKER_CONFIG", &self.runtime);
        docker
    }

    /// The data root of `name`, with half of the folder's limit left for its build if the others' caches can give
    /// it: they are removed, the longest unused first.
    fn data_root(&self, name: &str) -> Result<PathBuf, &'static str> {
        let shared = self.state.join(SHARED);
        if shared.exists() {
            remove(&[&shared]).map_err(unavailable)?;
        }
        let roots = self.state.join(ROOTS);
        let own = roots.join(name);
        fs::create_dir_all(&own).map_err(unavailable)?;
        // Its time of last use: what Docker writes is further down and does not move it.
        fs::File::open(&own).and_then(|root| root.set_modified(SystemTime::now())).map_err(unavailable)?;
        let mut others = Vec::new();
        for entry in fs::read_dir(&roots).map_err(unavailable)? {
            let path = entry.map_err(unavailable)?.path();
            if path != own {
                others.push((fs::metadata(&path).and_then(|about| about.modified()).map_err(unavailable)?, path));
            }
        }
        others.sort();
        for (_, path) in others {
            if too_big(&self.state, self.limits.disk_kib / 2) != Some(true) {
                break;
            }
            remove(&[&path]).map_err(unavailable)?;
        }
        Ok(own)
    }

    /// Why a running child has to be given up, if it has to.
    fn over(&self, deadline: Instant, measure: bool) -> Option<&'static str> {
        if Instant::now() >= deadline {
            return Some("build.time_limit");
        }
        // While it runs, a measure that fails is tried again; the one after it must succeed.
        (measure && too_big(&self.state, self.limits.disk_kib) == Some(true)).then_some("build.disk_limit")
    }

    async fn wait(&self, child: &mut Child, deadline: Instant) -> Result<(), &'static str> {
        for turn in 1u32.. {
            if let Some(status) = child.try_wait().map_err(unavailable)? {
                return status.success().then_some(()).ok_or("build.failed");
            }
            // shortcut: the folder is walked every 5 s, so a build can pass the size by what it writes meanwhile;
            // a filesystem quota would hold it exactly.
            if let Some(code) = self.over(deadline, turn % 25 == 0) {
                return Err(code);
            }
            sleep(Duration::from_millis(200)).await;
        }
        unreachable!("the turns do not end")
    }

    /// Starts Docker, builds and saves the image to the returned file. Docker is left running: the unit's end
    /// stops it.
    async fn build(&self, name: &str, source: &str) -> Result<PathBuf, &'static str> {
        let deadline = Instant::now() + self.limits.time;
        let config = self.runtime.join("daemon.json");
        let root = self.data_root(name)?;
        // The cache is kept to half of what the folder may hold, so that a build has the other half.
        let keep = format!("{}MB", self.limits.disk_kib / 2048);
        let settings = json!({ "builder": { "gc": { "enabled": true, "defaultKeepStorage": keep } } });
        fs::write(&config, settings.to_string()).map_err(unavailable)?;
        let mut daemon = Command::new(DOCKERD)
            .arg(format!("--config-file={}", config.display()))
            .arg(format!("--data-root={}", root.display()))
            .stdin(Stdio::null())
            .spawn()
            .map_err(unavailable)?;
        let started = Instant::now();
        loop {
            let mut ping = self.docker();
            ping.args(["version"]).stdout(Stdio::null()).stderr(Stdio::null());
            if ping.status().map_err(unavailable)?.success() {
                break;
            }
            if daemon.try_wait().map_err(unavailable)?.is_some() || started.elapsed() > READY {
                return Err("build.unavailable");
            }
            if let Some(code) = self.over(deadline, false) {
                return Err(code);
            }
            sleep(Duration::from_millis(200)).await;
        }
        // It is in the state folder, so the size limit holds it too.
        let log = fs::File::create(self.state.join(LOG)).map_err(unavailable)?;
        let mut child = self
            .docker()
            // Without provenance, which carries the time: the same build is then the same image.
            .args(["buildx", "build", "--load", "--progress=plain", "--provenance=false", "--tag", TAG])
            .arg(format!("--build-arg=BUILDKIT_SYNTAX={}", self.syntax))
            .arg(source)
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(unavailable)?)
            .stderr(log)
            .spawn()
            .map_err(unavailable)?;
        self.wait(&mut child, deadline).await?;
        // A build that ended between two measures is held to the size too, and one that cannot be measured fails.
        if let Some(code) = self.over(deadline, false) {
            return Err(code);
        }
        if too_big(&self.state, self.limits.disk_kib) != Some(false) {
            return Err("build.disk_limit");
        }
        // By its name: with the containerd image store, the id a build reports is not one `save` knows.
        let saved = self.state.join(SAVED);
        let mut save = self.docker().args(["save", "--output"]).arg(&saved).arg(TAG).spawn().map_err(unavailable)?;
        self.wait(&mut save, deadline).await?;
        // What builds of this name left behind goes with it; the cache stays.
        let mut remove = self.docker();
        remove.args(["image", "rm", "--force", TAG]).stdout(Stdio::null());
        let mut prune = self.docker();
        prune.args(["image", "prune", "--force"]).stdout(Stdio::null());
        for mut command in [remove, prune] {
            if !command.status().is_ok_and(|status| status.success()) {
                tracing::warn!("cannot remove unused images");
            }
        }
        if fs::metadata(&saved).map_err(unavailable)?.len() > deploy::IMAGE_BYTES {
            return Err("build.image_too_large");
        }
        Ok(saved)
    }

    /// The end of the last build's log.
    fn log_end(&self) -> Vec<u8> {
        let mut text = Vec::new();
        let read = fs::File::open(self.state.join(LOG)).and_then(|mut file| {
            let length = file.metadata()?.len();
            io::Seek::seek(&mut file, io::SeekFrom::Start(length.saturating_sub(LOG_BYTES)))?;
            io::Read::read_to_end(&mut io::Read::take(file, LOG_BYTES), &mut text)
        });
        if let Err(why) = read {
            tracing::warn!("cannot read the build log: {why}");
        }
        text
    }

    /// The log's end and the saved image, or a code.
    async fn answer(&self, log: &AuditLog, uid: u32, request: Request) -> (Vec<u8>, Result<PathBuf, &'static str>) {
        let Request::Build { project, environment, name, build } = request;
        let subject = Subject::new(SubjectKind::System, format!("uid:{uid}"));
        let write = |outcome, payload: Value| handler::append(log, &subject, "build.request", outcome, payload);
        let parts = [&project, &environment, &name];
        let checked = parts
            .iter()
            .all(|part| deploy::name(part))
            .then_some(())
            .ok_or("build.name_invalid")
            .and_then(|()| git_source(&build).ok_or("build.source_refused"));
        let from = match checked {
            Ok(from) => from,
            Err(code) => {
                let _ = write(Outcome::Denied, json!({ "uid": uid, "code": code }));
                return (Vec::new(), Err(code));
            }
        };
        // No name holds a dot, so two apps never share a data root.
        let name = format!("{project}.{environment}.{name}");
        let mut payload = json!({ "uid": uid, "name": name, "source": from });
        // Written down before anything runs, or nothing does.
        if write(Outcome::Ok, payload.clone()).is_err() {
            return (Vec::new(), Err("build.audit_failed"));
        }
        // Of an earlier build: a failure before this one's starts must not send it.
        for old in [LOG, SAVED] {
            let _ = fs::remove_file(self.state.join(old));
        }
        let killed = oom_kills();
        let built = self.build(&name, &from).await.map_err(|code| {
            let code = if oom_kills() > killed { "build.memory_limit" } else { code };
            payload["code"] = json!(code);
            let _ = write(Outcome::Failed, payload);
            code
        });
        (self.log_end(), built)
    }
}

fn unavailable(why: impl std::fmt::Display) -> &'static str {
    tracing::warn!("build: {why}");
    "build.unavailable"
}

fn folder(name: &str) -> io::Result<PathBuf> {
    std::env::var_os(name).map(PathBuf::from).ok_or_else(|| io::Error::other(format!("{name} is not set")))
}

/// Serves the one connection systemd started this for, then ends.
pub async fn run(state: &Path) -> io::Result<()> {
    let listener = crate::helper::passed()?.into_iter().next().expect("at least one was passed");
    let listener = std::os::unix::net::UnixListener::from(listener);
    listener.set_nonblocking(true)?;

    // The package's install starts the unit with no one connected: it must not wait here, with the unit's time
    // running, for a build that then gets what is left.
    let Ok(accepted) = timeout(SEND_TIME, UnixListener::from_std(listener)?.accept()).await else { return Ok(()) };
    let (mut stream, _) = accepted?;
    // A connection left waiting would start the unit again until systemd gives up on the socket, which then stays
    // down. So what cannot be set up is answered too.
    let (builder, log, caller) = match setup(state) {
        Ok(ready) => ready,
        Err(why) => {
            // Read first: closing with the request unread would lose the answer.
            let mut request = BufReader::new((&mut stream).take(REQUEST_BYTES));
            let _ = timeout(SEND_TIME, request.read_until(b'\n', &mut Vec::new())).await;
            send(&mut stream, &[], Err(unavailable(&why))).await?;
            return Err(why);
        }
    };
    let uid = stream.peer_cred()?.uid();
    if uid != caller {
        let subject = Subject::new(SubjectKind::System, format!("uid:{uid}"));
        let payload = json!({ "uid": uid, "code": "build.caller_refused" });
        let _ = handler::append(&log, &subject, "build.request", Outcome::Denied, payload);
        return Ok(());
    }
    let mut stream = BufReader::new(stream);
    let mut line = Vec::new();
    let mut capped = (&mut stream).take(REQUEST_BYTES);
    if !matches!(timeout(SEND_TIME, capped.read_until(b'\n', &mut line)).await, Ok(Ok(1..))) {
        return Ok(());
    }
    let request = serde_json::from_slice::<Request>(&line).ok().filter(|_| line.last() == Some(&b'\n'));
    let (text, built) = match request {
        Some(request) => builder.answer(&log, uid, request).await,
        None => (Vec::new(), Err("build.bad_request")),
    };
    let sent = send(&mut stream, &text, built).await;
    let _ = fs::remove_file(builder.state.join(SAVED));
    sent
}

fn setup(state: &Path) -> io::Result<(Builder, AuditLog, u32)> {
    // Root, which is porthmos-deploy: an image that went through anyone else could be another one.
    let caller = 0;
    let syntax = std::env::var("PORTHMOS_BUILD_SYNTAX").map_err(io::Error::other)?;
    let builder =
        Builder { state: state.into(), runtime: folder("XDG_RUNTIME_DIR")?, limits: Limits::from_env()?, syntax };
    let log = AuditLog::open(&state.join("audit.jsonl"), chrono::Utc::now).map_err(io::Error::other)?;
    Ok((builder, log, caller))
}

/// A build is done either way; a caller that left, or stopped reading, loses only the answer.
async fn send(
    stream: &mut (impl AsyncWriteExt + Unpin), log: &[u8], built: Result<PathBuf, &'static str>,
) -> io::Result<()> {
    let mut answer = Answer { log: log.len() as u64, ..Answer::default() };
    let mut image = None;
    match built {
        Ok(saved) => {
            let file = fs::File::open(saved)?;
            answer.image = file.metadata()?.len();
            image = Some(file);
        }
        Err(code) => answer.error = Some(code.into()),
    }
    let mut line = serde_json::to_vec(&answer)?;
    line.push(b'\n');
    line.extend_from_slice(log);
    let Ok(Ok(())) = timeout(SEND_TIME, stream.write_all(&line)).await else { return Ok(()) };
    let Some(mut image) = image else { return Ok(()) };
    let mut chunk = vec![0; 64 * 1024];
    loop {
        let read = io::Read::read(&mut image, &mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        let Ok(Ok(())) = timeout(PART_TIME, stream.write_all(&chunk[..read])).await else { return Ok(()) };
    }
}

/// A data root's files belong to subordinate ids, as in [`du`].
fn remove(folders: &[&Path]) -> io::Result<()> {
    let status = Command::new("rootlesskit").args(["rm", "-rf"]).args(folders).status()?;
    status.success().then_some(()).ok_or_else(|| io::Error::other("the cache could not be removed"))
}

/// Run by the unit after it has stopped, whatever stopped it: a folder over its size loses every cache.
pub fn clean(state: &Path) -> io::Result<()> {
    let limits = Limits::from_env()?;
    if too_big(state, limits.disk_kib) == Some(false) {
        return Ok(());
    }
    tracing::warn!("the build folder is over its size, or cannot be measured: the cache is removed");
    remove(&[&state.join(ROOTS), &state.join(SHARED)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_git_repositories_over_https_are_built() {
        for good in [
            "https://github.com/acme/shop.git",
            "https://github.com/acme/shop.git#v1.2",
            "https://git.example.org/a/b.git#main:web/app",
        ] {
            assert!(source(good), "{good}");
        }
        for bad in [
            "",
            "http://github.com/a/b.git",
            "git://github.com/a/b.git",
            "ssh://git@github.com/a/b.git",
            "/srv/repo.git",
            "https://github.com/a/b",
            "https://github.com/a/b.tar.gz",
            "https://user:pass@github.com/a/b.git",
            "https://github.com:8443/a/b.git",
            "https://127.0.0.1/a/b.git",
            "https://[::1]/a/b.git",
            "https://localhost/a/b.git",
            "https://git.internal/a/b.git",
            "https://nas.local/a/b.git",
            "https://github.com/a/../b.git",
            "https://github.com/a/b.git?x=1",
            "https://github.com/a/b.git#-upload-pack=x",
            "https://github.com/a/b.git#main#x",
            "https://github.com/a/b.git x",
        ] {
            assert!(!source(bad), "{bad}");
        }
    }
}
