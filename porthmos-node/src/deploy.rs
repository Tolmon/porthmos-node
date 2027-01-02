//! `porthmos-deploy`: it runs as root and changes Docker for exactly one user, the Node's.
//!
//! It is asked four things, one line each: run this app (`apply`), take it away (`remove`), say what runs
//! (`report`), and build the image of an app that is to be built (`build`): it asks `porthmos-build` itself, so
//! the image passes nothing the caller can write, and rewrites the archive before Docker sees it (`archive`), so
//! that it names nothing but that app's build. An app is a name, an image or a source, ports and environment
//! variables, with the values of those that are
//! secret references beside it, and there is no field for anything else: it builds every request to Docker itself. No mount, device, capability, host network,
//! privileged mode or command can be asked for, and an image that declares a volume is refused. Ports are
//! published on 127.0.0.1 only. It changes only the containers it made, by their name and label, and removes only
//! images that its own pulls brought and that no container uses.
//!
//! systemd holds its socket, open to the Node's user only, and the kernel's peer credentials are checked again
//! here. Every change is written to its own audit log before it is made. No program or shell is ever run.
//!
//! It runs, removes and builds only what root has recorded as approved (see `approval`): the Node's word is not
//! enough.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome};
use porthmos_module_repo::{App, Build};
use porthmos_ops::{Subject, SubjectKind};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::{Mutex, Semaphore},
    time::{sleep, timeout},
};

use crate::{
    approval::Store,
    archive,
    build::{self, Answer},
    handler,
    refusals::Refusals,
};

/// Where the service listens.
pub const SOCKET: &str = "/run/porthmos-deploy.sock";
/// The only user it answers.
pub const CALLER: &str = "porthmos";
const DOCKER: &str = "/run/docker.sock";

/// The label that marks a container as this service's: `<project>/<environment>/<app>`.
const APP: &str = "porthmos.app";
const SPEC: &str = "porthmos.spec";
const IMAGE: &str = "porthmos.image";
const DIGEST: &str = "porthmos.digest";
/// The restart policy of an app that was found running; until then it has `no`. So it also tells an accepted
/// container from one that a stop of this service left half made.
const KEPT: &str = "unless-stopped";
/// Ends the name of the container that is kept while its replacement is tried.
const OLD: &str = ".old";

/// The most apps on one server.
pub const MAX_APPS: usize = 32;
const MAX_PORTS: usize = 16;
const MAX_ENV: usize = 64;
const MAX_ENV_BYTES: usize = 16 * 1024;
/// Every container gets these. shortcut: one limit for all; per-app limits are a task of their own.
const MEMORY_BYTES: u64 = 512 << 20;
const PIDS: u64 = 512;
/// What the usual web server images need to take their port, hand their files over and run as another user. The
/// rest of Docker's defaults (raw sockets, device nodes, chroot, ...) are dropped.
const CAPABILITIES: [&str; 7] = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE", "SETGID", "SETUID"];
/// Each container's log, where Docker keeps it in files of its own: 3 of 10 MiB.
const LOG_FILE: &str = "10m";
const LOG_FILES: &str = "3";

const REQUEST_BYTES: usize = 64 * 1024;
const ANSWER_BYTES: usize = 4 << 20;
const MAX_CONNECTIONS: usize = 4;
const SEND_TIME: Duration = Duration::from_secs(10);
const DOCKER_TIME: Duration = Duration::from_secs(60);
const PULL_TIME: Duration = Duration::from_secs(600);
/// Longer than the builder's unit lets a build run.
const BUILD_TIME: Duration = Duration::from_secs(50 * 60);
/// How long a new container has to keep running.
pub const SETTLE: Duration = Duration::from_secs(10);
/// The most of an image's archive.
pub const IMAGE_BYTES: u64 = 4 << 30;
/// What stays free beside an image's archive and what Docker makes of it.
pub(crate) const SPARE_BYTES: u64 = 1 << 30;
/// The registry of what was built here. There is none: no pull can fill such a name, and no manifest may say it.
const BUILT: &str = "porthmos.invalid";
/// The longest one request takes, for who waits for the answer.
const ASK_TIME: Duration = Duration::from_secs(15 * 60);

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Apply {
        project: String,
        environment: String,
        name: String,
        app: App,
        /// For each variable of `app` that is a secret reference. Never logged, audited or put in an answer.
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        secrets: Values,
    },
    Remove {
        project: String,
        environment: String,
        name: String,
    },
    Report {},
    /// Builds the image of an approved app and loads it. Answered as `porthmos-build` answers, with the log and
    /// no image: it comes from there to here, through nothing the caller can write.
    Build {
        project: String,
        environment: String,
        name: String,
        build: Build,
    },
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reply {
    Done(bool),
    Apps(Vec<Running>),
    /// A code.
    Error(String),
}

/// What runs for one app. Never its environment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Running {
    /// `<project>/<environment>/<app>`
    pub app: String,
    /// Docker's word: `running`, `exited`, ...
    pub state: String,
    /// `spec` of what it was made from.
    pub spec: String,
    pub image: String,
    pub digest: String,
}

/// A secret's value and which version of it. No `Debug`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub version: u64,
    pub value: String,
}

/// By the variable's name.
pub type Values = BTreeMap<String, Secret>;

/// What tells one app description from another: of a secret its reference and version, never its value.
pub fn spec(app: &App, versions: &BTreeMap<String, u64>) -> String {
    // Without secrets as it always was, so that what runs is still known.
    let text = if versions.is_empty() { serde_json::to_vec(app) } else { serde_json::to_vec(&(app, versions)) };
    let text = text.expect("text and numbers always serialize");
    Sha256::digest(text).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A name from the manifest: a-z, 0-9 and -, at most 63. No dot, so that the parts of a container's name stay
/// apart.
pub(crate) fn name(text: &str) -> bool {
    (1..=63).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// An image of a public registry, as `(repository, tag or digest)`. Nothing that passes means anything in a
/// request line.
pub(crate) fn image(text: &str) -> Option<(&str, &str)> {
    let lower = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    // Parts between `/`: starts and ends with a letter or digit, so neither `..` nor an option.
    let part = |part: &str, more: &[u8]| {
        part.bytes().all(|b| lower(b) || more.contains(&b))
            && part.bytes().next().is_some_and(lower)
            && part.bytes().last().is_some_and(lower)
    };
    if text.len() > 255 {
        return None;
    }
    let (rest, digest) = match text.split_once('@') {
        Some((rest, digest)) => (rest, Some(digest)),
        None => (text, None),
    };
    if let Some(digest) = digest {
        let hex = digest.strip_prefix("sha256:")?;
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return None;
        }
    }
    // A `:` before the last `/` would be a registry's port: none is taken.
    let (repository, tag) = match rest.rsplit_once(':') {
        Some((repository, tag)) => (repository, Some(tag)),
        None => (rest, None),
    };
    let tagged = |tag: &str| {
        (1..=128).contains(&tag.len())
            && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && !tag.starts_with(['.', '-'])
    };
    if tag.is_some_and(|tag| !tagged(tag)) {
        return None;
    }
    let mut parts = repository.split('/');
    let first = parts.next()?;
    let others: Vec<&str> = parts.collect();
    // Docker takes the first part for a registry when it has a dot or is `localhost`.
    if !others.is_empty() && (first.contains('.') || first == "localhost") {
        let last = first.rsplit('.').next().unwrap_or_default();
        // A public name: not this machine, not an address, not a name of a private network.
        let private = ["localhost", "local", "internal", "lan", "home", "arpa", "invalid"].contains(&last);
        // A top-level name starts with a letter; `0x7f.0x1` is an address to some resolvers.
        if !first.contains('.') || private || !last.starts_with(|first: char| first.is_ascii_lowercase()) {
            return None;
        }
        if !first.split('.').all(|label| part(label, b"-")) {
            return None;
        }
    } else if !part(first, b"._-") {
        return None;
    }
    if !others.iter().all(|other| part(other, b"._-")) {
        return None;
    }
    // Without either, Docker would pull every tag.
    Some((repository, digest.or(tag).unwrap_or("latest")))
}

/// `app` with each reference that has a value replaced by it. A value without a reference is refused; a
/// reference left without one is refused by `refused`.
pub fn filled(app: &App, secrets: &Values) -> Result<App, &'static str> {
    let mut filled = app.clone();
    let mut used = 0;
    for (key, value) in &mut filled.env {
        if value.starts_with("secret://")
            && let Some(secret) = secrets.get(key)
        {
            value.clone_from(&secret.value);
            used += 1;
        }
    }
    (used == secrets.len()).then_some(filled).ok_or("deploy.env_refused")
}

/// Why an app is not taken, as a code. The Node asks too, so that a plan says it beforehand.
pub fn refused(project: &str, environment: &str, app_name: &str, app: &App) -> Result<(), &'static str> {
    if ![project, environment, app_name].into_iter().all(name) {
        return Err("deploy.name_invalid");
    }
    let named = match &app.build {
        Some(source) => app.image.is_empty() && build::git_source(source).is_some(),
        None => image(&app.image).is_some(),
    };
    if !named {
        return Err("deploy.image_refused");
    }
    let mut taken = BTreeSet::new();
    // Below 1024 are the system's, the proxy's among them; 2019 is Caddy's admin API.
    let port_ok = |port: &porthmos_module_repo::Port| port.host.get() >= 1024 && port.host.get() != 2019;
    if app.ports.len() > MAX_PORTS || !app.ports.iter().all(|port| port_ok(port) && taken.insert(port.host)) {
        return Err("deploy.port_refused");
    }
    let variable = |(key, value): (&String, &String)| {
        (1..=128).contains(&key.len())
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !key.starts_with(|first: char| first.is_ascii_digit())
            && !value.contains('\0')
            && !value.starts_with("secret://")
    };
    let size: usize = app.env.iter().map(|(key, value)| key.len() + value.len()).sum();
    if app.env.len() > MAX_ENV || size > MAX_ENV_BYTES || !app.env.iter().all(variable) {
        return Err("deploy.env_refused");
    }
    Ok(())
}

/// The name of what was built from `source` for `app` (`<project>/<environment>/<app>`). Another repository,
/// commit or folder is another name.
fn built(app: &str, source: &Build) -> String {
    let text = serde_json::to_vec(source).expect("text always serializes");
    let short: String = Sha256::digest(text).iter().take(8).map(|byte| format!("{byte:02x}")).collect();
    format!("{BUILT}/{app}:{}-{short}", source.commit)
}

/// The names of the three parts, once they are known to be names.
struct Id {
    /// The label's value.
    app: String,
    /// The container's name.
    container: String,
}

impl Id {
    fn new(project: &str, environment: &str, app: &str) -> Result<Self, &'static str> {
        if ![project, environment, app].into_iter().all(name) {
            return Err("deploy.name_invalid");
        }
        Ok(Self {
            app: format!("{project}/{environment}/{app}"),
            container: format!("porthmos-{project}.{environment}.{app}"),
        })
    }

    /// From a label.
    fn parse(app: &str) -> Option<Self> {
        let mut parts = app.split('/');
        let id = Self::new(parts.next()?, parts.next()?, parts.next()?).ok()?;
        parts.next().is_none().then_some(id)
    }
}

/// Of what Docker says of a container, what is read.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Container {
    config: Config,
    state: State,
    host_config: HostConfig,
    #[serde(default)]
    mounts: Vec<Value>,
    #[serde(default)]
    restart_count: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Config {
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    running: bool,
    #[serde(default)]
    restarting: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct HostConfig {
    restart_policy: RestartPolicy,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RestartPolicy {
    name: String,
}

impl Container {
    fn label(&self, label: &str) -> Option<&str> {
        self.config.labels.as_ref()?.get(label).map(String::as_str)
    }

    fn ours(&self, id: &Id) -> bool {
        self.label(APP) == Some(&id.app)
    }

    fn accepted(&self) -> bool {
        self.host_config.restart_policy.name == KEPT
    }

    fn running(&self) -> bool {
        self.state.running && !self.state.restarting
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Image {
    id: String,
    repo_tags: Option<Vec<String>>,
    repo_digests: Option<Vec<String>>,
    config: Option<ImageConfig>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ImageConfig {
    volumes: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Listed {
    state: String,
    labels: Option<BTreeMap<String, String>>,
    names: Option<Vec<String>>,
}

/// An image on the server, as Docker lists it.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Stored {
    id: String,
    repo_tags: Option<Vec<String>>,
    repo_digests: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Used {
    #[serde(rename = "ImageID")]
    image: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Info {
    logging_driver: String,
}

/// The images that this service's own pulls brought: each id with the names those pulls gave it.
type Pulled = BTreeMap<String, BTreeSet<String>>;

/// The names Docker knows an image by.
fn names(tags: Option<Vec<String>>, digests: Option<Vec<String>>) -> BTreeSet<String> {
    let all = tags.into_iter().chain(digests).flatten();
    all.filter(|name| !name.starts_with("<none>")).collect()
}

/// Docker's socket, how long a new container is watched, and where the pulled images are written down.
pub struct Docker {
    pub socket: PathBuf,
    pub settle: Duration,
    pub pulled: PathBuf,
}

/// Why a request to Docker did not do what it should have.
fn unavailable(why: impl std::fmt::Display) -> &'static str {
    tracing::warn!("Docker: {why}");
    "deploy.docker_unavailable"
}

/// Docker answered and will not do it to this one: not `docker_unavailable`, which the Node asks again for ever,
/// ahead of every other app.
fn refusal(why: impl std::fmt::Display) -> &'static str {
    tracing::warn!("Docker: {why}");
    "deploy.docker_refused"
}

impl Docker {
    async fn open(&self, method: &str, path: &str, body: Option<&Value>) -> io::Result<UnixStream> {
        let body = body.map(Value::to_string).unwrap_or_default();
        // HTTP/1.0, so the answer is not chunked and ends with the connection.
        let request = format!(
            "{method} {path} HTTP/1.0\r\nHost: docker\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut stream = UnixStream::connect(&self.socket).await?;
        stream.write_all(request.as_bytes()).await?;
        Ok(stream)
    }

    /// The status and body of Docker's answer, within a limit of size and of time.
    async fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Vec<u8>), &'static str> {
        let exchange = async {
            let stream = self.open(method, path, body).await?;
            let mut answer = Vec::new();
            stream.take(ANSWER_BYTES as u64 + 1).read_to_end(&mut answer).await?;
            if answer.len() > ANSWER_BYTES {
                return Err(io::Error::other("the answer is too large"));
            }
            let end = answer.windows(4).position(|window| window == b"\r\n\r\n");
            let end = end.ok_or_else(|| io::Error::other("not an HTTP answer"))?;
            let status = status(&answer).ok_or_else(|| io::Error::other("not an HTTP answer"))?;
            Ok((status, answer.split_off(end + 4)))
        };
        timeout(DOCKER_TIME, exchange).await.map_err(unavailable)?.map_err(unavailable)
    }

    /// A change that must succeed; 304 is "it is so already".
    async fn must(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Vec<u8>, &'static str> {
        match self.call(method, path, body).await? {
            (200..=299 | 304, body) => Ok(body),
            // A read that fails is of Docker as a whole, not of one app.
            (status, _) if method == "GET" => Err(unavailable(format!("{status} for {method} {path}"))),
            (status, _) => Err(refusal(format!("{status} for {method} {path}"))),
        }
    }

    async fn inspect(&self, container: &str) -> Result<Option<Container>, &'static str> {
        match self.call("GET", &format!("/containers/{container}/json"), None).await? {
            (404, _) => Ok(None),
            (200, body) => serde_json::from_slice(&body).map(Some).map_err(unavailable),
            (status, _) => Err(refusal(format!("{status} inspecting {container}"))),
        }
    }

    async fn list(&self) -> Result<Vec<Listed>, &'static str> {
        // `{"label":["porthmos.app"]}`
        let path = "/containers/json?all=true&filters=%7B%22label%22%3A%5B%22porthmos.app%22%5D%7D";
        serde_json::from_slice(&self.must("GET", path, None).await?).map_err(unavailable)
    }

    /// The containers that are this service's by name and label; kept old ones are left out.
    async fn apps(&self) -> Result<Vec<Running>, &'static str> {
        let apps = self.list().await?.into_iter().filter_map(|listed| {
            let mut labels = listed.labels?;
            let id = Id::parse(labels.get(APP)?)?;
            let named = listed.names.iter().flatten().any(|name| name.strip_prefix('/') == Some(&id.container));
            let mut label = |name: &str| labels.remove(name).unwrap_or_default();
            named.then(|| Running {
                app: id.app,
                state: listed.state,
                spec: label(SPEC),
                image: label(IMAGE),
                digest: label(DIGEST),
            })
        });
        Ok(apps.collect())
    }

    /// Without a login: only what anyone may pull.
    async fn pull(&self, repository: &str, version: &str) -> Result<(), &'static str> {
        let path = format!("/images/create?fromImage={repository}&tag={version}");
        let pull = async {
            let mut stream = BufReader::new(self.open("POST", &path, None).await?);
            let (mut line, mut first) = (Vec::new(), true);
            loop {
                line.clear();
                if (&mut stream).take(64 * 1024).read_until(b'\n', &mut line).await? == 0 {
                    return Ok(!first);
                }
                if first && status(&line) != Some(200) {
                    return Ok(false);
                }
                first = false;
                // Docker says 200 and then, in the stream, that it failed.
                if serde_json::from_slice::<Value>(&line).is_ok_and(|said| said.get("error").is_some()) {
                    return Ok(false);
                }
            }
        };
        match timeout(PULL_TIME, pull).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) | Err(_) => Err("deploy.pull_failed"),
            Ok(Err::<_, io::Error>(why)) => Err(unavailable(why)),
        }
    }

    async fn images(&self) -> Result<Vec<Stored>, &'static str> {
        serde_json::from_slice(&self.must("GET", "/images/json?all=true", None).await?).map_err(unavailable)
    }

    /// Puts `image` into Docker under `reference`, and nothing else.
    async fn load(&self, image: &archive::Image, reference: &str) -> Result<String, &'static str> {
        let before = self.images().await?;
        let length = image.length(reference).map_err(unavailable)?;
        let load = async {
            let request = format!(
                "POST /images/load?quiet=1 HTTP/1.0\r\nHost: docker\r\nContent-Type: application/x-tar\r\n\
                 Content-Length: {length}\r\n\r\n"
            );
            let mut stream = UnixStream::connect(&self.socket).await?;
            stream.write_all(request.as_bytes()).await?;
            // Docker may answer why it will not have it before all is sent.
            if let Err(why) = image.write(reference, &mut stream).await {
                tracing::warn!("Docker did not take all of {reference}: {why}");
            }
            let mut answer = Vec::new();
            stream.take(ANSWER_BYTES as u64).read_to_end(&mut answer).await?;
            Ok::<_, io::Error>(answer)
        };
        // Taking too long is this image's failure: asked again by itself, it would be built again for ever.
        let answer = timeout(PULL_TIME, load).await.map_err(|_| "deploy.load_failed")?.map_err(unavailable)?;
        // Docker says 200 and then, in the stream, that it failed.
        let said = String::from_utf8_lossy(&answer);
        if status(&answer) != Some(200) || said.contains("\"error\"") {
            tracing::warn!("Docker: cannot load {reference}: {}", said.escape_debug());
            return Err("deploy.load_failed");
        }
        let (200, found) = self.call("GET", &format!("/images/{reference}/json"), None).await? else {
            return Err("deploy.load_failed");
        };
        let found: Image = serde_json::from_slice(&found).map_err(unavailable)?;
        self.note(before, &found);
        // As Docker reads the configuration, whatever another reader of it would make of it.
        if found.config.and_then(|config| config.volumes).is_some_and(|volumes| !volumes.is_empty()) {
            return Err("deploy.image_volumes");
        }
        Ok(found.id)
    }

    /// What cannot be read counts as nothing, so that no image is removed on a guess.
    fn pulled(&self) -> Pulled {
        std::fs::read(&self.pulled).ok().and_then(|text| serde_json::from_slice(&text).ok()).unwrap_or_default()
    }

    fn keep(&self, pulled: &Pulled) {
        let new = self.pulled.with_extension("new");
        let text = serde_json::to_vec(pulled).expect("text always serializes");
        if let Err(why) = std::fs::write(&new, text).and_then(|()| std::fs::rename(&new, &self.pulled)) {
            tracing::warn!("cannot write down the pulled images, so they stay: {why}");
        }
    }

    /// Writes `found` down if the pull brought it: it was not among the images `before`, or an earlier pull of
    /// this service did. An image that somebody else had is never written down.
    fn note(&self, before: Vec<Stored>, found: &Image) {
        let mut pulled = self.pulled();
        let before = before.into_iter().find(|one| one.id == found.id);
        if before.is_some() && !pulled.contains_key(&found.id) {
            return;
        }
        let had = before.map(|one| names(one.repo_tags, one.repo_digests)).unwrap_or_default();
        let now = names(found.repo_tags.clone(), found.repo_digests.clone());
        pulled.entry(found.id.clone()).or_default().extend(now.difference(&had).cloned());
        self.keep(&pulled);
    }

    /// Removes the images written down that no container uses, whoever made it and running or not. One that has a
    /// name no pull or load of this service gave it is somebody else's from then on. Nothing is forced. `held` are
    /// names that were loaded for an app that is still to be applied.
    // shortcut: a `docker pull` by hand of the very name this service pulled cannot be told apart, so such an
    // image goes too once no container uses it.
    async fn prune(&self, held: &BTreeSet<String>) -> Result<(), &'static str> {
        let mut pulled = self.pulled();
        if pulled.is_empty() {
            return Ok(());
        }
        let used = self.must("GET", "/containers/json?all=true", None).await?;
        let used: Vec<Used> = serde_json::from_slice(&used).map_err(unavailable)?;
        let mut images: BTreeMap<String, BTreeSet<String>> =
            self.images().await?.into_iter().map(|one| (one.id, names(one.repo_tags, one.repo_digests))).collect();
        for (id, ours) in std::mem::take(&mut pulled) {
            let Some(has) = images.remove(&id) else { continue };
            if !has.is_subset(&ours) {
                continue;
            }
            if used.iter().any(|one| one.image == id) || !has.is_disjoint(held) {
                pulled.insert(id, ours);
                continue;
            }
            // By each tag first: Docker does not delete by id what has several.
            let mut gone = true;
            for name in has.iter().filter(|name| !name.contains('@')).chain([&id]) {
                let (status, _) = self.call("DELETE", &format!("/images/{name}"), None).await?;
                gone = matches!(status, 200 | 404);
                if !gone {
                    tracing::warn!("Docker: {status} removing the image {name}");
                    break;
                }
            }
            if !gone {
                pulled.insert(id, ours);
            }
        }
        self.keep(&pulled);
        Ok(())
    }

    /// Deletes a container that was found to be this service's. No volume goes with it: `v` is never set.
    async fn delete(&self, container: &str) -> Result<(), &'static str> {
        self.must("POST", &format!("/containers/{container}/stop?t=10"), None).await?;
        self.must("DELETE", &format!("/containers/{container}?force=true"), None).await.map(drop)
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), &'static str> {
        self.must("POST", &format!("/containers/{from}/rename?name={to}"), None).await.map(drop)
    }

    /// Puts right what a failed or cut off replacement left: a new container that was not accepted goes, and the
    /// old one comes back.
    async fn recover(&self, id: &Id) -> Result<(), &'static str> {
        let old = format!("{}{OLD}", id.container);
        let mut new = self.inspect(&id.container).await?;
        if new.as_ref().is_some_and(|new| new.ours(id) && !new.accepted()) {
            self.delete(&id.container).await?;
            new = None;
        }
        if !self.inspect(&old).await?.is_some_and(|old| old.ours(id)) {
            return Ok(());
        }
        match new {
            None => {
                self.rename(&old, &id.container).await?;
                match self.call("POST", &format!("/containers/{}/start", id.container), None).await?.0 {
                    204 | 304 => Ok(()),
                    // Docker answers and will not: not `docker_unavailable`, which the Node asks again for ever.
                    status => {
                        tracing::warn!("Docker: {status} starting {} again", id.container);
                        Err("deploy.recover_failed")
                    }
                }
            }
            Some(new) if new.ours(id) => self.delete(&old).await,
            // Somebody else's has the name now.
            Some(_) => Ok(()),
        }
    }

    /// `recover` for every app, for a start after a stop in the middle of a change.
    pub async fn recover_all(&self) -> Result<(), &'static str> {
        let listed = self.list().await?;
        let ids: BTreeSet<String> = listed.into_iter().filter_map(|mut one| one.labels.take()?.remove(APP)).collect();
        for id in ids.iter().filter_map(|app| Id::parse(app)) {
            self.recover(&id).await?;
        }
        Ok(())
    }

    /// Creates and starts `app` under `id`'s name, which is free, and watches it.
    async fn start(&self, id: &Id, app: &App, spec: &str, image: &str, digest: &str) -> Result<(), &'static str> {
        let named = if app.build.is_some() { image } else { &app.image };
        let env: Vec<String> = app.env.iter().map(|(key, value)| format!("{key}={value}")).collect();
        let (mut exposed, mut bindings) = (serde_json::Map::new(), BTreeMap::<String, Vec<Value>>::new());
        for port in &app.ports {
            let inside = format!("{}/tcp", port.container);
            exposed.insert(inside.clone(), json!({}));
            let outside = json!({ "HostIp": "127.0.0.1", "HostPort": port.host.to_string() });
            bindings.entry(inside).or_default().push(outside);
        }
        let info = self.must("GET", "/info", None).await?;
        let driver = serde_json::from_slice::<Info>(&info).map_err(unavailable)?.logging_driver;
        // All that is ever said of a container.
        let mut body = json!({
            "Image": image,
            "Env": env,
            "ExposedPorts": exposed,
            "Labels": { APP: id.app, SPEC: spec, IMAGE: named, DIGEST: digest },
            "HostConfig": {
                "NetworkMode": "bridge",
                "PortBindings": bindings,
                "SecurityOpt": ["no-new-privileges"],
                "CapDrop": ["ALL"],
                "CapAdd": CAPABILITIES,
                "PidsLimit": PIDS,
                "Memory": MEMORY_BYTES,
                "MemorySwap": MEMORY_BYTES,
                "RestartPolicy": { "Name": "no" },
            },
        });
        // Other drivers refuse these options; where they send the log is the server owner's choice.
        if matches!(driver.as_str(), "json-file" | "local") {
            let options = json!({ "max-size": LOG_FILE, "max-file": LOG_FILES });
            body["HostConfig"]["LogConfig"] = json!({ "Type": driver, "Config": options });
        }
        let path = format!("/containers/create?name={}", id.container);
        match self.call("POST", &path, Some(&body)).await? {
            (201, _) => {}
            (status, _) => {
                tracing::warn!("Docker: {status} creating {}", id.container);
                return Err("deploy.start_failed");
            }
        }
        // Asked of Docker itself, whatever the image said.
        if self.inspect(&id.container).await?.is_none_or(|made| !made.mounts.is_empty()) {
            return Err("deploy.image_volumes");
        }
        let started = self.call("POST", &format!("/containers/{}/start", id.container), None).await?;
        if !matches!(started.0, 204 | 304) {
            return Err("deploy.start_failed");
        }
        sleep(self.settle).await;
        if !self.inspect(&id.container).await?.is_some_and(|new| new.running() && new.restart_count == 0) {
            return Err("deploy.start_failed");
        }
        let policy = json!({ "RestartPolicy": { "Name": KEPT } });
        self.must("POST", &format!("/containers/{}/update", id.container), Some(&policy)).await.map(drop)
    }

    /// Pulls `app`'s image and gives its name here.
    async fn pulled_image(&self, app: &App) -> Result<(String, Image), &'static str> {
        let (repository, version) = image(&app.image).ok_or("deploy.image_refused")?;
        let at = if version.starts_with("sha256:") { '@' } else { ':' };
        let reference = format!("{repository}{at}{version}");
        let before = self.images().await?;
        self.pull(repository, version).await?;
        let found = self.must("GET", &format!("/images/{reference}/json"), None).await?;
        let found: Image = serde_json::from_slice(&found).map_err(unavailable)?;
        self.note(before, &found);
        Ok((reference, found))
    }

    /// The image that was loaded for this build; `deploy.image_missing` when it is not here.
    async fn built_image(&self, id: &Id, source: &Build) -> Result<(String, Image), &'static str> {
        let reference = built(&id.app, source);
        match self.call("GET", &format!("/images/{reference}/json"), None).await? {
            (404, _) => Err("deploy.image_missing"),
            (200, body) => Ok((reference, serde_json::from_slice(&body).map_err(unavailable)?)),
            (status, _) => Err(unavailable(status)),
        }
    }

    /// Gets the image, then replaces what runs; if the new one does not keep running, the old one is back.
    async fn apply(&self, id: &Id, app: &App, spec: &str) -> Result<(), &'static str> {
        self.recover(id).await?;
        let current = self.inspect(&id.container).await?;
        match &current {
            Some(current) if !current.ours(id) => return Err("deploy.name_taken"),
            Some(current) if current.label(SPEC) == Some(spec) && current.accepted() && current.running() => {
                return Ok(());
            }
            Some(_) => {}
            None if self.apps().await?.len() >= MAX_APPS => return Err("deploy.too_many"),
            None => {}
        }
        let (reference, found) = match &app.build {
            Some(source) => self.built_image(id, source).await?,
            None => self.pulled_image(app).await?,
        };
        if found.config.and_then(|config| config.volumes).is_some_and(|volumes| !volumes.is_empty()) {
            return Err("deploy.image_volumes");
        }
        let digest = found.repo_digests.into_iter().flatten().next();
        let digest = digest.and_then(|one| one.split_once('@').map(|(_, digest)| digest.to_owned()));
        let digest = digest.unwrap_or(found.id);

        let made = async {
            if current.is_some() {
                // Renamed first: a stop in between leaves what `recover` knows.
                self.rename(&id.container, &format!("{}{OLD}", id.container)).await?;
                self.must("POST", &format!("/containers/{}{OLD}/stop?t=10", id.container), None).await?;
            }
            self.start(id, app, spec, &reference, &digest).await
        }
        .await;
        match made {
            Ok(()) if current.is_some() => self.delete(&format!("{}{OLD}", id.container)).await,
            Ok(()) => Ok(()),
            Err(code) => match self.recover(id).await {
                // The old one is back: this was a try, which is not to be repeated by itself.
                Ok(()) if code == "deploy.docker_unavailable" => Err("deploy.start_failed"),
                Ok(()) => Err(code),
                // Whenever it is asked again, the first thing done is to bring the old one back.
                Err(second) => {
                    tracing::error!("{}: {code}, then {second} while bringing the old container back", id.app);
                    Err(second)
                }
            },
        }
    }

    async fn remove(&self, id: &Id) -> Result<(), &'static str> {
        let current = self.inspect(&id.container).await?;
        if current.as_ref().is_some_and(|current| !current.ours(id)) {
            return Err("deploy.name_taken");
        }
        let old = format!("{}{OLD}", id.container);
        if self.inspect(&old).await?.is_some_and(|old| old.ours(id)) {
            self.delete(&old).await?;
        }
        if current.is_some() {
            self.delete(&id.container).await?;
        }
        Ok(())
    }
}

/// The status of an HTTP answer.
fn status(answer: &[u8]) -> Option<u16> {
    let rest = answer.strip_prefix(b"HTTP/1.0 ").or_else(|| answer.strip_prefix(b"HTTP/1.1 "))?;
    std::str::from_utf8(rest.get(..3)?).ok()?.parse().ok()
}

struct Service {
    docker: Docker,
    approvals: Store,
    /// Where `porthmos-build` listens.
    builder: PathBuf,
    log: AuditLog,
    refusals: Refusals,
    /// One change at a time. Holds, by app, the name of what was loaded for it and not applied yet.
    changing: Mutex<BTreeMap<String, String>>,
    /// One image is built and loaded at a time.
    loading: Mutex<()>,
}

impl Service {
    /// Answers one request from the Node's user.
    async fn answer(&self, uid: u32, request: Request) -> Reply {
        let (operation, parts, app) = match &request {
            Request::Report {} => return self.docker.apps().await.map_or_else(error, Reply::Apps),
            Request::Apply { project, environment, name, app, secrets } => {
                ("apply", [project, environment, name], Some((app, secrets)))
            }
            Request::Remove { project, environment, name } => ("remove", [project, environment, name], None),
            // Answered with a log: `build`.
            Request::Build { .. } => return error("deploy.bad_request"),
        };
        let [project, environment, name] = parts;
        // With the values in place, and what it is known by without them.
        let checked = app.map(|(app, secrets)| {
            let versions = secrets.iter().map(|(key, secret)| (key.clone(), secret.version)).collect();
            let full = filled(app, secrets)?;
            refused(project, environment, name, &full).map(|()| (full, spec(app, &versions)))
        });
        let checked = checked.transpose().and_then(|app| Ok((Id::new(project, environment, name)?, app)));
        let (id, app) = match checked {
            Ok(checked) => checked,
            Err(code) => {
                refuse(&self.refusals, Some(uid), code);
                return error(code);
            }
        };
        let approved = self.approvals.load(project).and_then(|(record, _)| {
            let listed = match &request {
                Request::Apply { app, secrets, .. } => {
                    record.environment == *environment
                        && record.apps.get(name).is_some_and(|one| {
                            let versions = secrets.iter().map(|(key, secret)| (key, &secret.version));
                            one.app == *app && one.secrets.iter().eq(versions)
                        })
                }
                _ => record.remove.contains(&format!("{environment}/{name}")),
            };
            listed.then_some(()).ok_or("approval.not_approved")
        });
        if let Err(code) = approved {
            refuse(&self.refusals, Some(uid), code);
            return error(code);
        }
        // What is changed and to what; of the environment only the names.
        let mut payload = json!({ "uid": uid, "operation": operation, "app": id.app });
        if let Some((app, _)) = &app {
            payload["image"] = json!(app.image);
            if let Some(source) = &app.build {
                payload["build"] = json!(source);
            }
            payload["ports"] = json!(app.ports);
            payload["env"] = json!(app.env.keys().collect::<Vec<_>>());
        }
        let mut held = self.changing.lock().await;
        let subject = Subject::new(SubjectKind::System, format!("uid:{uid}"));
        let write = |outcome, payload: Value| {
            let written = handler::append(&self.log, &subject, "deploy.request", outcome, payload);
            written.inspect_err(|error| tracing::error!("audit of a change failed: {}", error.code))
        };
        // Written down before anything is touched, or nothing is.
        if write(Outcome::Ok, payload.clone()).is_err() {
            return error("deploy.audit_failed");
        }
        let done = match app {
            Some((app, spec)) => self.docker.apply(&id, &app, &spec).await,
            None => self.docker.remove(&id).await,
        };
        // Used now, or not wanted any more; unless Docker could not be asked, in which case it is asked again.
        if done != Err("deploy.docker_unavailable") {
            held.remove(&id.app);
        }
        // After a failure too: what was pulled for it is not needed.
        self.prune(&held).await;
        match done {
            Ok(()) => Reply::Done(true),
            Err(code) => {
                payload["code"] = json!(code);
                // What was done is on record already.
                let _ = write(Outcome::Failed, payload);
                error(code)
            }
        }
    }
}

impl Service {
    /// What stays behind is not the request's failure.
    async fn prune(&self, held: &BTreeMap<String, String>) {
        if let Err(code) = self.docker.prune(&held.values().cloned().collect()).await {
            tracing::warn!("cannot remove unused images: {code}");
        }
    }

    /// Has `porthmos-build` build an approved app's image and loads it. The log's end comes back whatever came of
    /// it, and with an error a code.
    async fn build(&self, uid: u32, parts: [&str; 3], source: &Build) -> (Vec<u8>, Result<(), String>) {
        let [project, environment, name] = parts;
        let checked = Id::new(project, environment, name).and_then(|id| {
            build::git_source(source).ok_or("deploy.image_refused")?;
            let (record, _) = self.approvals.load(project)?;
            let listed = record.environment == environment
                && record.apps.get(name).is_some_and(|one| one.app.build.as_ref() == Some(source));
            listed.then_some(id).ok_or("approval.not_approved")
        });
        let id = match checked {
            Ok(id) => id,
            Err(code) => {
                refuse(&self.refusals, Some(uid), code);
                return (Vec::new(), Err(code.into()));
            }
        };
        let reference = built(&id.app, source);
        let subject = Subject::new(SubjectKind::System, format!("uid:{uid}"));
        let mut payload =
            json!({ "uid": uid, "operation": "build", "app": id.app, "image": reference, "build": source });
        let write = |outcome, payload: Value| {
            let written = handler::append(&self.log, &subject, "deploy.request", outcome, payload);
            written.inspect_err(|error| tracing::error!("audit of a change failed: {}", error.code))
        };
        if write(Outcome::Ok, payload.clone()).is_err() {
            return (Vec::new(), Err("deploy.audit_failed".into()));
        }
        let _one = self.loading.lock().await;
        let (log, answer) = match self.ask_builder([project, environment, name], source).await {
            Ok(built) => built,
            Err(code) => return (Vec::new(), Err(code.into())),
        };
        let done = match answer {
            Ok((bytes, mut stream)) => {
                let mut archive = (&mut stream).take(bytes);
                let folder = self.docker.pulled.with_file_name("load");
                let loaded = self.load(&id, &reference, bytes, &folder, &mut archive, |image_id| {
                    // What was built cannot be seen before it is approved; which it was is written down.
                    let mut payload = payload.clone();
                    payload["id"] = json!(image_id);
                    let _ = write(Outcome::Ok, payload);
                });
                let loaded = loaded.await;
                let _ = std::fs::remove_dir_all(&folder);
                loaded.map_err(String::from)
            }
            Err(code) => Err(code),
        };
        if let Err(code) = &done {
            payload["code"] = json!(code);
            let _ = write(Outcome::Failed, payload);
        }
        (log, done)
    }

    /// The log's end, and the image's size and the stream it follows on, or the builder's code.
    async fn ask_builder(
        &self, parts: [&str; 3], source: &Build,
    ) -> Result<(Vec<u8>, Result<(u64, BufReader<UnixStream>), String>), &'static str> {
        let [project, environment, name] = parts.map(String::from);
        let request = build::Request::Build { project, environment, name, build: source.clone() };
        let mut line = serde_json::to_vec(&request).map_err(unavailable)?;
        line.push(b'\n');
        let mut stream = UnixStream::connect(&self.builder).await.map_err(|_| "build.unavailable")?;
        stream.write_all(&line).await.map_err(|_| "build.unavailable")?;
        let mut stream = BufReader::new(stream);
        line.clear();
        let mut log = Vec::new();
        let answer = timeout(BUILD_TIME, async {
            (&mut stream).take(4096).read_until(b'\n', &mut line).await.ok()?;
            let answer: Answer = serde_json::from_slice(&line).ok()?;
            (answer.log <= build::LOG_BYTES).then_some(())?;
            (&mut stream).take(answer.log).read_to_end(&mut log).await.ok()?;
            Some(answer)
        })
        .await;
        // The builder was there and did not say what came of it: its unit ended it. Not asked again by itself.
        let Ok(Some(answer)) = answer else { return Err("build.lost") };
        let image = match answer.error {
            Some(said) => Err(build::code(&said)),
            None if !(1..=IMAGE_BYTES).contains(&answer.image) => Err("build.failed".into()),
            None => Ok((answer.image, stream)),
        };
        Ok((log, image))
    }

    async fn load(
        &self, id: &Id, reference: &str, bytes: u64, folder: &Path, input: &mut (impl AsyncRead + Unpin),
        loaded_as: impl FnOnce(&str),
    ) -> Result<(), &'static str> {
        // Also what a stop in the middle of one left.
        let _ = std::fs::remove_dir_all(folder);
        std::fs::create_dir(folder).map_err(unavailable)?;
        // Once beside Docker here, and again in Docker's own folder, which is taken to be on the same disk.
        if free_bytes(folder)? < 2 * bytes + SPARE_BYTES {
            return Err("deploy.disk_low");
        }
        let image = archive::unpack(input, folder).await?;
        image.fits(reference, free_bytes(folder)?)?;
        let mut held = self.changing.lock().await;
        let loaded = self.docker.load(&image, reference).await;
        if let Ok(image_id) = &loaded {
            held.insert(id.app.clone(), reference.into());
            loaded_as(image_id);
        }
        self.prune(&held).await;
        loaded.map(drop)
    }
}

fn free_bytes(folder: &Path) -> Result<u64, &'static str> {
    let space = nix::sys::statvfs::statvfs(folder).map_err(unavailable)?;
    #[allow(clippy::useless_conversion, reason = "the fields are narrower on 32-bit")]
    Ok(u64::from(space.blocks_available()).saturating_mul(u64::from(space.fragment_size())))
}

fn error(code: &str) -> Reply {
    Reply::Error(code.into())
}

fn refuse(log: &Refusals, uid: Option<u32>, code: &str) {
    let caller = uid.map_or_else(|| "uid:unknown".into(), |uid| format!("uid:{uid}"));
    let subject = Subject::new(SubjectKind::System, &caller);
    let written = log.append(&caller, &subject, "deploy.request", Outcome::Denied, json!({ "uid": uid, "code": code }));
    if let Err(error) = written {
        tracing::error!("audit of a refusal failed: {}", error.code);
    }
}

/// Answers `caller` over `docker`, and refuses everyone else.
pub async fn serve<T>(
    listener: UnixListener, caller: u32, docker: Docker, builder: PathBuf, log: AuditLog, approvals: Store,
) -> T {
    let refusals = Refusals::new(log.clone());
    let (changing, loading) = (Mutex::default(), Mutex::new(()));
    let service = Arc::new(Service { docker, approvals, builder, log, refusals, changing, loading });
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
            refuse(&service.refusals, uid, "deploy.caller_refused");
            continue;
        }
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            refuse(&service.refusals, uid, "deploy.busy");
            continue;
        };
        let service = service.clone();
        // A change goes on to its end even if the caller leaves.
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
    // `take` leaves a longer line without its end. Serde's words are not kept: they can repeat a value.
    let request = serde_json::from_slice::<Request>(&line).ok().filter(|_| line.last() == Some(&b'\n'));
    let reply = match request {
        Some(Request::Build { project, environment, name, build }) => {
            let (log, done) = service.build(uid, [&project, &environment, &name], &build).await;
            let answer = Answer { error: done.err(), log: log.len() as u64, image: 0 };
            let Ok(mut line) = serde_json::to_vec(&answer) else { return };
            line.push(b'\n');
            line.extend_from_slice(&log);
            let _ = timeout(SEND_TIME, stream.write_all(&line)).await;
            return;
        }
        Some(request) => service.answer(uid, request).await,
        None => {
            refuse(&service.refusals, Some(uid), "deploy.bad_request");
            error("deploy.bad_request")
        }
    };
    let Ok(mut reply) = serde_json::to_vec(&reply) else { return };
    reply.push(b'\n');
    let _ = timeout(SEND_TIME, stream.write_all(&reply)).await;
}

/// Serves on the socket systemd passes, for ever, writing to `audit`.
pub async fn run(audit: &Path) -> io::Result<std::convert::Infallible> {
    let user = nix::unistd::User::from_name(CALLER)?;
    let caller = user.ok_or_else(|| io::Error::other(format!("there is no user {CALLER}")))?.uid.as_raw();
    let listener = crate::helper::passed()?.into_iter().next().expect("at least one was passed");
    let listener = std::os::unix::net::UnixListener::from(listener);
    listener.local_addr().map_err(|_| io::Error::other("what was passed is not a Unix socket"))?;
    listener.set_nonblocking(true)?;
    let log = AuditLog::open(audit, chrono::Utc::now).map_err(io::Error::other)?;
    let docker = Docker { socket: DOCKER.into(), settle: SETTLE, pulled: audit.with_file_name("images.json") };
    if let Err(code) = docker.recover_all().await {
        tracing::warn!("cannot look for a change that was cut off: {code}");
    }
    let builder = build::SOCKET.into();
    serve(UnixListener::from_std(listener)?, caller, docker, builder, log, Store::default()).await
}

/// One request on a connection of its own. `deploy.unavailable` when the service cannot be had, in which case
/// nothing says whether it was done.
pub async fn ask(socket: &Path, request: &Request) -> Result<Reply, &'static str> {
    let exchange = async {
        let mut stream = BufReader::new(UnixStream::connect(socket).await?);
        let mut line = serde_json::to_vec(request)?;
        line.push(b'\n');
        stream.write_all(&line).await?;
        line.clear();
        (&mut stream).take(ANSWER_BYTES as u64).read_until(b'\n', &mut line).await?;
        Ok::<Reply, io::Error>(serde_json::from_slice(&line)?)
    };
    match timeout(ASK_TIME, exchange).await {
        Ok(Ok(reply)) => Ok(reply),
        _ => Err("deploy.unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_images_of_public_registries_are_named() {
        let digest = format!("sha256:{}", "a".repeat(64));
        for (text, repository, version) in [
            ("nginx", "nginx", "latest"),
            ("nginx:1.27-alpine", "nginx", "1.27-alpine"),
            ("library/nginx", "library/nginx", "latest"),
            ("ghcr.io/acme/shop:1.4.2", "ghcr.io/acme/shop", "1.4.2"),
            (&format!("quay.io/a/b@{digest}"), "quay.io/a/b", &digest),
            (&format!("quay.io/a/b:v1@{digest}"), "quay.io/a/b", &digest),
        ] {
            assert_eq!(image(text), Some((repository, version)), "{text}");
        }
        for text in [
            "",
            "Nginx",
            "nginx:",
            "nginx:-x",
            "nginx latest",
            "nginx?tag=a",
            "nginx&x",
            "../nginx",
            "a/../b",
            "a//b",
            "/nginx",
            "-nginx",
            "localhost/a",
            "localhost:5000/a",
            "registry:5000/a",
            "127.0.0.1/a",
            "169.254.169.254/a",
            "0x7f.0x1/a",
            "host.docker.internal/a",
            "nas.local/a",
            "box.lan/a",
            "example.com:443/a",
            "[::1]/a",
            "user@ghcr.io/a",
            "nginx@sha256:abc",
            "nginx@md5:abc",
            "porthmos.invalid/shop/prod/web:1",
        ] {
            assert_eq!(image(text), None, "{text}");
        }
    }

    #[test]
    fn a_secret_value_takes_the_place_of_its_reference_only() {
        let env = [("TOKEN".into(), "secret://s/p/token".into()), ("MODE".into(), "x".into())].into();
        let app = App { image: "nginx".into(), ports: Vec::new(), env, ..App::default() };
        let value = |key: &str| Values::from([(key.into(), Secret { version: 1, value: "hunter2".into() })]);
        assert_eq!(filled(&app, &value("TOKEN")).unwrap().env["TOKEN"], "hunter2");
        for key in ["MODE", "OTHER"] {
            assert_eq!(filled(&app, &value(key)), Err("deploy.env_refused"), "{key}");
        }
        let unfilled = filled(&app, &Values::new()).unwrap();
        assert_eq!(refused("s", "p", "w", &unfilled), Err("deploy.env_refused"));
        let version = |version| spec(&app, &[("TOKEN".into(), version)].into());
        assert_ne!(version(1), version(2));
    }

    #[test]
    fn an_app_is_held_to_names_ports_and_plain_values() {
        let port = |host: u16| porthmos_module_repo::Port {
            host: host.try_into().unwrap(),
            container: 80.try_into().unwrap(),
        };
        let app = |ports: &[u16], env: &[(&str, &str)]| App {
            image: "nginx".into(),
            ports: ports.iter().map(|&host| port(host)).collect(),
            env: env.iter().map(|&(key, value)| (key.into(), value.into())).collect(),
            ..App::default()
        };
        assert_eq!(refused("shop", "prod", "web", &app(&[8080, 9000], &[("A_1", "x")])), Ok(()));
        for bad in ["", "a.b", "a/b", "A", "a b", "a?x", &"a".repeat(64)] {
            assert_eq!(refused("shop", "prod", bad, &app(&[], &[])), Err("deploy.name_invalid"), "{bad}");
            assert_eq!(refused(bad, "prod", "web", &app(&[], &[])), Err("deploy.name_invalid"), "{bad}");
        }
        for ports in [&[80][..], &[443], &[2019], &[22], &[8080, 8080]] {
            assert_eq!(refused("s", "p", "w", &app(ports, &[])), Err("deploy.port_refused"), "{ports:?}");
        }
        let long = "x".repeat(MAX_ENV_BYTES);
        for env in [("", "x"), ("1A", "x"), ("A=B", "x"), ("A", "\0"), ("A", "secret://s/p/n"), ("A", &long)] {
            assert_eq!(refused("s", "p", "w", &app(&[], &[env])), Err("deploy.env_refused"), "{env:?}");
        }
    }
}
