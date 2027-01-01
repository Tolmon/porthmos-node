//! porthmos-deploy on a socket of our own, with a stand-in for Docker: what it asks of Docker, and what it refuses.
//! `scripts/deploy-check.sh` does it again with a real one.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use porthmos_audit::AuditLog;
use porthmos_module_repo::{App, Build, Port};
use porthmos_node::deploy::{self, Docker, Reply, Request};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

/// What a stand-in Docker holds. An image whose name says so fails to pull, declares a volume or exits at once.
#[derive(Default)]
struct Host {
    containers: BTreeMap<String, Value>,
    /// Every request that changes something.
    asked: Vec<String>,
    created: Vec<Value>,
    /// Each image's id and its tags.
    images: BTreeMap<String, BTreeSet<String>>,
    /// Docker's logging driver; `json-file` if empty.
    driver: &'static str,
    /// Another process has the port: nothing starts.
    port_taken: bool,
    /// What Docker will not do to any container: `stop`, `rename` or `DELETE`.
    refuses: &'static str,
}

impl Host {
    fn answer(&mut self, method: &str, path: &str, body: &str) -> (u16, String) {
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        if method != "GET" {
            self.asked.push(format!("{method} {path}"));
        }
        let parts: Vec<&str> = path.split('/').skip(1).collect();
        // An image's id is made of its reference, so a tag names one image.
        let id = |name: &str| format!("sha256:{name}").replace('/', "_");
        match (method, &parts[..]) {
            ("GET", ["info"]) => {
                let driver = if self.driver.is_empty() { "json-file" } else { self.driver };
                (200, json!({ "LoggingDriver": driver }).to_string())
            }
            ("GET", ["images", "json"]) => {
                let listed = self.images.iter().map(|(id, tags)| json!({ "Id": id, "RepoTags": tags }));
                (200, Value::from(listed.collect::<Vec<_>>()).to_string())
            }
            ("DELETE", ["images", rest @ ..]) => {
                let name = rest.join("/");
                let Some(found) = self.images.iter().find(|(id, tags)| **id == name || tags.contains(&name)) else {
                    return (404, String::new());
                };
                let found = found.0.clone();
                let tags = self.images.get_mut(&found).unwrap();
                tags.remove(&name);
                if tags.is_empty() {
                    self.images.remove(&found);
                }
                (200, "[]".into())
            }
            ("GET", ["containers", "json"]) => {
                let listed = self.containers.iter().map(|(name, one)| {
                    let state = if one["State"]["Running"] == true { "running" } else { "exited" };
                    let image = id(one["Config"]["Image"].as_str().unwrap_or_default());
                    let labels = &one["Config"]["Labels"];
                    json!({ "Names": [format!("/{name}")], "State": state, "Labels": labels, "ImageID": image })
                });
                (200, Value::from(listed.collect::<Vec<_>>()).to_string())
            }
            ("POST", ["images", "create"]) if query.contains("missing") => {
                (200, "{\"status\":\"Pulling\"}\r\n{\"error\":\"no such image\"}\r\n".into())
            }
            ("POST", ["images", "create"]) => {
                let (from, tag) = query.strip_prefix("fromImage=").unwrap().split_once("&tag=").unwrap();
                let name = format!("{from}:{tag}");
                self.images.entry(id(&name)).or_default().insert(name);
                (200, "{\"status\":\"Pulled\"}\r\n".into())
            }
            ("POST", ["images", "load"]) => {
                let start = body.find("porthmos.invalid/").unwrap();
                let name = body[start..].split('"').next().unwrap().to_owned();
                self.images.entry(id(&name)).or_default().insert(name);
                (200, "{\"stream\":\"Loaded\"}\r\n".into())
            }
            ("GET", ["images", name @ .., "json"])
                if name[0] == "porthmos.invalid" && !self.images.contains_key(&id(&name.join("/"))) =>
            {
                (404, String::new())
            }
            ("GET", ["images", name @ .., "json"]) => {
                let found = id(&name.join("/"));
                let volumes = path.contains("volume").then(|| json!({ "/data": {} }));
                (
                    200,
                    json!({
                        "Id": found, "RepoTags": self.images.get(&found), "RepoDigests": ["a@sha256:2"],
                        "Config": { "Volumes": volumes },
                    })
                    .to_string(),
                )
            }
            ("POST", ["containers", "create"]) => {
                let name = query.strip_prefix("name=").unwrap().to_owned();
                if self.containers.contains_key(&name) {
                    return (409, String::new());
                }
                let asked: Value = serde_json::from_str(body).unwrap();
                self.created.push(asked.clone());
                let one = json!({
                    "Config": { "Labels": asked["Labels"], "Image": asked["Image"] },
                    "State": { "Running": false }, "HostConfig": asked["HostConfig"], "Mounts": [],
                });
                self.containers.insert(name, one);
                (201, "{}".into())
            }
            (_, ["containers", name, rest @ ..]) => {
                let Some(one) = self.containers.get_mut(*name) else { return (404, String::new()) };
                if self.refuses == rest.first().copied().unwrap_or(method) {
                    return (500, String::new());
                }
                match (method, rest) {
                    ("GET", ["json"]) => return (200, one.to_string()),
                    ("POST", ["start"]) if self.port_taken => return (500, String::new()),
                    ("POST", ["start"]) => {
                        let exits = one["Config"]["Image"].as_str().unwrap().contains("exits");
                        one["State"]["Running"] = (!exits).into();
                    }
                    ("POST", ["stop"]) => one["State"]["Running"] = false.into(),
                    ("POST", ["update"]) => {
                        let asked: Value = serde_json::from_str(body).unwrap();
                        one["HostConfig"]["RestartPolicy"] = asked["RestartPolicy"].clone();
                    }
                    ("POST", ["rename"]) => {
                        let to = query.strip_prefix("name=").unwrap().to_owned();
                        let one = self.containers.remove(*name).unwrap();
                        self.containers.insert(to, one);
                    }
                    ("DELETE", []) => {
                        self.containers.remove(*name);
                    }
                    _ => return (400, String::new()),
                }
                (204, String::new())
            }
            _ => (400, String::new()),
        }
    }
}

struct Service {
    dir: tempfile::TempDir,
    host: Arc<Mutex<Host>>,
}

impl Service {
    fn start(caller: u32) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let host = Arc::new(Mutex::new(Host::default()));
        let docker = UnixListener::bind(dir.path().join("docker.sock")).unwrap();
        let held = host.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = docker.accept().await.unwrap();
                let (mut request, mut chunk) = (Vec::new(), [0; 4096]);
                let (head, body) = loop {
                    let read = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                    let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: "));
                    if body.len() >= length.unwrap().parse::<usize>().unwrap() {
                        break (head.to_owned(), body.to_owned());
                    }
                };
                let mut line = head.split(' ');
                let (method, path) = (line.next().unwrap(), line.next().unwrap());
                let (status, answer) = held.lock().unwrap().answer(method, path, &body);
                let answer = format!("HTTP/1.0 {status} x\r\n\r\n{answer}");
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let docker = Docker {
            socket: dir.path().join("docker.sock"),
            settle: Duration::from_millis(1),
            pulled: dir.path().join("images.json"),
        };
        let listener = UnixListener::bind(dir.path().join("deploy.sock")).unwrap();
        tokio::spawn(deploy::serve::<()>(listener, caller, docker, log));
        Self { dir, host }
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("deploy.sock")
    }

    async fn ask(&self, request: Request) -> Reply {
        deploy::ask(&self.socket(), &request).await.unwrap()
    }

    async fn apply(&self, app: App) -> Reply {
        let (project, environment, name) = ("shop".into(), "prod".into(), "web".into());
        self.ask(Request::Apply { project, environment, name, app, secrets: Default::default() }).await
    }

    async fn remove(&self) -> Reply {
        let (project, environment, name) = ("shop".into(), "prod".into(), "web".into());
        self.ask(Request::Remove { project, environment, name }).await
    }

    /// Sends a line as it is, and gives what comes back.
    async fn send(&self, line: &[u8]) -> String {
        let mut stream = UnixStream::connect(self.socket()).await.unwrap();
        let _ = stream.write_all(line).await;
        let mut answer = String::new();
        let _ = stream.read_to_string(&mut answer).await;
        answer
    }

    fn audit(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default()
    }

    fn containers(&self) -> Vec<(String, bool, String)> {
        let host = self.host.lock().unwrap();
        let one = |(name, one): (&String, &Value)| {
            let image = one["Config"]["Image"].as_str().unwrap_or_default().to_owned();
            (name.clone(), one["State"]["Running"] == true, image)
        };
        host.containers.iter().map(one).collect()
    }
}

fn me() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

fn app(image: &str) -> App {
    let port = Port { host: 8080.try_into().unwrap(), container: 80.try_into().unwrap() };
    App {
        image: image.into(),
        ports: vec![port],
        env: [("TOKEN".to_owned(), "hunter2".to_owned())].into(),
        ..App::default()
    }
}

const NAME: &str = "porthmos-shop.prod.web";

#[tokio::test]
async fn an_app_is_created_replaced_and_removed_in_one_shape() {
    let service = Service::start(me());
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    assert_eq!(service.containers(), [(NAME.to_owned(), true, "nginx:1".to_owned())]);
    let asked = service.host.lock().unwrap().created[0].clone();
    assert_eq!(
        asked,
        json!({
            "Image": "nginx:1", "Env": ["TOKEN=hunter2"], "ExposedPorts": { "80/tcp": {} },
            "Labels": {
                "porthmos.app": "shop/prod/web", "porthmos.spec": deploy::spec(&app("nginx:1"), &Default::default()),
                "porthmos.image": "nginx:1", "porthmos.digest": "sha256:2",
            },
            "HostConfig": {
                "NetworkMode": "bridge", "PortBindings": { "80/tcp": [{ "HostIp": "127.0.0.1", "HostPort": "8080" }] },
                "SecurityOpt": ["no-new-privileges"], "PidsLimit": 512, "Memory": 536870912, "MemorySwap": 536870912,
                "CapDrop": ["ALL"],
                "CapAdd": ["CHOWN", "DAC_OVERRIDE", "FOWNER", "KILL", "NET_BIND_SERVICE", "SETGID", "SETUID"],
                "LogConfig": { "Type": "json-file", "Config": { "max-size": "10m", "max-file": "3" } },
                "RestartPolicy": { "Name": "no" },
            },
        })
    );
    assert_eq!(service.host.lock().unwrap().containers[NAME]["HostConfig"]["RestartPolicy"]["Name"], "unless-stopped");

    // The same again touches nothing.
    let changes = service.host.lock().unwrap().asked.len();
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    assert_eq!(service.host.lock().unwrap().asked.len(), changes);

    assert_eq!(service.apply(app("nginx:2")).await, Reply::Done(true));
    assert_eq!(service.containers(), [(NAME.to_owned(), true, "nginx:2".to_owned())]);
    let Reply::Apps(apps) = service.ask(Request::Report {}).await else { panic!("no report") };
    assert_eq!(
        (apps[0].app.as_str(), apps[0].state.as_str(), apps[0].image.as_str()),
        ("shop/prod/web", "running", "nginx:2")
    );

    assert_eq!(service.remove().await, Reply::Done(true));
    assert_eq!(service.containers(), []);
    assert_eq!(service.remove().await, Reply::Done(true), "gone already");
    let audit = service.audit();
    assert!(audit.contains("nginx:2") && audit.contains("TOKEN") && !audit.contains("hunter2"), "{audit}");
}

#[tokio::test]
async fn what_cannot_be_started_leaves_the_old_one_running() {
    let service = Service::start(me());
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    for (image, code) in
        [("missing:1", "deploy.pull_failed"), ("volume:1", "deploy.image_volumes"), ("exits:1", "deploy.start_failed")]
    {
        assert_eq!(service.apply(app(image)).await, Reply::Error(code.into()));
        assert_eq!(service.containers(), [(NAME.to_owned(), true, "nginx:1".to_owned())], "{image}");
    }
    assert!(service.audit().contains("deploy.start_failed"));
    // A first start that fails leaves nothing.
    service.remove().await;
    assert_eq!(service.apply(app("exits:1")).await, Reply::Error("deploy.start_failed".into()));
    assert_eq!(service.containers(), []);
}

/// Not `docker_unavailable`, which the Node asks again for ever, ahead of every other app.
#[tokio::test]
async fn an_old_container_that_cannot_be_started_again_has_its_own_code() {
    let service = Service::start(me());
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    service.host.lock().unwrap().port_taken = true;
    assert_eq!(service.apply(app("nginx:2")).await, Reply::Error("deploy.recover_failed".into()));
    assert_eq!(service.containers(), [(NAME.to_owned(), false, "nginx:1".to_owned())], "the old one is kept");
}

/// A `docker save` of no layers that calls itself `busybox:1.36`.
fn archive() -> Vec<u8> {
    let config = format!("blobs/sha256/{}", "a".repeat(64));
    let manifest = json!([{ "Config": config, "RepoTags": ["busybox:1.36"], "Layers": [] }]).to_string();
    let mut out = Vec::new();
    for (name, data) in [(config.as_str(), "{}"), ("manifest.json", manifest.as_str())] {
        let mut header = [0; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
        header[156] = b'0';
        header[257..263].copy_from_slice(b"ustar\0");
        out.extend_from_slice(&header);
        out.extend_from_slice(data.as_bytes());
        out.resize(out.len().div_ceil(512) * 512, 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[tokio::test]
async fn a_built_image_is_loaded_under_our_name_and_kept_until_its_app_has_had_it() {
    let service = Service::start(me());
    let build = Build { git: "https://github.com/acme/shop.git".into(), commit: "c".repeat(40), folder: None };
    let built = App { build: Some(build.clone()), ..App::default() };
    assert_eq!(service.apply(built.clone()).await, Reply::Error("deploy.image_missing".into()));
    assert_eq!(service.containers(), []);

    let load = |name: &str, body: Vec<u8>| {
        let (project, environment, name) = ("shop".into(), "prod".into(), name.into());
        let request = Request::Load { project, environment, name, build: build.clone(), bytes: body.len() as u64 };
        let socket = service.socket();
        async move { deploy::send(&socket, &request, &mut &body[..]).await.unwrap() }
    };
    assert_eq!(load("web", vec![b'x'; 2048]).await, Reply::Error("deploy.archive_refused".into()));
    assert_eq!(load("web", archive()).await, Reply::Done(true));
    let images = || service.host.lock().unwrap().images.values().flatten().cloned().collect::<Vec<_>>();
    let loaded = images();
    assert!(loaded.len() == 1 && loaded[0].starts_with(&format!("porthmos.invalid/shop/prod/web:{}-", build.commit)));
    // Another app's change cleans up in between.
    let other = Request::Remove { project: "shop".into(), environment: "prod".into(), name: "other".into() };
    assert_eq!(service.ask(other).await, Reply::Done(true));
    assert_eq!(images(), loaded);
    assert_eq!(service.apply(built).await, Reply::Done(true));
    assert_eq!(service.containers(), [(NAME.to_owned(), true, loaded[0].clone())]);
    assert_eq!(service.remove().await, Reply::Done(true));
    assert!(images().is_empty());
    assert!(service.audit().contains("\"load\""));
}

#[tokio::test]
async fn what_docker_refuses_for_one_app_is_not_docker_being_away() {
    let service = Service::start(me());
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    let refused = || Reply::Error("deploy.docker_refused".into());
    for what in ["stop", "rename", "DELETE"] {
        service.host.lock().unwrap().refuses = what;
        assert_eq!(service.remove().await == refused(), what != "rename", "{what}");
        service.host.lock().unwrap().refuses = "";
        assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true), "{what}");
    }
    for what in ["stop", "rename"] {
        service.host.lock().unwrap().refuses = what;
        assert_eq!(service.apply(app("nginx:2")).await, refused(), "{what}");
    }
}

#[tokio::test]
async fn only_images_the_service_pulled_and_nothing_uses_are_removed() {
    let service = Service::start(me());
    let images = || service.host.lock().unwrap().images.values().flatten().cloned().collect::<Vec<_>>();
    let by_hand = |name: &str| {
        let id = format!("sha256:{name}");
        service.host.lock().unwrap().images.entry(id).or_default().insert(name.into());
    };
    // The owner's own, unused; and one of the owner's that an app then uses.
    by_hand("mine:1");
    by_hand("nginx:1");
    for image in ["nginx:1", "nginx:2", "nginx:3"] {
        assert_eq!(service.apply(app(image)).await, Reply::Done(true));
    }
    assert_eq!(images(), ["mine:1", "nginx:1", "nginx:3"]);
    // Pulled for a try that failed.
    assert_eq!(service.apply(app("exits:1")).await, Reply::Error("deploy.start_failed".into()));
    assert_eq!(images(), ["mine:1", "nginx:1", "nginx:3"]);
    // A container made by hand, stopped, keeps the image.
    let hand = json!({ "Config": { "Labels": {}, "Image": "nginx:3" }, "State": { "Running": false } });
    service.host.lock().unwrap().containers.insert("hand".into(), hand);
    assert_eq!(service.remove().await, Reply::Done(true));
    assert_eq!(images(), ["mine:1", "nginx:1", "nginx:3"]);
    // A name given by hand makes a pulled image the owner's, also after that name is gone again.
    service.host.lock().unwrap().containers.clear();
    service.host.lock().unwrap().images.get_mut("sha256:nginx:3").unwrap().insert("keep:1".into());
    assert_eq!(service.remove().await, Reply::Done(true));
    service.host.lock().unwrap().images.get_mut("sha256:nginx:3").unwrap().remove("keep:1");
    assert_eq!(service.remove().await, Reply::Done(true));
    assert_eq!(images(), ["mine:1", "nginx:1", "nginx:3"]);
}

#[tokio::test]
async fn a_log_that_docker_sends_elsewhere_is_left_so() {
    let service = Service::start(me());
    service.host.lock().unwrap().driver = "journald";
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    assert_eq!(service.host.lock().unwrap().created[0]["HostConfig"]["LogConfig"], Value::Null);
}

#[tokio::test]
async fn a_change_that_was_cut_off_is_put_back() {
    let service = Service::start(me());
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Done(true));
    {
        // As a stop between the start of the new one and its acceptance leaves it.
        let mut host = service.host.lock().unwrap();
        let old = host.containers.remove(NAME).unwrap();
        let mut new = old.clone();
        new["Config"]["Image"] = "half:1".into();
        new["HostConfig"]["RestartPolicy"]["Name"] = "no".into();
        host.containers.insert(format!("{NAME}.old"), old);
        host.containers.insert(NAME.into(), new);
    }
    let docker = Docker {
        socket: service.dir.path().join("docker.sock"),
        settle: Duration::ZERO,
        pulled: service.dir.path().join("images.json"),
    };
    docker.recover_all().await.unwrap();
    assert_eq!(service.containers(), [(NAME.to_owned(), true, "nginx:1".to_owned())]);
}

#[tokio::test]
async fn a_container_made_by_hand_is_never_touched() {
    let service = Service::start(me());
    let hand = json!({
        "Config": { "Labels": {}, "Image": "mine" }, "State": { "Running": true },
        "HostConfig": { "RestartPolicy": { "Name": "no" } },
    });
    service.host.lock().unwrap().containers.insert(NAME.into(), hand);
    assert_eq!(service.apply(app("nginx:1")).await, Reply::Error("deploy.name_taken".into()));
    assert_eq!(service.remove().await, Reply::Error("deploy.name_taken".into()));
    assert!(service.host.lock().unwrap().asked.is_empty());
}

#[tokio::test]
async fn anything_but_an_app_description_is_refused_before_docker_is_asked() {
    let service = Service::start(me());
    let apply = |app: &str| {
        format!(
            "{{\"operation\":\"apply\",\"project\":\"shop\",\"environment\":\"prod\",\"name\":\"web\",\"app\":{app}}}\n"
        )
    };
    for extra in [
        "\"privileged\":true",
        "\"Binds\":[\"/:/host\"]",
        "\"mounts\":[]",
        "\"network\":\"host\"",
        "\"command\":[\"sh\"]",
        "\"cap_add\":[\"SYS_ADMIN\"]",
    ] {
        let line = apply(&format!("{{\"image\":\"nginx\",{extra}}}"));
        assert_eq!(service.send(line.as_bytes()).await, "{\"error\":\"deploy.bad_request\"}\n", "{extra}");
    }
    let port = apply("{\"image\":\"nginx\",\"ports\":[{\"host\":8080,\"container\":80,\"ip\":\"0.0.0.0\"}]}");
    for line in [
        port.as_bytes(),
        b"{\"operation\":\"report\",\"all\":true}\n",
        b"{\"operation\":\"exec\"}\n",
        b"POST /containers/create HTTP/1.0\n",
        &[&[b'x'; 70 * 1024][..], b"\n"].concat(),
    ] {
        let answer = service.send(line).await;
        // A line past the limit may be cut off by the close before the answer is read.
        assert!(answer.is_empty() && line.len() > 64 * 1024 || answer.contains("deploy.bad_request"), "{answer}");
    }
    for (app, code) in [
        ("{\"image\":\"localhost:5000/a\"}", "deploy.image_refused"),
        ("{\"image\":\"nginx\",\"ports\":[{\"host\":80,\"container\":80}]}", "deploy.port_refused"),
        ("{\"image\":\"nginx\",\"env\":{\"A\":\"secret://a/b/c\"}}", "deploy.env_refused"),
    ] {
        assert_eq!(service.send(apply(app).as_bytes()).await, format!("{{\"error\":\"{code}\"}}\n"));
    }
    let name = apply("{\"image\":\"nginx\"}").replace("\"web\"", "\"../web\"");
    assert_eq!(service.send(name.as_bytes()).await, "{\"error\":\"deploy.name_invalid\"}\n");
    assert!(service.host.lock().unwrap().asked.is_empty());
    assert!(service.audit().contains("deploy.bad_request"));
}

#[tokio::test]
async fn another_user_is_not_heard() {
    let service = Service::start(me() + 1);
    assert_eq!(service.send(b"{\"operation\":\"report\"}\n").await, "");
    assert!(service.audit().contains("deploy.caller_refused"));
}
