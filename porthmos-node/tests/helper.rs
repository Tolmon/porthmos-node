//! The helper on a socket of our own, with a stand-in for Docker: what it answers, and what it refuses.

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use nix::unistd::Uid;
use porthmos_audit::AuditLog;
use porthmos_node::{
    helper::{self, Client, Container, Port},
    refusals::Refusals,
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

struct Helper {
    dir: tempfile::TempDir,
    /// What Docker was sent.
    asked: Arc<Mutex<Vec<String>>>,
}

impl Helper {
    /// A helper that answers `caller`, over a Docker that says `answer` to whatever it is asked, or nothing.
    fn start(caller: u32, answer: Option<Vec<u8>>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let docker = UnixListener::bind(dir.path().join("docker.sock")).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = asked.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut stream, _) = docker.accept().await.unwrap();
                let mut request = [0; 1024];
                let length = stream.read(&mut request).await.unwrap();
                seen.lock().unwrap().push(String::from_utf8_lossy(&request[..length]).into_owned());
                match &answer {
                    Some(answer) => drop(stream.write_all(answer).await),
                    None => held.push(stream),
                }
            }
        });
        let listener = UnixListener::bind(dir.path().join("helper.sock")).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        tokio::spawn(helper::serve::<()>(listener, caller, dir.path().join("docker.sock"), Refusals::new(log)));
        Self { dir, asked }
    }

    async fn connect(&self) -> UnixStream {
        UnixStream::connect(self.dir.path().join("helper.sock")).await.unwrap()
    }

    /// Sends `bytes` and gives everything that comes back before the helper closes.
    async fn said(&self, bytes: &[u8]) -> String {
        let mut stream = self.connect().await;
        let _ = stream.write_all(bytes).await;
        let mut answer = String::new();
        // A connection closed with our bytes unread ends in a reset.
        let _ = timeout(Duration::from_secs(20), stream.read_to_string(&mut answer)).await.expect("it closes");
        answer
    }

    fn audit(&self) -> String {
        fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap_or_default()
    }
}

fn me() -> u32 {
    Uid::effective().as_raw()
}

fn http(status: &str, body: &str) -> Option<Vec<u8>> {
    Some(format!("HTTP/1.0 {status}\r\nContent-Type: application/json\r\n\r\n{body}").into_bytes())
}

/// As Docker lists a container, with what must not get through.
fn listed() -> String {
    json!([{
        "Id": "abc123", "Names": ["/web-1"], "Image": "nginx:1", "State": "running", "Status": "Up 2 hours",
        "Command": "run --password=hunter2", "Labels": {"token": "hunter2"}, "Env": ["KEY=hunter2"],
        "Mounts": [{"Source": "/srv/hunter2"}],
        "Ports": [
            {"IP": "0.0.0.0", "PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
            {"PrivatePort": 443, "Type": "tcp"}
        ]
    }])
    .to_string()
}

const ASK: &[u8] = b"{\"operation\":\"containers.list\"}\n";

#[tokio::test]
async fn the_caller_gets_the_containers_and_nothing_else_about_them() {
    let helper = Helper::start(me(), http("200 OK", &listed()));
    let mut client = Client::new(helper.connect().await);
    let port =
        |ip: Option<&str>, private, public| Port { ip: ip.map(str::to_owned), private, public, protocol: "tcp".into() };
    let web = Container {
        id: "abc123".into(),
        name: "web-1".into(),
        image: "nginx:1".into(),
        state: "running".into(),
        status: "Up 2 hours".into(),
        ports: vec![port(Some("0.0.0.0"), 80, Some(8080)), port(None, 443, None)],
    };
    assert_eq!(client.containers().await.unwrap(), [web]);
    // The same connection again, as the module keeps it.
    assert_eq!(client.containers().await.unwrap().len(), 1);

    let mut raw = BufReader::new(helper.connect().await);
    raw.write_all(ASK).await.unwrap();
    let mut answer = String::new();
    raw.read_line(&mut answer).await.unwrap();
    assert!(!answer.contains("hunter2"), "{answer}");
    let answer: Value = serde_json::from_str(&answer).unwrap();
    let keys: Vec<&String> = answer["containers"][0].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["id", "image", "name", "ports", "state", "status"]);

    for request in helper.asked.lock().unwrap().iter() {
        assert_eq!(request, "GET /containers/json?all=true HTTP/1.0\r\nHost: docker\r\n\r\n");
    }
}

#[tokio::test]
async fn anything_but_the_one_request_is_refused_and_audited_and_docker_is_not_asked() {
    let helper = Helper::start(me(), http("200 OK", "[]"));
    let long = format!("{{\"operation\":\"containers.list\"{}}}\n", " ".repeat(300));
    let refused: [(&[u8], &str); 9] = [
        (b"{\"operation\":\"containers.list\",\"args\":{}}\n", "helper.bad_request"),
        (b"{\"operation\":\"containers.list\",\"filters\":\"x\"}\n", "helper.bad_request"),
        (b"{\"operation\":\"containers.list\",\"operation\":\"shell\"}\n", "helper.bad_request"),
        (b"{\"operation\":\"shell\"}\n", "helper.unknown_operation"),
        (b"{\"operation\":\"containers.list; id\"}\n", "helper.unknown_operation"),
        (b"sh -c id\n", "helper.bad_request"),
        (b"[\"containers.list\",\"x\"]\n", "helper.bad_request"),
        (b"{\"operation\":\"containers.list\"}", "nothing: it never ends"),
        (long.as_bytes(), "helper.bad_request"),
    ];
    for (request, code) in refused {
        if code.starts_with("nothing") {
            let mut stream = helper.connect().await;
            stream.write_all(request).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).await.unwrap();
            assert_eq!(answer, "{\"error\":\"helper.bad_request\"}\n");
        } else {
            assert_eq!(helper.said(request).await, format!("{{\"error\":\"{code}\"}}\n"));
        }
    }
    let audit = helper.audit();
    assert_eq!(audit.matches("helper.request").count(), 9, "{audit}");
    assert!(audit.contains("shell") && audit.contains("helper.unknown_operation"));
    assert!(helper.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn another_user_is_told_nothing() {
    let helper = Helper::start(me() + 1, http("200 OK", &listed()));
    assert_eq!(helper.said(ASK).await, "");
    assert!(helper.audit().contains("helper.caller_refused"));
    assert!(helper.asked.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_docker_that_fails_gives_an_error_and_never_part_of_a_list() {
    let huge = format!("[{}]", " ".repeat(5 << 20));
    let answers = [
        http("500 Internal Server Error", "[]"),
        http("200 OK", &huge),
        http("200 OK", "[{\"Id\":\"abc\""),
        Some(b"nonsense".to_vec()),
        // Says nothing at all: the time limit ends it.
        None,
    ];
    for answer in answers {
        let helper = Helper::start(me(), answer);
        let mut client = Client::new(helper.connect().await);
        for _ in 0..2 {
            let error = timeout(Duration::from_secs(20), client.containers()).await.unwrap().unwrap_err();
            assert_eq!(error.code, "helper.docker_unavailable");
            if helper.asked.lock().unwrap().is_empty() {
                panic!("Docker was not asked");
            }
        }
        assert!(helper.audit().contains("helper.docker_unavailable"));
    }
}

#[tokio::test]
async fn without_docker_it_says_so_and_without_a_helper_the_client_is_done_for() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("helper.sock")).unwrap();
    let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
    let nowhere = PathBuf::from("/nonexistent/docker.sock");
    let serving = tokio::spawn(helper::serve::<()>(listener, me(), nowhere, Refusals::new(log)));
    let stream = UnixStream::connect(dir.path().join("helper.sock")).await.unwrap();
    let mut client = Client::new(stream);
    assert_eq!(client.containers().await.unwrap_err().code, "helper.docker_unavailable");

    let (near, far) = UnixStream::pair().unwrap();
    drop(far);
    let mut gone = Client::new(near);
    for _ in 0..2 {
        assert_eq!(gone.containers().await.unwrap_err().code, "helper.disconnected");
    }
    serving.abort();
}
