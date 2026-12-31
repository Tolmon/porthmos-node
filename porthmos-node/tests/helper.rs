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
    helper::{self, Address, Callers, Client, Container, Port, Services, Sources, Unit, UnitFile, Usage},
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
        Self::start_with(caller, answer, None)
    }

    /// As `start`, with another answer to whoever asks what a container uses.
    fn start_with(caller: u32, answer: Option<Vec<u8>>, stats: Option<Vec<u8>>) -> Self {
        Self::serving(Callers { discovery: caller, logs: None }, answer, stats)
    }

    /// `stats` is the answer to a request about one container: what it uses, or its log.
    fn serving(callers: Callers, answer: Option<Vec<u8>>, stats: Option<Vec<u8>>) -> Self {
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
                let request = String::from_utf8_lossy(&request[..length]).into_owned();
                let answer = if request.contains("/stats") || request.contains("/logs") { &stats } else { &answer };
                seen.lock().unwrap().push(request);
                match answer {
                    Some(answer) => drop(stream.write_all(answer).await),
                    None => held.push(stream),
                }
            }
        });
        let listener = UnixListener::bind(dir.path().join("helper.sock")).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let sources = Sources { docker: dir.path().join("docker.sock"), bus: "/nonexistent".into(), routes: None };
        tokio::spawn(helper::serve::<()>(listener, callers, sources, Refusals::new(log)));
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
async fn usage_is_asked_only_of_running_containers_with_an_id_fit_for_a_request() {
    let container = |id: &str, state: &str| json!({"Id": id, "Image": "i", "State": state, "Status": ""});
    let listed = json!([
        container("abc123", "running"),
        container("def456", "exited"),
        container("../../images/json", "running"),
        container("a HTTP/1.0", "running"),
    ]);
    let stats = json!({
        "cpu_stats": {"cpu_usage": {"total_usage": 5}, "system_cpu_usage": 50, "online_cpus": 2},
        "memory_stats": {"usage": 900, "stats": {"inactive_file": 100}},
        "networks": {
            "eth0": {"rx_bytes": 7, "tx_bytes": 3, "rx_packets": 1},
            "eth1": {"rx_bytes": 1, "tx_bytes": 1},
        },
        "name": "/hunter2"
    });
    let helper = Helper::start_with(me(), http("200 OK", &listed.to_string()), http("200 OK", &stats.to_string()));
    let mut client = Client::new(helper.connect().await);
    let used = Usage {
        id: "abc123".into(),
        cpu_ns: 5,
        system_ns: 50,
        cpus: 2,
        memory_bytes: 800,
        rx_bytes: Some(8),
        tx_bytes: Some(4),
    };
    assert_eq!(client.usage().await.unwrap(), [used]);
    let asked = helper.asked.lock().unwrap().clone();
    assert_eq!(
        asked[1..],
        ["GET /containers/abc123/stats?stream=false&one-shot=true HTTP/1.0\r\nHost: docker\r\n\r\n"]
    );

    // One that has gone is left out; a Docker that answers nonsense gives no list at all.
    let gone = Helper::start_with(me(), http("200 OK", &listed.to_string()), http("404 Not Found", "{}"));
    assert_eq!(Client::new(gone.connect().await).usage().await.unwrap(), []);
    let broken = Helper::start_with(me(), http("200 OK", &listed.to_string()), http("200 OK", "nonsense"));
    let error = Client::new(broken.connect().await).usage().await.unwrap_err();
    assert_eq!(error.code, "helper.usage_unavailable");
}

#[tokio::test]
async fn anything_but_the_one_request_is_refused_and_audited_and_docker_is_not_asked() {
    let helper = Helper::start(me(), http("200 OK", "[]"));
    let long = format!("{{\"operation\":\"containers.list\"{}}}\n", " ".repeat(600));
    let refused: [(&[u8], &str); 11] = [
        (b"{\"operation\":\"services.list\",\"args\":[\"ssh\"]}\n", "helper.bad_request"),
        (b"{\"operation\":\"interfaces.list\",\"name\":\"eth0\"}\n", "helper.bad_request"),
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
    // One caller is audited ten times in an hour; the eleventh is counted.
    assert_eq!(audit.matches("helper.request").count(), 10, "{audit}");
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
    let sources = Sources { docker: nowhere.clone(), bus: nowhere, routes: None };
    let serving = tokio::spawn(helper::serve::<()>(
        listener,
        Callers { discovery: me(), logs: None },
        sources,
        Refusals::new(log),
    ));
    let stream = UnixStream::connect(dir.path().join("helper.sock")).await.unwrap();
    let mut client = Client::new(stream);
    assert_eq!(client.containers().await.unwrap_err().code, "helper.docker_unavailable");
    assert_eq!(client.services().await.unwrap_err().code, "helper.services_unavailable");
    assert_eq!(client.addresses().await.unwrap_err().code, "helper.interfaces_unavailable");

    let (near, far) = UnixStream::pair().unwrap();
    drop(far);
    let mut gone = Client::new(near);
    for _ in 0..2 {
        assert_eq!(gone.containers().await.unwrap_err().code, "helper.disconnected");
    }
    serving.abort();
}

/// A D-Bus string, or one end of a struct's padding, appended to `body`.
fn text(body: &mut Vec<u8>, value: &str) {
    body.resize(body.len().next_multiple_of(4), 0);
    body.extend((value.len() as u32).to_le_bytes());
    body.extend(value.as_bytes());
    body.push(0);
}

/// An array of structs.
fn array(structs: &[&[&str]], unit: bool) -> Vec<u8> {
    let mut body = vec![0; 8];
    for fields in structs {
        body.resize(body.len().next_multiple_of(8), 0);
        for (at, field) in fields.iter().enumerate() {
            // The eighth member of `ListUnits` is a number.
            if unit && at == 7 {
                body.resize(body.len().next_multiple_of(4), 0);
                body.extend(0u32.to_le_bytes());
            } else {
                text(&mut body, field);
            }
        }
    }
    let length = (body.len() - 8) as u32;
    body[..4].copy_from_slice(&length.to_le_bytes());
    body
}

fn returned(serial: u32, body: &[u8]) -> Vec<u8> {
    let mut message = vec![b'l', 2, 0, 1];
    message.extend((body.len() as u32).to_le_bytes());
    message.extend(1u32.to_le_bytes());
    // One field: the serial that is answered.
    message.extend(8u32.to_le_bytes());
    message.extend([5, 1, b'u', 0]);
    message.extend(serial.to_le_bytes());
    message.extend(body);
    message
}

/// A bus that gives `replies` in order to the calls that follow the greeting, and tells what was called.
fn bus(listener: UnixListener, replies: [Vec<u8>; 3], called: Arc<Mutex<Vec<String>>>) {
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("\0AUTH EXTERNAL "), "{line}");
        stream.write_all(b"OK 1234\r\n").await.unwrap();
        line.clear();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "BEGIN\r\n");
        for (serial, body) in (1u32..).zip(replies) {
            let mut header = [0; 16];
            stream.read_exact(&mut header).await.unwrap();
            let fields = u32::from_le_bytes(header[12..].try_into().unwrap()) as usize;
            let mut rest = vec![0; fields.next_multiple_of(8)];
            stream.read_exact(&mut rest).await.unwrap();
            called.lock().unwrap().push(String::from_utf8_lossy(&rest).into_owned());
            stream.write_all(&returned(serial, &body)).await.unwrap();
        }
    });
}

#[tokio::test]
async fn services_are_listed_with_two_fixed_calls() {
    let dir = tempfile::tempdir().unwrap();
    let on_bus = UnixListener::bind(dir.path().join("bus.sock")).unwrap();
    let ssh = ["ssh.service", "OpenBSD Secure Shell server", "loaded", "active", "running", "", "/o", "", "", "/"];
    let slice = ["system.slice", "System Slice", "loaded", "active", "active", "", "/o", "", "", "/"];
    let replies = [
        Vec::new(),
        array(&[&slice, &ssh], true),
        array(&[&["/usr/lib/systemd/system/ssh.service", "enabled"], &["/etc/x.timer", "static"]], false),
    ];
    let called = Arc::new(Mutex::new(Vec::new()));
    bus(on_bus, replies, called.clone());
    let listener = UnixListener::bind(dir.path().join("helper.sock")).unwrap();
    let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
    let sources = Sources { docker: "/nonexistent".into(), bus: dir.path().join("bus.sock"), routes: None };
    tokio::spawn(helper::serve::<()>(listener, Callers { discovery: me(), logs: None }, sources, Refusals::new(log)));

    let mut client = Client::new(UnixStream::connect(dir.path().join("helper.sock")).await.unwrap());
    let want = Services {
        units: vec![Unit {
            name: "ssh.service".into(),
            load: "loaded".into(),
            active: "active".into(),
            sub: "running".into(),
            description: "OpenBSD Secure Shell server".into(),
        }],
        files: vec![UnitFile { name: "ssh.service".into(), state: "enabled".into() }],
    };
    assert_eq!(client.services().await.unwrap(), want);
    let called = called.lock().unwrap();
    for (call, member) in called.iter().zip(["Hello", "ListUnits\0", "ListUnitFiles\0"]) {
        assert!(call.contains(member), "{call:?}");
    }
}

/// A netlink message with the request's serial.
fn netlink(kind: u16, serial: &[u8], body: &[u8]) -> Vec<u8> {
    let mut message = (16 + body.len() as u32).to_ne_bytes().to_vec();
    message.extend(kind.to_ne_bytes());
    message.extend([0; 2]);
    message.extend(serial);
    message.extend([0; 4]);
    message.extend(body);
    message
}

#[tokio::test]
async fn addresses_come_from_one_fixed_dump() {
    let (near, kernel) = std::os::unix::net::UnixDatagram::pair().unwrap();
    // Left over from before: it must not be taken for an answer.
    kernel.send(&netlink(3, &[9; 4], &[])).unwrap();
    let asked = std::thread::spawn(move || {
        let mut request = [0; 64];
        let length = kernel.recv(&mut request).unwrap();
        let serial = &request[8..12];
        let attribute = |kind: u16, value: &[u8]| {
            [&(4 + value.len() as u16).to_ne_bytes()[..], &kind.to_ne_bytes(), value].concat()
        };
        let address =
            |index: u32, attributes: Vec<u8>| [&[2, 24, 0, 0][..], &index.to_ne_bytes(), &attributes].concat();
        let plain = address(2, [attribute(1, &[10, 0, 0, 2]), attribute(2, &[10, 0, 0, 2])].concat());
        let peer = address(3, [attribute(1, &[10, 8, 0, 1]), attribute(2, &[10, 8, 0, 2])].concat());
        let answer = [netlink(20, serial, &plain), netlink(20, serial, &peer)].concat();
        kernel.send(&answer).unwrap();
        kernel.send(&netlink(3, serial, &[0; 4])).unwrap();
        request[..length].to_vec()
    });
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("helper.sock")).unwrap();
    let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
    let sources = Sources { docker: "/nonexistent".into(), bus: "/nonexistent".into(), routes: Some(near) };
    tokio::spawn(helper::serve::<()>(listener, Callers { discovery: me(), logs: None }, sources, Refusals::new(log)));

    let mut client = Client::new(UnixStream::connect(dir.path().join("helper.sock")).await.unwrap());
    let want = [
        Address { index: 2, address: "10.0.0.2".into(), prefix: Some(24) },
        Address { index: 3, address: "10.8.0.2".into(), prefix: None },
    ];
    assert_eq!(client.addresses().await.unwrap(), want);
    let request = asked.join().unwrap();
    // RTM_GETADDR, a dump, and nothing chosen.
    assert_eq!((request.len(), &request[4..6], &request[12..]), (24, &22u16.to_ne_bytes()[..], &[0; 12][..]));
}

/// An answer of Docker's to a request for a log, of the given kind.
fn log_answer(kind: &str, body: &[u8]) -> Option<Vec<u8>> {
    let head = format!("HTTP/1.0 200 OK\r\nContent-Type: application/vnd.docker.{kind}\r\n\r\n");
    Some([head.as_bytes(), body].concat())
}

fn logs_only() -> Callers {
    Callers { discovery: me().wrapping_add(1), logs: Some(me()) }
}

#[tokio::test]
async fn a_containers_newest_lines_are_read_in_frames_or_plain_and_only_by_their_id() {
    let frame = |stream: u8, text: &str| {
        let head = [[stream, 0, 0, 0], u32::try_from(text.len()).unwrap().to_be_bytes()].concat();
        [head, text.into()].concat()
    };
    let long = format!("t4 {}\n", "x".repeat(100_000));
    let framed =
        [frame(1, "t1 one\n"), frame(2, "t2 two\n"), frame(1, "t3 split "), frame(1, "line\n"), frame(1, &long)];
    for (kind, body) in [
        ("multiplexed-stream", framed.concat()),
        ("raw-stream", format!("t1 one\nt2 two\nt3 split line\n{long}").into_bytes()),
    ] {
        let helper = Helper::serving(logs_only(), http("200 OK", &listed()), log_answer(kind, &body));
        let mut client = Client::new(helper.connect().await);
        let lines = client.logs("web-1", 1_500_000_000, 2_000_000_007, 3).await.unwrap();
        assert_eq!(lines[..2], ["t2 two", "t3 split line"], "{kind}");
        assert_eq!((lines.len(), lines[2].len()), (3, 2048));
        // Up to now or later, Docker may take the newest itself.
        client.logs("web-1", 0, u64::MAX, 3).await.unwrap();
        let asked = helper.asked.lock().unwrap().clone();
        assert!(asked[3].contains("&since=0.000000000&tail=3 "), "{asked:?}");
        assert!(
            asked[1].starts_with(
                "GET /containers/abc123/logs?stdout=1&stderr=1&timestamps=1&since=1.500000000&until=2.000000007&tail=all "
            ),
            "{asked:?}"
        );
        assert_eq!(client.logs("web", 0, 1, 1).await.unwrap_err().code, "helper.no_container");
        // The connection is still good after that.
        assert_eq!(client.logs("web-1", 0, 1, 1).await.unwrap().len(), 1);
        assert!(helper.audit().contains("helper.log_read") && helper.audit().contains("web-1"));
    }
    for answer in [http("404 Not Found", "{}"), http("200 OK", "no kind named")] {
        let helper = Helper::serving(logs_only(), http("200 OK", &listed()), answer);
        let mut client = Client::new(helper.connect().await);
        assert_eq!(client.logs("web-1", 0, 1, 1).await.unwrap_err().code, "helper.logs_unavailable");
    }
}

#[tokio::test]
async fn each_containers_reads_are_named_and_one_that_cannot_be_recorded_is_not_served() {
    let body: Value = serde_json::from_str(&listed().replace("web-1", "noisy")).unwrap();
    let mut body = body.as_array().unwrap().clone();
    let mut quiet = body[0].clone();
    quiet["Names"] = json!(["/quiet"]);
    body.push(quiet);
    let lines = log_answer("raw-stream", b"t1 one\n");
    let helper = Helper::serving(logs_only(), http("200 OK", &Value::from(body).to_string()), lines);
    let mut client = Client::new(helper.connect().await);
    for _ in 0..12 {
        client.logs("noisy", 0, 1, 1).await.unwrap();
    }
    client.logs("quiet", 0, 1, 1).await.unwrap();
    assert!(helper.audit().contains("quiet"), "{}", helper.audit());

    let path = helper.dir.path().join("audit.jsonl");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(client.logs("quiet", 0, 1, 1).await.unwrap_err().code, "helper.logs_unavailable");
}

#[tokio::test]
async fn an_idle_client_learns_that_the_helper_is_gone() {
    let (near, far) = UnixStream::pair().unwrap();
    let client = Client::new(near);
    assert!(timeout(Duration::from_millis(100), client.closed()).await.is_err());
    drop(far);
    timeout(Duration::from_secs(5), client.closed()).await.expect("it is told");
}

#[tokio::test]
async fn each_caller_may_ask_only_its_own_and_only_with_arguments_that_hold() {
    let ask = |container: &str, since: u64, until: u64, lines: u32| {
        let request = json!({
            "operation": "containers.logs", "container": container, "since_ns": since, "until_ns": until,
            "lines": lines,
        });
        format!("{request}\n")
    };
    let logs = Helper::serving(logs_only(), http("200 OK", &listed()), None);
    let discovery = Helper::start(me(), http("200 OK", &listed()));
    let refused = [
        (&discovery, ask("web-1", 0, 1, 1), "helper.not_allowed"),
        (&logs, "{\"operation\":\"containers.list\"}\n".into(), "helper.not_allowed"),
        (&logs, "{\"operation\":\"services.list\"}\n".into(), "helper.not_allowed"),
        (&logs, "{\"operation\":\"containers.logs\"}\n".into(), "helper.bad_request"),
        (&logs, "{\"operation\":\"containers.logs\",\"container\":\"web-1\"}\n".into(), "helper.bad_request"),
        (&logs, ask("web-1/../x", 0, 1, 1), "helper.bad_request"),
        (&logs, ask("web-1?tail=all", 0, 1, 1), "helper.bad_request"),
        (&logs, ask("web 1\r\n", 0, 1, 1), "helper.bad_request"),
        (&logs, ask("web-1", 2, 1, 1), "helper.bad_request"),
        (&logs, ask("web-1", 0, 1, 0), "helper.bad_request"),
        (&logs, ask("web-1", 0, 1, 501), "helper.bad_request"),
    ];
    for (helper, request, code) in refused {
        assert_eq!(helper.said(request.as_bytes()).await, format!("{{\"error\":\"{code}\"}}\n"), "{request}");
    }
    assert!(logs.asked.lock().unwrap().is_empty() && discovery.asked.lock().unwrap().is_empty());
}
