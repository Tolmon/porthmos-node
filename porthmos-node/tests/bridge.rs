//! `porthmos-node bridge`: stdin and stdout relayed to a Node's socket.

use std::{
    fs,
    io::{Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixListener},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    thread::sleep,
    time::{Duration, Instant},
};

use nix::unistd::{Uid, User};
use porthmos_api::{Hello, Message, decode, encode};
use porthmos_ops::Subject;

const BINARY: &str = env!("CARGO_BIN_EXE_porthmos-node");

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn start(args: &[&std::ffi::OsStr]) -> Child {
    let mut command = Command::new(BINARY);
    command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
}

fn bridge(socket: &Path) -> Child {
    start(&["bridge".as_ref(), socket.as_os_str()])
}

/// Waits for a child to end by itself, with its stdin still open unless the caller closed it.
fn ended(mut child: Child, within: Duration) -> Output {
    let deadline = Instant::now() + within;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            panic!("the bridge did not end within {within:?}");
        }
        sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

/// A running Node, stopped when dropped.
struct Node {
    dir: tempfile::TempDir,
    child: Child,
}

impl Node {
    fn start() -> Self {
        let dir = private_dir();
        let (socket, database) = (dir.path().join("node.sock"), dir.path().join("node.db"));
        let child = start(&[socket.as_os_str(), database.as_os_str()]);
        for _ in 0..200 {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                break;
            }
            sleep(Duration::from_millis(20));
        }
        Self { dir, child }
    }

    fn socket(&self) -> std::path::PathBuf {
        self.dir.path().join("node.sock")
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn line(message: &Message) -> Vec<u8> {
    let mut bytes = encode(message).unwrap();
    bytes.push(b'\n');
    bytes
}

/// Hello, then a claim to be `user`; what came back through the bridge.
fn claim(node: &Node, user: &str) -> (Output, Vec<Message>) {
    let mut child = bridge(&node.socket());
    let mut input = line(&Message::Hello(Hello::new("test")));
    input.extend(line(&Message::Asking { subject: Subject::user(user) }));
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = ended(child, Duration::from_secs(5));
    let replies = output.stdout.split(|b| *b == b'\n').filter(|l| !l.is_empty()).map(|l| decode(l).unwrap()).collect();
    (output, replies)
}

fn assert_failed_silently(output: &Output, code: i32) {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    // stdout is the protocol: nothing but the Node's own bytes goes there
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(!output.stderr.is_empty(), "{output:?}");
}

#[test]
fn refuses_when_no_node_listens() {
    let dir = private_dir();
    let output = ended(bridge(&dir.path().join("node.sock")), Duration::from_secs(5));
    assert_failed_silently(&output, 1);
}

#[test]
fn refuses_a_socket_closed_to_the_account() {
    // root passes any mode; scripts/sshd-check.sh refuses a real outsider
    if Uid::effective().is_root() {
        return;
    }
    let node = Node::start();
    fs::set_permissions(node.socket(), fs::Permissions::from_mode(0o000)).unwrap();
    let output = ended(bridge(&node.socket()), Duration::from_secs(5));
    assert_failed_silently(&output, 1);
}

#[test]
fn refuses_arguments_it_does_not_know() {
    let output = ended(start(&["bridge".as_ref(), "a".as_ref(), "b".as_ref()]), Duration::from_secs(5));
    assert_failed_silently(&output, 2);
}

#[test]
fn a_claim_to_be_another_user_is_refused() {
    let node = Node::start();
    let other = if Uid::effective().is_root() { "nobody" } else { "root" };
    let (_, replies) = claim(&node, other);
    assert!(
        matches!(&replies[..], [Message::Hello(_), Message::Refused { code, .. }] if code == "node.identity_mismatch"),
        "{replies:?}"
    );
}

#[test]
fn the_node_knows_the_account_that_ran_the_bridge() {
    let node = Node::start();
    let (output, replies) = claim(&node, &User::from_uid(Uid::effective()).unwrap().unwrap().name);
    assert!(output.status.success(), "{output:?}");
    assert!(matches!(&replies[..], [Message::Hello(_)]), "{replies:?}");
}

#[test]
fn ends_when_the_node_closes_though_stdin_stays_open() {
    let node = Node::start();
    let mut child = bridge(&node.socket());
    child.stdin.as_mut().unwrap().write_all(b"not a message\n").unwrap();
    let stdin = child.stdin.take();
    let output = ended(child, Duration::from_secs(5));
    drop(stdin);
    assert!(String::from_utf8_lossy(&output.stdout).contains("refused"), "{output:?}");
}

#[test]
fn does_not_outlast_the_connection_limit() {
    let dir = private_dir();
    let socket = dir.path().join("node.sock");
    // accepted by the kernel, never answered or closed
    let _silent = UnixListener::bind(&socket).unwrap();
    let mut child = bridge(&socket);
    let stdin = child.stdin.take();
    let output = ended(child, porthmos_node::CONNECTION_LIMIT + Duration::from_secs(5));
    drop(stdin);
    assert_failed_silently(&output, 1);
}

#[test]
fn does_not_outlast_the_limit_when_nobody_reads_stdout() {
    let dir = private_dir();
    let socket = dir.path().join("node.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        while stream.write_all(&[b'x'; 65536]).is_ok() {}
    });
    let mut child = bridge(&socket);
    let mut unread = child.stdout.take().unwrap();
    let output = ended(child, porthmos_node::CONNECTION_LIMIT + Duration::from_secs(5));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let mut some = [0; 1];
    unread.read_exact(&mut some).unwrap();
}

#[tokio::test]
async fn events_are_read_through_the_bridge() {
    let dir = private_dir();
    let socket = dir.path().join("node.sock");
    // The binary has no module to publish anything, so the Node here is served in this process.
    let listener = porthmos_node::bind(&socket).unwrap();
    let db = porthmos_node::store::open(&dir.path().join("node.db"), porthmos_node::store::MIGRATIONS).unwrap();
    let log = porthmos_audit::AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
    let bus = porthmos_node::bus::new();
    let limit = porthmos_node::CONNECTION_LIMIT;
    tokio::spawn(porthmos_node::serve::<()>(listener, limit, Arc::new(Mutex::new(db)), log, bus.clone()));

    let mut child = bridge(&socket);
    let subject = Subject::user(User::from_uid(Uid::effective()).unwrap().unwrap().name);
    let mut input = line(&Message::Hello(Hello::new("test")));
    input.extend(line(&Message::Events { subject, boot: None, after: None }));
    // Kept open: the answer has to arrive while the client is still there.
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&input).unwrap();
    // Published while the read waits.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let about = "nginx".into();
    let _ = bus.send(porthmos_node::bus::Event { source: "proxy".into(), kind: "service.stopped".into(), about });
    let output = tokio::task::spawn_blocking(move || ended(child, Duration::from_secs(5))).await.unwrap();
    drop(stdin);

    assert!(output.status.success(), "{output:?}");
    let replies: Vec<_> = output.stdout.split(|b| *b == b'\n').filter(|l| !l.is_empty()).collect();
    let Ok(Message::EventBatch { events, next: 1, lost: false, .. }) = decode(replies[1]) else { panic!("{output:?}") };
    assert_eq!(events[0].about, "nginx");
}
