//! A task queued while no client is connected is run by the Node, and its result is read over the socket.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::Path,
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use nix::unistd::{Uid, User};
use porthmos_api::{
    Hello, Message,
    control::{self, ItemKind, TaskState},
    decode, encode,
};
use porthmos_node::{control::MAX_BODY_BYTES, store};
use porthmos_ops::Subject;
use serde_json::json;

struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn control(database: &Path, words: &[&str], stdin: &str) -> bool {
    let mut command = Command::new(env!("CARGO_BIN_EXE_porthmos-node"));
    command.arg("control").arg(database).args(words).stdin(Stdio::piped()).stdout(Stdio::null());
    let mut child = command.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait().unwrap().success()
}

/// One connection: hello, one question, one answer.
fn ask(socket: &Path, question: &control::Message) -> Vec<u8> {
    let mut stream = UnixStream::connect(socket).unwrap();
    let hello = encode(&Message::Hello(Hello::new("porthmos 0.1.0"))).unwrap();
    for mut line in [hello, control::encode(question).unwrap()] {
        line.push(b'\n');
        stream.write_all(&line).unwrap();
    }
    let mut lines = BufReader::new(stream).split(b'\n').map(Result::unwrap);
    let Ok(Message::Hello(hello)) = decode(&lines.next().unwrap()) else { panic!("no hello") };
    assert!(hello.capabilities.iter().any(|capability| capability == control::CAPABILITY));
    lines.next().unwrap()
}

fn page(socket: &Path, question: &control::Message) -> control::Message {
    control::decode(&ask(socket, question)).unwrap()
}

#[test]
fn a_task_queued_with_no_client_runs_and_its_result_is_read_later() {
    // The Node does not start on a kernel it cannot sandbox modules on.
    if porthmos_node::check_kernel().is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let database = dir.path().join("node.db");
    let socket = dir.path().join("node.sock");
    drop(store::open(&database, store::MIGRATIONS).unwrap());
    // Two of the largest bodies do not fit in one message.
    let big = format!(r#"{{"a":"{}"}}"#, "x".repeat(MAX_BODY_BYTES - 8));
    assert!(control(&database, &["set", "desired", "a"], &big));
    assert!(control(&database, &["set", "desired", "b"], &big));
    assert!(control(&database, &["set", "server", "web-1"], "{}"));
    // Written back as `1000000000000000.0`, this one would outgrow the limit.
    let grows = format!(r#"{{"a":[{}1]}}"#, "1e15,".repeat(5000));
    assert!(!control(&database, &["set", "desired", "c"], &grows));
    let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(124), "]".repeat(124));
    assert!(!control(&database, &["set", "desired", "c"], &deep));
    assert!(control(&database, &["queue", "control.summary"], ""));

    let mut command = Command::new(env!("CARGO_BIN_EXE_porthmos-node"));
    let _node = Node(command.arg(&socket).arg(&database).spawn().unwrap());
    let started = Instant::now();
    while UnixStream::connect(&socket).is_err() {
        assert!(started.elapsed() < Duration::from_secs(10), "the Node did not start");
        sleep(Duration::from_millis(20));
    }

    let user = User::from_uid(Uid::current()).unwrap().unwrap().name;
    let subject = Subject::user(&user);
    let task = loop {
        let control::Message::TaskPage { mut tasks, next: None } =
            page(&socket, &control::Message::Tasks { subject: subject.clone(), after: None })
        else {
            panic!("no task page")
        };
        if tasks[0].state == TaskState::Done {
            break tasks.remove(0);
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{tasks:?}");
        sleep(Duration::from_millis(50));
    };
    assert_eq!(task.result, Some(json!({ "revision": 3, "servers": 1, "desired": 2 })));
    assert!(task.finished_at.unwrap() >= task.queued_at);

    let (mut after, mut names) = (None, Vec::new());
    for _ in 0..3 {
        let control::Message::ControlPage { revision, items, next } =
            page(&socket, &control::Message::Control { subject: subject.clone(), after })
        else {
            panic!("no control page")
        };
        assert_eq!(revision, 3);
        names.extend(items.into_iter().map(|item| (item.kind, item.name)));
        after = next;
        if after.is_none() {
            break;
        }
    }
    let desired = |name: &str| (ItemKind::Desired, name.to_string());
    assert_eq!(names, [desired("a"), desired("b"), (ItemKind::Server, "web-1".into())]);

    let other = control::Message::Control { subject: Subject::user("somebody-else"), after: None };
    assert!(
        matches!(decode(&ask(&socket, &other)).unwrap(), Message::Refused { code, .. } if code == "node.identity_mismatch")
    );
}
