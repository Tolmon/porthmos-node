//! What each role may send over the socket, what the audit log says of it, and the limits of one user.

use std::{fs, os::unix::fs::PermissionsExt, sync::Arc, sync::Mutex, time::Duration};

use nix::unistd::{Gid, Group, Uid, User};
use porthmos_api::{
    Hello, Message,
    control::{self, ItemKind},
    decode, encode, secret, write,
};
use porthmos_audit::{AuditLog, Outcome, Record};
use porthmos_node::{
    bus,
    roles::{Gate, Groups, MAX_WRITES, Role},
    secrets::{MAX_VERSIONS, Secrets},
};
use porthmos_ops::Subject;
use rusqlite::Connection;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

fn me() -> String {
    User::from_uid(Uid::effective()).unwrap().unwrap().name
}

struct Node {
    dir: tempfile::TempDir,
    db: Arc<Mutex<Connection>>,
    secrets: Arc<Secrets>,
}

impl Node {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        // The key goes into a folder beside the database's, so that one is not the temporary folder itself.
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let log = AuditLog::open(&state.join("audit.jsonl"), chrono::Utc::now).unwrap();
        let secrets = Arc::new(Secrets::open(&state.join("node.db"), log).unwrap());
        Self { dir, db: secrets.database(), secrets }
    }

    /// A gate that gives this test's own account `role`, and no higher one.
    fn gate(&self, role: Option<Role>) -> Gate {
        let mine = Group::from_gid(Gid::effective()).unwrap().unwrap().name;
        let at = |needed| if role >= Some(needed) { mine.clone() } else { "porthmos-test-nobody".into() };
        let groups = Groups { viewer: at(Role::Viewer), operator: at(Role::Operator), owner: at(Role::Owner) };
        let log = AuditLog::open(&self.dir.path().join("state/audit.jsonl"), chrono::Utc::now).unwrap();
        Gate::new(log, groups).with_secrets(self.secrets.clone())
    }

    /// The last line the Node answers to Hello and `question`.
    async fn ask(&self, gate: &Gate, question: Vec<u8>) -> Vec<u8> {
        let (mut peer, node) = UnixStream::pair().unwrap();
        let (db, gate) = (self.db.clone(), gate.clone());
        let limit = Duration::from_secs(5);
        let task = tokio::spawn(async move { porthmos_node::handle(node, limit, &db, &gate, &bus::new()).await });
        let mut bytes = encode(&Message::Hello(Hello::new("porthmos 0.1.0"))).unwrap();
        bytes.push(b'\n');
        bytes.extend(question);
        bytes.push(b'\n');
        let _ = peer.write_all(&bytes).await;
        let _ = peer.shutdown().await;
        let mut reply = Vec::new();
        let _ = peer.read_to_end(&mut reply).await;
        let _ = task.await.unwrap();
        reply.split(|byte| *byte == b'\n').rfind(|line| !line.is_empty()).unwrap().to_vec()
    }

    async fn refused(&self, gate: &Gate, question: Vec<u8>) -> String {
        match decode(&self.ask(gate, question).await).unwrap() {
            Message::Refused { code, .. } => code,
            other => panic!("{other:?}"),
        }
    }

    async fn write(&self, gate: &Gate, question: &write::Message) -> write::Message {
        write::decode(&self.ask(gate, write::encode(question).unwrap()).await).unwrap()
    }

    fn records(&self) -> Vec<Record> {
        // Newest first.
        porthmos_audit::read(&self.dir.path().join("state/audit.jsonl"), 1000).unwrap().0
    }
}

fn set(id: &str, name: &str, body: Value) -> write::Message {
    let Value::Object(body) = body else { panic!("not an object") };
    let subject = Subject::user(me());
    let (operation_id, name) = (id.into(), name.into());
    write::Message::SetItem { subject, operation_id, epoch: 0, kind: ItemKind::Desired, name, body }
}

fn remove(id: &str, name: &str) -> write::Message {
    let (subject, operation_id, name) = (Subject::user(me()), id.into(), name.into());
    write::Message::RemoveItem { subject, operation_id, epoch: 0, kind: ItemKind::Desired, name }
}

fn queue(id: &str) -> write::Message {
    let (subject, operation_id) = (Subject::user(me()), id.into());
    write::Message::QueueTask { subject, operation_id, epoch: 0, operation: "control.summary".into() }
}

fn bytes(message: &write::Message) -> Vec<u8> {
    write::encode(message).unwrap()
}

fn request(epoch: u64) -> Vec<u8> {
    let (operation_id, operation) = ("r".into(), "logs.search".into());
    let subject = Subject::user(me());
    encode(&Message::Request { operation_id, operation, subject, epoch, revision: 0 }).unwrap()
}

fn reads() -> Vec<Vec<u8>> {
    let subject = Subject::user(me());
    vec![
        encode(&Message::Asking { subject: subject.clone() }).unwrap(),
        control::encode(&control::Message::Control { subject: subject.clone(), after: None }).unwrap(),
        control::encode(&control::Message::Tasks { subject, after: None }).unwrap(),
    ]
}

#[tokio::test]
async fn an_account_in_no_role_group_is_refused_everything() {
    let node = Node::new();
    let gate = node.gate(None);
    let mut all = reads();
    all.extend([bytes(&set("a", "web", json!({}))), request(0)]);
    for question in all {
        assert_eq!(node.refused(&gate, question).await, "node.no_role");
    }
    let record = &node.records()[0];
    assert_eq!((record.action.as_str(), record.outcome), ("node.connect", Outcome::Denied));
    assert_eq!(record.payload["subject"], format!("user:{}", me()));
    assert_eq!(record.payload["role"], Value::Null);
}

#[tokio::test]
async fn a_viewer_reads_and_writes_nothing() {
    let node = Node::new();
    let gate = node.gate(Some(Role::Viewer));
    let page = node.ask(&gate, reads().remove(1)).await;
    assert!(matches!(control::decode(&page), Ok(control::Message::ControlPage { .. })));
    for question in [set("a", "web", json!({})), remove("b", "web"), queue("c")] {
        assert_eq!(node.refused(&gate, bytes(&question)).await, "node.needs_operator");
    }
    // Nor may one that could fence out the writes of others.
    assert_eq!(node.refused(&gate, request(9)).await, "node.needs_owner");

    let revision: i64 = node.db.lock().unwrap().query_row("SELECT count(*) FROM change", [], |r| r.get(0)).unwrap();
    assert_eq!(revision, 0);
    let records = node.records();
    let set = records.iter().find(|record| record.action == "node.control_set").unwrap();
    assert_eq!(set.outcome, Outcome::Denied);
    assert_eq!(set.payload["subject"], format!("user:{}", me()));
    assert_eq!(set.payload["role"], "viewer");
    assert_eq!(set.payload["resource"], "desired/web");
    assert_eq!(set.payload["code"], "node.needs_operator");
}

#[tokio::test]
async fn an_operator_writes_and_the_log_names_them_and_the_role() {
    let node = Node::new();
    let gate = node.gate(Some(Role::Operator));
    let change = set("a", "web", json!({ "replicas": 2 }));
    let changed = |id: &str, revision| write::Message::Changed { operation_id: id.into(), revision };
    assert_eq!(node.write(&gate, &change).await, changed("a", 1));
    // The same id is not run twice.
    assert_eq!(node.refused(&gate, bytes(&change)).await, "node.operation_repeated");
    assert_eq!(node.write(&gate, &remove("b", "web")).await, changed("b", 2));
    assert_eq!(node.refused(&gate, bytes(&remove("c", "web"))).await, "node.control_not_found");
    let queued = write::Message::TaskQueued { operation_id: "d".into(), task: 1 };
    assert_eq!(node.write(&gate, &queue("d")).await, queued);
    assert_eq!(node.refused(&gate, request(0)).await, "node.needs_owner");

    let records = node.records();
    let made: Vec<_> = records.iter().rev().filter(|record| record.outcome == Outcome::Ok).collect();
    let actions: Vec<_> = made.iter().map(|record| record.action.as_str()).collect();
    assert_eq!(actions, ["node.control_set", "node.control_remove", "node.task_queued"]);
    for record in made {
        assert_eq!(record.payload["subject"], format!("user:{}", me()));
        assert_eq!(record.payload["role"], "operator");
    }
}

#[tokio::test]
async fn a_set_that_changes_nothing_is_audited() {
    let node = Node::new();
    let gate = node.gate(Some(Role::Operator));
    node.write(&gate, &set("a", "web", json!({}))).await;
    node.write(&gate, &set("b", "web", json!({}))).await;
    let record = &node.records()[0];
    assert_eq!((record.action.as_str(), record.outcome), ("node.control_set", Outcome::Ok));
    assert_eq!((&record.payload["unchanged"], &record.payload["revision"]), (&json!(true), &json!(1)));
}

#[tokio::test]
async fn only_an_owner_writes_checks() {
    let node = Node::new();
    let (owner, operator) = (node.gate(Some(Role::Owner)), node.gate(Some(Role::Operator)));
    let check = |id: &str, body: Value| {
        let mut message = set(id, "web", body);
        if let write::Message::SetItem { kind, .. } = &mut message {
            *kind = ItemKind::Check;
        }
        message
    };
    let remove_check = |id: &str| {
        let mut message = remove(id, "web");
        if let write::Message::RemoveItem { kind, .. } = &mut message {
            *kind = ItemKind::Check;
        }
        message
    };
    let body = json!({ "type": "tcp", "target": "127.0.0.1:5432" });
    let changed = |id: &str, revision| write::Message::Changed { operation_id: id.into(), revision };
    // The server command's validation.
    assert_eq!(node.refused(&owner, bytes(&check("a", json!({})))).await, "node.control_invalid");
    assert_eq!(node.write(&owner, &check("b", body.clone())).await, changed("b", 1));
    // Not even the body that is there already.
    for question in [check("c", body), remove_check("d")] {
        assert_eq!(node.refused(&operator, bytes(&question)).await, "node.needs_owner");
    }
    let record = &node.records()[0];
    assert_eq!((record.action.as_str(), record.outcome), ("node.control_remove", Outcome::Denied));
    assert_eq!(record.payload["resource"], "check/web");
    assert_eq!(node.write(&owner, &remove_check("e")).await, changed("e", 2));
    let record = &node.records()[0];
    assert_eq!((record.action.as_str(), record.outcome), ("node.control_remove", Outcome::Ok));
    assert_eq!(record.payload["role"], "owner");
}

#[tokio::test]
async fn only_an_owner_adds_changes_or_removes_routes() {
    let node = Node::new();
    let (owner, operator) = (node.gate(Some(Role::Owner)), node.gate(Some(Role::Operator)));
    let routed =
        |port, replicas| json!({ "routes": { "a.example.com": { "app": "web", "port": port } }, "replicas": replicas });
    node.write(&owner, &set("a", "web", routed(8080, 1))).await;

    for question in [
        set("b", "new", routed(8081, 1)),
        set("c", "new", json!({ "routes": {} })),
        set("d", "web", routed(22, 1)),
        set("e", "web", json!({ "replicas": 1 })),
        remove("f", "web"),
    ] {
        assert_eq!(node.refused(&operator, bytes(&question)).await, "node.needs_owner");
    }
    let records = node.records();
    let denied: Vec<_> = records.iter().filter(|record| record.outcome == Outcome::Denied).collect();
    assert_eq!(denied.len(), 5);
    assert_eq!(denied[0].payload["role"], "operator");
    assert_eq!(denied[0].payload["code"], "node.needs_owner");

    // The rest of an entry stays the operator's, its routes unchanged.
    node.write(&operator, &set("g", "web", routed(8080, 2))).await;
    node.write(&owner, &remove("h", "web")).await;
    let changes: i64 = node.db.lock().unwrap().query_row("SELECT count(*) FROM change", [], |r| r.get(0)).unwrap();
    assert_eq!(changes, 3);
}

#[tokio::test]
async fn a_write_cannot_name_an_epoch() {
    let node = Node::new();
    let gate = node.gate(Some(Role::Owner));
    let mut change = set("a", "web", json!({}));
    let write::Message::SetItem { epoch, .. } = &mut change else { unreachable!() };
    *epoch = 1;
    assert_eq!(node.refused(&gate, bytes(&change)).await, "node.epoch_unsupported");
    // So the next one is not fenced out.
    assert!(matches!(node.write(&gate, &set("b", "web", json!({}))).await, write::Message::Changed { .. }));
}

#[tokio::test]
async fn one_user_gets_so_many_writes_an_hour() {
    let node = Node::new();
    let gate = node.gate(Some(Role::Operator));
    for number in 0..MAX_WRITES {
        let change = set(&number.to_string(), "web", json!({ "n": number }));
        assert!(matches!(node.write(&gate, &change).await, write::Message::Changed { .. }));
    }
    let over = set("over", "web", json!({}));
    assert_eq!(node.refused(&gate, bytes(&over)).await, "node.write_limit");
    // Reads are not counted.
    assert!(control::decode(&node.ask(&gate, reads().remove(1)).await).is_ok());

    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(3601)).await;
    tokio::time::resume();
    assert!(matches!(node.write(&gate, &over).await, write::Message::Changed { .. }));
}

#[tokio::test]
async fn one_user_cannot_hold_every_connection() {
    let node = Node::new();
    let socket_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(socket_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = socket_dir.path().join("node.sock");
    let listener = porthmos_node::bind(&path).unwrap();
    let gate = node.gate(Some(Role::Viewer));
    let limit = Duration::from_secs(5);
    tokio::spawn(porthmos_node::serve::<()>(listener, limit, node.db.clone(), gate, bus::new()));

    let mut held = Vec::new();
    for _ in 0..64 {
        held.push(UnixStream::connect(&path).await.unwrap());
    }
    let mut over = UnixStream::connect(&path).await.unwrap();
    let mut reply = Vec::new();
    // Closed at once, well before the connection limit.
    let closed = tokio::time::timeout(Duration::from_secs(2), over.read_to_end(&mut reply)).await;
    assert!(closed.is_ok() && reply.is_empty());

    // A closed one gives its place back, once the Node has seen it go: well before the others reach the limit.
    drop(held.pop());
    let answered = async {
        loop {
            let mut again = UnixStream::connect(&path).await.unwrap();
            let mut reply = Vec::new();
            // Still over the cap: closed unanswered, perhaps with a reset.
            let sent = again.write_all(b"junk\n").await.is_ok() && again.read_to_end(&mut reply).await.is_ok();
            if sent && !reply.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), answered).await.expect("the place was not given back");
}

const REF: &str = "secret://shop/prod/db-password";
const VALUE: &str = "hunter2-correct-horse-battery";

fn set_secret(id: &str, reference: &str, value: &str) -> secret::Message {
    let (subject, operation_id, reference) = (Subject::user(me()), id.into(), reference.into());
    let value = secret::SecretText::new(value.into());
    secret::Message::SetSecret { subject, operation_id, epoch: 0, reference, value }
}

fn delete_secret(id: &str, reference: &str) -> secret::Message {
    let (subject, operation_id, reference) = (Subject::user(me()), id.into(), reference.into());
    secret::Message::DeleteSecret { subject, operation_id, epoch: 0, reference }
}

fn granted_read(node: &Node) -> Result<Vec<u8>, String> {
    let module = Subject::new(porthmos_ops::SubjectKind::System, "deploy");
    let reader = node.secrets.reader(module, &[REF]).unwrap();
    reader.get(REF).map(|value| value.expose().to_vec()).map_err(|error| error.code.to_string())
}

fn secret_bytes(message: &secret::Message) -> Vec<u8> {
    secret::encode(message).unwrap()
}

impl Node {
    async fn change(&self, gate: &Gate, question: &secret::Message) -> secret::Message {
        secret::decode(&self.ask(gate, secret_bytes(question)).await).unwrap()
    }

    fn audit_text(&self) -> String {
        fs::read_to_string(self.dir.path().join("state/audit.jsonl")).unwrap()
    }
}

#[tokio::test]
async fn only_an_owner_sets_and_deletes_a_secret_and_the_value_is_nowhere() {
    let node = Node::new();
    for role in [Role::Viewer, Role::Operator] {
        let gate = node.gate(Some(role));
        for question in [set_secret("a", REF, VALUE), delete_secret("b", REF)] {
            assert_eq!(node.refused(&gate, secret_bytes(&question)).await, "node.needs_owner");
        }
    }
    assert_eq!(granted_read(&node), Err("node.secret_not_found".into()));

    let gate = node.gate(Some(Role::Owner));
    let set = set_secret("c", REF, VALUE);
    assert_eq!(node.change(&gate, &set).await, secret::Message::SecretSet { operation_id: "c".into(), version: 1 });
    assert_eq!(granted_read(&node), Ok(VALUE.as_bytes().to_vec()));
    assert_eq!(node.refused(&gate, secret_bytes(&set)).await, "node.operation_repeated");
    // The value where the name goes.
    assert_eq!(node.refused(&gate, secret_bytes(&set_secret("d", VALUE, VALUE))).await, "node.secret_ref");
    let deleted = secret::Message::SecretDeleted { operation_id: "e".into() };
    assert_eq!(node.change(&gate, &delete_secret("e", REF)).await, deleted);
    assert_eq!(node.refused(&gate, secret_bytes(&delete_secret("f", REF))).await, "node.secret_not_found");
    assert_eq!(granted_read(&node), Err("node.secret_not_found".into()));

    assert!(!node.audit_text().contains(VALUE));
    let records = node.records();
    let found = |action: &str, outcome, role: &str| {
        records.iter().any(|record| {
            record.action == action
                && record.outcome == outcome
                && record.payload["role"] == role
                && record.payload["subject"] == format!("user:{}", me())
        })
    };
    for action in ["node.secret_set", "node.secret_delete"] {
        for role in ["viewer", "operator"] {
            assert!(found(action, Outcome::Denied, role), "{action} {role}");
        }
        assert!(found(action, Outcome::Requested, "owner") && found(action, Outcome::Ok, "owner"), "{action}");
    }
    let done = |action: &str| records.iter().find(|r| r.action == action && r.outcome == Outcome::Ok).unwrap();
    let set = &done("node.secret_set").payload;
    assert_eq!((&set["operation_id"], &set["version"]), (&json!("c"), &json!(1)));
    assert_eq!(done("node.secret_delete").payload["operation_id"], "e");
    // A missing secret is a failure, not a matter of permission.
    let missing = records.iter().find(|r| r.payload["code"] == "node.secret_not_found").unwrap();
    assert_eq!(missing.outcome, Outcome::Failed);
}

#[tokio::test]
async fn secret_writes_are_counted_and_old_versions_are_dropped() {
    let node = Node::new();
    let gate = node.gate(Some(Role::Owner));
    for number in 0..MAX_WRITES {
        let answer = node.change(&gate, &set_secret(&number.to_string(), REF, &format!("value-{number}"))).await;
        assert!(matches!(answer, secret::Message::SecretSet { .. }));
    }
    assert_eq!(node.refused(&gate, secret_bytes(&set_secret("over", REF, VALUE))).await, "node.write_limit");
    let kept: u32 = node.db.lock().unwrap().query_row("SELECT count(*) FROM secret", [], |r| r.get(0)).unwrap();
    assert_eq!(kept, MAX_VERSIONS);
    assert_eq!(granted_read(&node), Ok(format!("value-{}", MAX_WRITES - 1).into_bytes()));
}

#[tokio::test]
async fn only_an_owner_lists_secret_names_and_never_a_value() {
    let node = Node::new();
    let by = Subject::user(me());
    let names: Vec<String> = (0..=secret::MAX_LISTED).map(|n| format!("secret://shop/prod/s{n:03}")).collect();
    for name in &names {
        node.secrets.set(name, b"the-value", &by).unwrap();
    }
    let newest = node.secrets.set(&names[0], b"the-value", &by).unwrap();
    let list = |after: Option<&str>| {
        let after = after.map(String::from);
        secret_bytes(&secret::Message::ListSecrets { subject: by.clone(), after })
    };

    for role in [Role::Viewer, Role::Operator] {
        assert_eq!(node.refused(&node.gate(Some(role)), list(None)).await, "node.needs_owner");
    }
    let record = &node.records()[0];
    assert_eq!((record.action.as_str(), record.outcome), ("node.secret_list", Outcome::Denied));

    let gate = node.gate(Some(Role::Owner));
    let (mut after, mut seen) = (None, Vec::new());
    loop {
        let reply = node.ask(&gate, list(after.as_deref())).await;
        assert!(!String::from_utf8_lossy(&reply).contains("the-value"));
        let secret::Message::SecretList { secrets, next } = secret::decode(&reply).unwrap() else { panic!() };
        seen.extend(secrets);
        after = next;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(seen.iter().map(|secret| &secret.reference).collect::<Vec<_>>(), names.iter().collect::<Vec<_>>());
    assert_eq!(seen[0].version, newest);
}
