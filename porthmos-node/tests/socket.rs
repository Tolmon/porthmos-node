use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::Duration,
};

use nix::unistd::{Gid, Group, Uid, User};
use porthmos_api::{
    Hello, MAX_MESSAGE_BYTES, Message, decode, discovery, encode, logs, metrics, processes, silence, write,
};
use porthmos_audit::{Actor, AuditLog, Entry, Outcome, Record, Rotation};
use porthmos_error::Error;
use porthmos_node::{
    CONNECTION_LIMIT,
    bus::{self, Bus, Event},
    roles::{Gate, Groups, Role},
    store,
    supervisor::{Limits, supervise},
};
use porthmos_ops::{Subject, SubjectKind};
use rusqlite::Connection;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

const LIMIT: Duration = Duration::from_secs(5);

fn line(message: &Message) -> Vec<u8> {
    let mut bytes = encode(message).unwrap();
    bytes.push(b'\n');
    bytes
}

fn hello() -> Vec<u8> {
    line(&Message::Hello(Hello::new("porthmos 0.1.0")))
}

/// A Node's database. The directory lives as long as the test needs the file.
fn node_store() -> (tempfile::TempDir, Arc<Mutex<Connection>>) {
    let dir = private_dir(0o700);
    let db = open_store(&dir);
    (dir, db)
}

fn open_store(dir: &tempfile::TempDir) -> Arc<Mutex<Connection>> {
    Arc::new(Mutex::new(store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap()))
}

/// The groups that give this test's own account `role`, and no higher one.
fn groups(role: Option<Role>) -> Groups {
    let mine = Group::from_gid(Gid::effective()).unwrap().unwrap().name;
    let at = |needed| if role >= Some(needed) { mine.clone() } else { "porthmos-test-nobody".into() };
    Groups { viewer: at(Role::Viewer), operator: at(Role::Operator), owner: at(Role::Owner) }
}

/// A gate that takes this test's account as owner and writes beside a test's database.
fn audit(dir: &tempfile::TempDir) -> Gate {
    Gate::new(open_audit(dir), groups(Some(Role::Owner)))
}

fn open_audit(dir: &tempfile::TempDir) -> AuditLog {
    AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap()
}

/// What the Node sends back and how it ends, when a peer sends `bytes` and then stops writing.
async fn exchange_with(db: &Arc<Mutex<Connection>>, log: &Gate, bytes: &[u8]) -> (Vec<u8>, Result<(), Error>) {
    let (mut peer, node) = UnixStream::pair().unwrap();
    let db = db.clone();
    let log = log.clone();
    let task = tokio::spawn(async move { porthmos_node::handle(node, LIMIT, &db, &log, &bus::new()).await });
    // The Node may close before it has read everything.
    let _ = peer.write_all(bytes).await;
    let _ = peer.shutdown().await;
    let mut reply = Vec::new();
    let _ = peer.read_to_end(&mut reply).await;
    (reply, task.await.unwrap())
}

async fn exchange(bytes: &[u8]) -> (Vec<u8>, Result<(), Error>) {
    let (dir, db) = node_store();
    exchange_with(&db, &audit(&dir), bytes).await
}

async fn refusal(bytes: &[u8]) -> String {
    exchange(bytes).await.1.unwrap_err().code.into_owned()
}

fn messages(reply: &[u8]) -> Vec<Message> {
    reply.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).map(|line| decode(line).unwrap()).collect()
}

fn refused(code: &str, operation_id: Option<&str>) -> Message {
    Message::Refused { code: code.into(), operation_id: operation_id.map(Into::into) }
}

fn request_as(subject: Subject, operation_id: &str, epoch: u64) -> Vec<u8> {
    let operation = "logs.search".into();
    line(&Message::Request { operation_id: operation_id.into(), operation, subject, epoch, revision: 0 })
}

fn request(operation_id: &str, epoch: u64) -> Vec<u8> {
    request_as(Subject::user(me()), operation_id, epoch)
}

/// The refusal a connection ends with, after Hello and `requests`; `None` when all are accepted.
async fn ask(db: &Arc<Mutex<Connection>>, requests: &[Vec<u8>]) -> Option<Message> {
    let scratch = private_dir(0o700);
    let (reply, end) = exchange_with(db, &audit(&scratch), &[hello(), requests.concat()].concat()).await;
    let mut replies = messages(&reply).into_iter();
    assert!(matches!(replies.next(), Some(Message::Hello(_))));
    let last = replies.next();
    assert_eq!(end.is_err(), last.is_some());
    assert!(replies.next().is_none());
    last
}

#[tokio::test]
async fn a_repeated_operation_id_is_refused_also_after_a_restart() {
    let (dir, db) = node_store();
    assert_eq!(ask(&db, &[request("a", 0)]).await, None);
    let repeated = Some(refused("node.operation_repeated", Some("a")));
    assert_eq!(ask(&db, &[request("a", 0)]).await, repeated);
    assert_eq!(
        ask(&db, &[request("b", 0), request("b", 0)]).await,
        Some(refused("node.operation_repeated", Some("b")))
    );
    drop(db);
    assert_eq!(ask(&open_store(&dir), &[request("a", 0)]).await, repeated);
}

/// Takes `id` at `epoch` as a control plane will, which the socket does not let anyone do yet.
fn accept(db: &Arc<Mutex<Connection>>, id: &str, epoch: u64) -> Option<String> {
    store::accept(&mut db.lock().unwrap(), id, epoch, |_| Ok(())).err().map(|error| error.code.into_owned())
}

#[tokio::test]
async fn a_stale_epoch_is_refused_also_after_a_restart() {
    let (dir, db) = node_store();
    for (id, epoch) in [("a", 0), ("b", 7), ("c", 7)] {
        assert_eq!(accept(&db, id, epoch), None);
    }
    let stale = Some("node.epoch_stale".to_owned());
    assert_eq!(accept(&db, "d", 6), stale);
    drop(db);
    let db = open_store(&dir);
    assert_eq!(accept(&db, "d", 0), stale);
    // The refusal did not use the id up.
    assert_eq!(accept(&db, "d", 7), None);
}

#[tokio::test]
async fn an_epoch_is_learned_even_from_a_repeated_operation() {
    let (_dir, db) = node_store();
    assert_eq!(accept(&db, "a", 1), None);
    assert!(accept(&db, "a", 2).is_some());
    assert_eq!(accept(&db, "b", 1).as_deref(), Some("node.epoch_stale"));
}

#[tokio::test]
async fn a_user_cannot_raise_the_epoch() {
    let (_dir, db) = node_store();
    let refusal = Some(refused("node.epoch_unsupported", Some("a")));
    for epoch in [1, i64::MAX as u64, u64::MAX] {
        assert_eq!(ask(&db, &[request("a", epoch)]).await, refusal);
    }
    // Neither the id nor anyone's later write is held up by it.
    assert_eq!(ask(&db, &[request("a", 0)]).await, None);
}

#[tokio::test]
async fn work_that_fails_leaves_its_operation_id_free() {
    let (_dir, db) = node_store();
    let failing = |_: &rusqlite::Transaction| Err::<(), _>(Error::new("node.control_not_found"));
    assert!(store::accept(&mut db.lock().unwrap(), "a", 0, failing).is_err());
    assert_eq!(accept(&db, "a", 0), None);
}

#[tokio::test]
async fn a_request_in_another_name_changes_nothing() {
    let (_dir, db) = node_store();
    let forged = request_as(Subject::user(format!("not-{}", me())), "a", 9);
    assert_eq!(ask(&db, &[forged]).await, Some(refused("node.identity_mismatch", Some("a"))));
    assert_eq!(ask(&db, &[request("a", 0)]).await, None);
}

#[tokio::test]
async fn only_the_newest_operation_ids_are_kept() {
    let (_dir, db) = node_store();
    let fill = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {})
         INSERT INTO operation (id) SELECT '{}:old-' || i FROM n",
        store::REMEMBERED_OPERATIONS,
        me()
    );
    db.lock().unwrap().execute_batch(&fill).unwrap();
    assert_eq!(ask(&db, &[request("new", 0)]).await, None);
    let count: i64 = db.lock().unwrap().query_row("SELECT count(*) FROM operation", [], |row| row.get(0)).unwrap();
    assert_eq!(count, i64::from(store::REMEMBERED_OPERATIONS));
    assert!(ask(&db, &[request("old-2", 0)]).await.is_some());
}

#[tokio::test]
async fn a_refusal_is_never_answered() {
    let theirs = line(&refused("api.peer_too_old", None));
    let (reply, end) = exchange(&theirs).await;
    end.unwrap();
    assert!(reply.is_empty());
    let (reply, end) = exchange(&[hello(), theirs].concat()).await;
    end.unwrap();
    assert!(matches!(messages(&reply)[..], [Message::Hello(_)]));
}

fn me() -> String {
    User::from_uid(Uid::effective()).unwrap().unwrap().name
}

fn asking(subject: Subject) -> Vec<u8> {
    [hello(), line(&Message::Asking { subject })].concat()
}

#[tokio::test]
async fn an_oversized_message_is_refused() {
    let (reply, end) = exchange(&vec![b' '; MAX_MESSAGE_BYTES + 100]).await;
    assert_eq!(end.unwrap_err().code, "api.message_too_large");
    assert_eq!(messages(&reply), [refused("api.message_too_large", None)]);
}

#[tokio::test]
async fn a_malformed_or_unterminated_message_is_refused() {
    for bytes in [&b"not json\n"[..], b"{\"type\":\"shell\"}\n", b"\n", &hello()[..10], &hello()[..hello().len() - 1]] {
        let (reply, end) = exchange(bytes).await;
        assert_eq!(end.unwrap_err().code, "api.invalid_message", "{bytes:?}");
        assert_eq!(messages(&reply), [refused("api.invalid_message", None)]);
    }
}

#[tokio::test]
async fn a_wrong_version_gets_our_hello_and_is_refused() {
    let newer = Hello { api_versions: 7..=9, ..Hello::new("porthmos 9.0.0") };
    let (reply, end) = exchange(&line(&Message::Hello(newer))).await;
    assert_eq!(end.unwrap_err().code, "api.peer_too_new");
    assert!(matches!(&messages(&reply)[..], [Message::Hello(_), last] if *last == refused("api.peer_too_new", None)));
}

#[tokio::test]
async fn the_first_message_must_be_hello() {
    let message = line(&Message::Asking { subject: Subject::user(me()) });
    assert_eq!(refusal(&message).await, "node.hello_expected");
    assert_eq!(refusal(&[hello(), hello()].concat()).await, "node.unexpected_message");
}

#[tokio::test]
async fn a_peer_claiming_roles_is_refused() {
    let subject = Subject::user(me()).with_roles(["owner"]);
    let message = serde_json::to_vec(&Message::Asking { subject }).unwrap();
    assert_eq!(refusal(&[hello(), message, b"\n".to_vec()].concat()).await, "api.invalid_message");
}

#[tokio::test]
async fn a_peer_cannot_claim_to_be_someone_else() {
    let me = me();
    for claim in [
        Subject::user(format!("not-{me}")),
        Subject::system(),
        Subject::new(SubjectKind::ApiClient, &me),
        Subject::user(&me).on_behalf_of("ann"),
        Subject::user(&me).on_device("laptop"),
    ] {
        assert_eq!(refusal(&asking(claim.clone())).await, "node.identity_mismatch", "{claim:?}");
    }
}

#[tokio::test]
async fn hello_is_answered_and_the_true_identity_accepted() {
    let (reply, end) = exchange(&asking(Subject::user(me()))).await;
    end.unwrap();
    let Ok(Message::Hello(hello)) = decode(reply.trim_ascii_end()) else { panic!("{reply:?}") };
    assert!(hello.product_version.starts_with("porthmos-node "));
}

#[tokio::test]
async fn a_silent_or_slow_peer_is_cut_off() {
    for sent in [Vec::new(), b"{".to_vec(), hello()] {
        let (dir, db) = node_store();
        let (mut peer, node) = UnixStream::pair().unwrap();
        peer.write_all(&sent).await.unwrap();
        let end = porthmos_node::handle(node, Duration::from_millis(50), &db, &audit(&dir), &bus::new()).await;
        assert_eq!(end.unwrap_err().code, "node.timeout");
        let mut reply = Vec::new();
        let _ = peer.read_to_end(&mut reply).await;
        assert_eq!(messages(&reply).last(), Some(&refused("node.timeout", None)));
    }
}

#[tokio::test]
async fn an_accepted_request_is_not_refused_for_a_peer_that_stays_open() {
    // A second message cut short is still a timeout: silence would say it was accepted.
    for (more, code) in [(&b""[..], None), (b"{", Some("node.timeout"))] {
        let (dir, db) = node_store();
        let (mut peer, node) = UnixStream::pair().unwrap();
        peer.write_all(&[hello(), request("a", 0), more.to_vec()].concat()).await.unwrap();
        let end = porthmos_node::handle(node, Duration::from_millis(1500), &db, &audit(&dir), &bus::new()).await;
        assert_eq!(end.err().map(|error| error.code.into_owned()).as_deref(), code);
        let mut reply = Vec::new();
        let _ = peer.read_to_end(&mut reply).await;
        assert!(matches!(messages(&reply).first(), Some(Message::Hello(_))));
        assert_eq!(messages(&reply).get(1), code.map(|code| refused(code, None)).as_ref());
        assert_eq!(ask(&db, &[request("a", 0)]).await, Some(refused("node.operation_repeated", Some("a"))));
    }
}

fn records(dir: &tempfile::TempDir) -> Vec<Record> {
    porthmos_audit::read(&dir.path().join("audit.jsonl"), 100).unwrap().0
}

#[tokio::test]
async fn an_unauthorised_peer_is_refused_and_audited() {
    let (dir, db) = node_store();
    let log = audit(&dir);
    let forged = Subject::user(format!("not-{}", me()));
    for bytes in [asking(forged.clone()), [hello(), request_as(forged.clone(), "a", 0)].concat()] {
        assert_eq!(exchange_with(&db, &log, &bytes).await.1.unwrap_err().code, "node.identity_mismatch");
    }
    let records = records(&dir);
    assert_eq!(records.len(), 2);
    for record in &records {
        assert_eq!(record.outcome, Outcome::Denied);
        // Who the kernel says it is, and separately who it claimed to be.
        assert_eq!(record.payload["subject"], format!("user:{}", me()));
        assert_eq!(record.payload["claimed"], forged.label());
        assert_eq!(record.payload["uid"], Uid::effective().as_raw());
        assert_eq!(record.payload["code"], "node.identity_mismatch");
    }
    let mut actions: Vec<&str> = records.iter().map(|record| record.action.as_str()).collect();
    actions.sort();
    assert_eq!(actions, ["node.asking", "node.request"]);
}

#[tokio::test]
async fn an_accepted_request_and_a_refused_one_are_audited_under_our_own_action() {
    let (dir, db) = node_store();
    let log = audit(&dir);
    for _ in 0..2 {
        let _ = exchange_with(&db, &log, &[hello(), request("a", 0)].concat()).await;
    }
    let seen: Vec<_> = records(&dir).into_iter().map(|r| (r.action, r.outcome, r.payload)).collect();
    // Newest first.
    let [(refused, Outcome::Failed, second), (accepted, Outcome::Ok, first)] = &seen[..] else { panic!("{seen:?}") };
    assert_eq!((accepted.as_str(), refused.as_str()), ("node.request", "node.request"));
    for payload in [first, second] {
        assert_eq!((&payload["operation_id"], &payload["resource"]), (&"a".into(), &"logs.search".into()));
    }
    assert_eq!(second["code"], "node.operation_repeated");
}

#[tokio::test]
async fn an_operator_or_owner_outside_the_viewers_has_no_role() {
    let (dir, db) = node_store();
    let without = Groups { viewer: "porthmos-test-nobody".into(), ..groups(Some(Role::Owner)) };
    let gate = Gate::new(open_audit(&dir), without);
    let (reply, end) = exchange_with(&db, &gate, &[hello(), request("a", 0)].concat()).await;
    assert_eq!(end.unwrap_err().code, "node.no_role");
    assert_eq!(messages(&reply), [refused("node.no_role", None)]);
}

fn set_check(body: &str) -> Vec<u8> {
    let message = write::Message::SetItem {
        subject: Subject::user(me()),
        operation_id: "set".into(),
        epoch: 0,
        kind: porthmos_api::control::ItemKind::Check,
        name: "web".into(),
        body: serde_json::from_str(body).unwrap(),
    };
    [hello(), write::encode(&message).unwrap(), b"\n".to_vec()].concat()
}

fn silence_of(name: &str, operation_id: &str, ahead: chrono::TimeDelta) -> (Vec<u8>, String) {
    let until = (chrono::Utc::now() + ahead).to_rfc3339();
    let message = silence::Message::SilenceCheck {
        subject: Subject::user(me()),
        operation_id: operation_id.into(),
        epoch: 0,
        name: name.into(),
        until: until.clone(),
    };
    ([hello(), silence::encode(&message).unwrap(), b"\n".to_vec()].concat(), until)
}

fn stored(db: &Arc<Mutex<Connection>>) -> serde_json::Value {
    let query = "SELECT body FROM item WHERE kind = 'check' AND name = 'web'";
    let body: String = db.lock().unwrap().query_row(query, [], |row| row.get(0)).unwrap();
    serde_json::from_str(&body).unwrap()
}

#[tokio::test]
async fn an_owner_silences_a_check_for_at_most_seven_days_and_changes_nothing_else() {
    let (dir, db) = node_store();
    let owner = audit(&dir);
    exchange_with(&db, &owner, &set_check(r#"{"type":"tcp","target":"db.example:5432","group":"shop"}"#))
        .await
        .1
        .unwrap();
    let before = stored(&db);
    let day = chrono::TimeDelta::days(1);

    let operator = Gate::new(open_audit(&dir), groups(Some(Role::Operator)));
    let refused_as = |end: Result<(), Error>| end.unwrap_err().code.into_owned();
    let (bytes, _) = silence_of("web", "a", day);
    assert_eq!(refused_as(exchange_with(&db, &operator, &bytes).await.1), "node.needs_owner");
    for (name, ahead, code) in [
        ("web", day * 8, "node.control_invalid"),
        ("web", -day, "node.control_invalid"),
        ("gone", day, "node.control_not_found"),
    ] {
        let (bytes, _) = silence_of(name, "b", ahead);
        assert_eq!(refused_as(exchange_with(&db, &owner, &bytes).await.1), code, "{name} {ahead}");
    }
    assert_eq!(stored(&db), before);

    let (bytes, until) = silence_of("web", "c", day * 7);
    let (reply, end) = exchange_with(&db, &owner, &bytes).await;
    end.unwrap();
    let answer = reply.split(|byte| *byte == b'\n').nth(1).unwrap();
    assert!(matches!(silence::decode(answer), Ok(silence::Message::CheckSilenced { .. })));
    let mut wanted = before;
    wanted["silence_until"] = until.into();
    assert_eq!(stored(&db), wanted);
    let audited = records(&dir);
    assert!(audited.iter().any(|record| record.action == "node.check_silence" && record.outcome == Outcome::Denied));
    let done = |record: &&Record| record.action == "node.control_set" && record.payload["resource"] == "check/web";
    assert_eq!(audited.iter().filter(done).count(), 2, "the set and the silence");
}

fn private_dir(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
    dir
}

#[tokio::test]
async fn the_socket_is_closed_to_other_users() {
    let dir = private_dir(0o750);
    let path = dir.path().join("node.sock");
    let _listener = porthmos_node::bind(&path).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o660);
}

#[tokio::test]
async fn a_directory_open_to_others_is_refused() {
    for mode in [0o755, 0o770, 0o701] {
        let dir = private_dir(mode);
        assert!(porthmos_node::bind(&dir.path().join("node.sock")).is_err(), "{mode:o}");
    }
}

#[tokio::test]
async fn a_stale_socket_is_replaced_but_not_a_live_one_or_a_file() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.sock");
    let first = porthmos_node::bind(&path).unwrap();
    assert!(porthmos_node::bind(&path).is_err());
    drop(first);
    porthmos_node::bind(&path).unwrap();
    let file = dir.path().join("file");
    fs::write(&file, "keep").unwrap();
    assert!(porthmos_node::bind(&file).is_err());
    assert_eq!(fs::read_to_string(&file).unwrap(), "keep");
}

#[tokio::test]
async fn a_served_socket_answers_after_refusing_a_peer() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.sock");
    let (data, db) = node_store();
    tokio::spawn(porthmos_node::serve::<()>(porthmos_node::bind(&path).unwrap(), LIMIT, db, audit(&data), bus::new()));
    for (sent, answered) in [(b"junk\n".to_vec(), "refused"), (hello(), "hello")] {
        let mut peer = UnixStream::connect(&path).await.unwrap();
        peer.write_all(&sent).await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        let _ = peer.read_to_end(&mut reply).await;
        let kind = match messages(&reply)[..] {
            [Message::Hello(_)] => "hello",
            [Message::Refused { .. }] => "refused",
            _ => "other",
        };
        assert_eq!(kind, answered);
    }
}

#[tokio::test]
async fn a_flood_of_refusals_does_not_rotate_older_entries_away() {
    let (dir, db) = node_store();
    let path = dir.path().join("audit.jsonl");
    // Small files, so that a few hundred records would be enough to lose the first one.
    let log = AuditLog::open_with(&path, chrono::Utc::now, Rotation::new(8192, 2)).unwrap();
    log.append(Entry::new(Actor::System, "test.older", Outcome::Ok)).unwrap();
    let log = Gate::new(log, groups(Some(Role::Owner)));
    for _ in 0..200 {
        let (reply, _) = exchange_with(&db, &log, &asking(Subject::system())).await;
        // A suppressed refusal is still answered.
        assert_eq!(messages(&reply).last(), Some(&refused("node.identity_mismatch", None)));
    }
    assert!(records(&dir).iter().any(|record| record.action == "test.older"));
}

#[tokio::test]
async fn suppressed_refusals_are_counted_in_the_log() {
    let (dir, db) = node_store();
    let log = audit(&dir);
    for _ in 0..50 {
        let _ = exchange_with(&db, &log, &asking(Subject::system())).await;
    }
    assert_eq!(records(&dir).len(), 10);
    tokio::time::pause();
    tokio::time::sleep(Duration::from_secs(3601)).await;
    let records = records(&dir);
    assert_eq!(records.len(), 11);
    // Newest first.
    assert_eq!(records[0].action, "node.refusals_suppressed");
    assert_eq!(records[0].outcome, Outcome::Denied);
    assert_eq!(records[0].payload["peer"], format!("uid:{}", Uid::effective()));
    assert_eq!(records[0].payload["suppressed"], 40);
}

fn publish(bus: &Bus, source: &str, about: &str) {
    // Nobody subscribes here; the event is kept all the same.
    let _ = bus.send(Event { source: source.into(), kind: "module.stopped".into(), about: about.into() });
}

fn events(boot: Option<&str>, after: Option<u64>) -> Vec<u8> {
    let subject = Subject::user(me());
    [hello(), line(&Message::Events { subject, boot: boot.map(Into::into), after })].concat()
}

/// A served socket with its own bus. The directories live as long as it is needed.
struct Served {
    dir: tempfile::TempDir,
    data: tempfile::TempDir,
    bus: Bus,
}

fn served() -> Served {
    let (dir, bus) = (private_dir(0o700), bus::new());
    let listener = porthmos_node::bind(&dir.path().join("node.sock")).unwrap();
    let (data, db) = node_store();
    tokio::spawn(porthmos_node::serve::<()>(listener, CONNECTION_LIMIT, db, audit(&data), bus.clone()));
    Served { dir, data, bus }
}

struct Batch {
    boot: String,
    next: u64,
    lost: bool,
    events: Vec<porthmos_api::Event>,
}

impl Served {
    /// Sends one `events` and reads until the Node closes, with our side still open.
    async fn read(&self, boot: Option<&str>, after: Option<u64>) -> Batch {
        let mut peer = UnixStream::connect(self.dir.path().join("node.sock")).await.unwrap();
        peer.write_all(&events(boot, after)).await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        match &messages(&reply)[..] {
            [Message::Hello(hello), Message::EventBatch { boot, next, lost, events }] => {
                assert_eq!(
                    hello.capabilities,
                    [
                        "events",
                        "control",
                        "discovery",
                        "write",
                        "metrics",
                        "checks",
                        "apps",
                        "logs",
                        "silence",
                        "processes"
                    ]
                );
                Batch { boot: boot.clone(), next: *next, lost: *lost, events: events.clone() }
            }
            other => panic!("{other:?}"),
        }
    }
}

fn abouts(batch: &Batch) -> Vec<&str> {
    batch.events.iter().map(|event| event.about.as_str()).collect()
}

#[tokio::test]
async fn kept_events_are_read_from_a_cursor_in_batches_and_not_audited() {
    let node = served();
    for number in 1..=70 {
        publish(&node.bus, "proxy", &number.to_string());
    }
    let first = node.read(None, None).await;
    assert_eq!((first.next, first.lost, first.events.len()), (64, false, 64));
    assert_eq!((first.events[0].seq, first.events[0].source.as_str()), (1, "proxy"));
    assert!(first.events[0].at > 0);
    let rest = node.read(Some(&first.boot), Some(first.next)).await;
    assert_eq!((rest.next, rest.lost), (70, false));
    assert_eq!(abouts(&rest), ["65", "66", "67", "68", "69", "70"]);
    assert!(records(&node.data).is_empty());
}

#[tokio::test]
async fn a_read_with_nothing_new_waits_for_the_next_event() {
    let node = served();
    publish(&node.bus, "proxy", "old");
    let first = node.read(None, None).await;
    let bus = node.bus.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        publish(&bus, "proxy", "new");
    });
    let began = std::time::Instant::now();
    let batch = node.read(Some(&first.boot), Some(first.next)).await;
    assert!(began.elapsed() >= Duration::from_millis(300));
    assert!(began.elapsed() < Duration::from_secs(5));
    assert_eq!((abouts(&batch), batch.next, batch.lost), (vec!["new"], 2, false));
}

#[tokio::test]
async fn a_read_waits_seven_seconds_at_most() {
    let node = served();
    let began = std::time::Instant::now();
    let batch = node.read(None, None).await;
    let waited = began.elapsed();
    assert!(waited >= Duration::from_secs(7) && waited < Duration::from_secs(9), "{waited:?}");
    assert_eq!((batch.next, batch.lost, batch.events.len()), (0, false, 0));
}

#[tokio::test]
async fn a_late_read_is_answered_before_the_connection_ends() {
    let (dir, db) = node_store();
    let (mut peer, node) = UnixStream::pair().unwrap();
    peer.write_all(&events(None, None)).await.unwrap();
    let limit = Duration::from_secs(2);
    porthmos_node::handle(node, limit, &db, &audit(&dir), &bus::new()).await.unwrap();
    let mut reply = Vec::new();
    peer.read_to_end(&mut reply).await.unwrap();
    assert!(matches!(messages(&reply)[..], [Message::Hello(_), Message::EventBatch { .. }]));
}

#[tokio::test]
async fn only_so_many_reads_wait_at_once() {
    let node = std::sync::Arc::new(served());
    let mut waiting = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let node = node.clone();
        waiting.spawn(async move { node.read(None, None).await.events.len() });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let began = std::time::Instant::now();
    assert!(node.read(None, None).await.events.is_empty());
    assert!(began.elapsed() < Duration::from_secs(2));
    assert!(waiting.try_join_next().is_none());
    publish(&node.bus, "proxy", "x");
    assert_eq!(waiting.join_all().await, [1; 32]);
}

#[tokio::test]
async fn a_flooding_source_loses_only_its_own_events_and_the_reader_is_told() {
    let node = served();
    publish(&node.bus, "deploy", "quiet");
    let first = node.read(None, None).await;
    for number in 0..1000 {
        publish(&node.bus, "proxy", &number.to_string());
    }
    let batch = node.read(Some(&first.boot), Some(first.next)).await;
    assert!(batch.lost);
    assert_eq!((batch.events[0].seq, batch.events[0].about.as_str()), (874, "872"));
    let all = node.read(None, None).await;
    assert_eq!((abouts(&all)[0], all.lost), ("quiet", false));
}

#[tokio::test]
async fn the_oldest_of_all_go_once_the_ring_is_full() {
    let node = served();
    for source in ["a", "b", "c", "d", "e"] {
        for _ in 0..128 {
            publish(&node.bus, source, "x");
        }
    }
    let first = node.read(None, None).await;
    assert_eq!((first.events[0].seq, first.events[0].source.as_str()), (129, "b"));
}

#[tokio::test]
async fn a_cursor_from_another_boot_or_beyond_the_newest_is_lost_and_answered_at_once() {
    let node = served();
    let began = std::time::Instant::now();
    let other = node.read(Some("before"), Some(5)).await;
    assert_eq!((other.lost, other.next, other.events.len()), (true, 0, 0));
    publish(&node.bus, "proxy", "x");
    let beyond = node.read(Some(&other.boot), Some(99)).await;
    assert_eq!((beyond.lost, beyond.next, abouts(&beyond)), (true, 1, vec!["x"]));
    assert!(began.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn an_event_no_message_can_hold_is_not_kept() {
    let node = served();
    publish(&node.bus, "", "x");
    publish(&node.bus, "proxy", &"a".repeat(129));
    publish(&node.bus, "proxy", "fits");
    let batch = node.read(None, None).await;
    assert_eq!((abouts(&batch), batch.next), (vec!["fits"], 1));
}

#[tokio::test]
async fn reading_events_in_another_name_is_refused_and_audited() {
    let (dir, db) = node_store();
    let forged = Subject::user(format!("not-{}", me()));
    let asked = Message::Events { subject: forged, boot: None, after: None };
    let (reply, end) = exchange_with(&db, &audit(&dir), &[hello(), line(&asked)].concat()).await;
    assert_eq!(end.unwrap_err().code, "node.identity_mismatch");
    assert_eq!(messages(&reply).last(), Some(&refused("node.identity_mismatch", None)));
    assert_eq!(records(&dir)[0].action, "node.events");
    assert_eq!(records(&dir)[0].outcome, Outcome::Denied);
}

#[tokio::test]
async fn discovery_is_answered_to_its_own_user_with_what_the_node_has() {
    let served = served();
    let name = me();
    let ask = async |user: &str| {
        let question = discovery::Message::Discovery { subject: Subject::user(user) };
        let mut lines = line(&Message::Hello(Hello::new("porthmos 0.1.0")));
        lines.extend([discovery::encode(&question).unwrap(), b"\n".to_vec()].concat());
        let mut peer = UnixStream::connect(served.dir.path().join("node.sock")).await.unwrap();
        peer.write_all(&lines).await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        String::from_utf8(reply).unwrap().lines().last().unwrap().to_owned()
    };

    // No module has reported.
    assert_eq!(ask(&name).await, r#"{"type":"discovery_report"}"#);
    assert!(ask("someone-else").await.contains("node.identity_mismatch"));
}

#[tokio::test]
async fn metrics_gets_what_discovery_reads_and_answers_through_the_node() {
    let served = served();
    let name = me();
    let ask = async |user: &str| {
        let question = metrics::Message::Metrics { subject: Subject::user(user), from: 1, to: 2, step: None };
        let mut lines = line(&Message::Hello(Hello::new("porthmos 0.1.0")));
        lines.extend([metrics::encode(&question).unwrap(), b"\n".to_vec()].concat());
        let mut peer = UnixStream::connect(served.dir.path().join("node.sock")).await.unwrap();
        peer.write_all(&lines).await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        String::from_utf8(reply).unwrap().lines().last().unwrap().to_owned()
    };
    assert!(ask(&name).await.contains("node.metrics_unavailable"));
    assert!(ask("someone-else").await.contains("node.identity_mismatch"));

    // Fake modules on the sockets systemd would hold.
    let start = async |module: &'static str| {
        let socket = served.dir.path().join(format!("{module}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        tokio::spawn(supervise(module, socket, Limits::default(), served.bus.clone()));
        BufReader::new(listener.accept().await.unwrap().0)
    };
    let mut recorder = start("metrics").await;
    let mut discovery = start("discovery").await;
    discovery.write_all(b"report {\"at\":1}\n").await.unwrap();
    let mut told = String::new();
    recorder.read_line(&mut told).await.unwrap();
    assert_eq!(told, "report {\"at\":1}\n");

    let page = r#"{"type":"metrics_page","samples":[]}"#;
    // What a module says is checked: a question is not an answer.
    for (answer, expected) in [(page, page), (r#"{"type":"nonsense"}"#, "node.metrics_unavailable")] {
        let module = async {
            let mut told = String::new();
            recorder.read_line(&mut told).await.unwrap();
            let id = told.strip_prefix("ask ").and_then(|rest| rest.split(' ').next()).unwrap();
            recorder.write_all(format!("answer {id} {answer}\n").as_bytes()).await.unwrap();
        };
        let (got, ()) = tokio::join!(ask(&name), module);
        assert!(got.contains(expected), "{got}");
    }
}

#[tokio::test]
async fn a_log_search_is_for_operators_and_audited_without_the_text_or_the_lines() {
    let served = served();
    let question = logs::Message::Logs {
        subject: Subject::user(me()),
        source: logs::Source::File { name: "app".into() },
        from: 1,
        to: 2,
        contains: "needle-asked".into(),
        cursor: None,
    };
    let mut lines = line(&Message::Hello(Hello::new("porthmos 0.1.0")));
    lines.extend([logs::encode(&question).unwrap(), b"\n".to_vec()].concat());

    // A viewer is refused.
    let (data, db) = node_store();
    let gate = Gate::new(open_audit(&data), groups(Some(Role::Viewer)));
    let (reply, _) = exchange_with(&db, &gate, &lines).await;
    assert!(String::from_utf8(reply).unwrap().contains("node.needs_operator"));
    let refused = std::fs::read_to_string(data.path().join("audit.jsonl")).unwrap();
    assert!(refused.contains("node.logs_search") && !refused.contains("needle"), "{refused}");

    let ask = async || {
        let mut peer = UnixStream::connect(served.dir.path().join("node.sock")).await.unwrap();
        peer.write_all(&lines).await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        String::from_utf8(reply).unwrap().lines().last().unwrap().to_owned()
    };
    assert!(ask().await.contains("node.logs_unavailable"));

    let socket = served.dir.path().join("logs.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(supervise("logs", socket, Limits::default(), served.bus.clone()));
    let mut module = BufReader::new(listener.accept().await.unwrap().0);
    let page = r#"{"type":"logs_page","lines":[{"text":"needle-asked found-line"}]}"#;
    let hostile = r#"{"type":"logs_page","lines":[{"text":"\u001b[2J"}]}"#;
    for (answer, expected) in [(page, page), (hostile, "node.logs_unavailable")] {
        let answering = async {
            let mut told = String::new();
            module.read_line(&mut told).await.unwrap();
            let id = told.strip_prefix("ask ").and_then(|rest| rest.split(' ').next()).unwrap();
            module.write_all(format!("answer {id} {answer}\n").as_bytes()).await.unwrap();
        };
        let (got, ()) = tokio::join!(ask(), answering);
        assert!(got.contains(expected), "{got}");
    }
    let audit = std::fs::read_to_string(served.data.path().join("audit.jsonl")).unwrap();
    // Three searches, and the two that got no page are also written as refused.
    assert_eq!(audit.matches("file/app").count(), 5, "{audit}");
    assert!(!audit.contains("needle") && !audit.contains("found-line"), "{audit}");
}

#[tokio::test]
async fn the_process_list_is_for_operators_and_is_the_whole_of_what_discovery_last_sent() {
    let served = served();
    let question = processes::Message::Processes { subject: Subject::user(me()) };
    let mut lines = line(&Message::Hello(Hello::new("porthmos 0.1.0")));
    lines.extend([processes::encode(&question).unwrap(), b"\n".to_vec()].concat());

    let socket = served.dir.path().join("discovery.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    tokio::spawn(supervise("discovery", socket, Limits::default(), served.bus.clone()));
    let (mut module, _) = listener.accept().await.unwrap();
    let page = |pid: u32, more: bool| {
        let process = processes::Process { pid, uid: 0, command: "x".repeat(2000), ..Default::default() };
        let processes = (0..20).map(|_| process.clone()).collect();
        let page =
            processes::Message::ProcessesPage { at: 7, uid: 0, processes, more, truncated: false, problem: None };
        [b"processes ".to_vec(), processes::encode(&page).unwrap(), b"\n".to_vec()].concat()
    };
    module.write_all(&[page(1, true), page(2, false)].concat()).await.unwrap();

    let ask = async || {
        let mut peer = UnixStream::connect(served.dir.path().join("node.sock")).await.unwrap();
        peer.write_all(&lines).await.unwrap();
        let mut reply = Vec::new();
        peer.read_to_end(&mut reply).await.unwrap();
        let pages = reply.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()).skip(1);
        pages.map(|line| processes::decode(line).unwrap()).collect::<Vec<_>>()
    };
    let pages = loop {
        let pages = ask().await;
        if pages.len() == 2 {
            break pages;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let processes::Message::ProcessesPage { uid, processes, more, .. } = &pages[1] else { panic!("{pages:?}") };
    assert_eq!((*uid, processes[0].pid, *more), (Uid::effective().as_raw(), 2, false));
    assert_eq!(processes[0].user.as_deref(), Some("root"));

    // A viewer gets none of it.
    let (data, db) = node_store();
    let gate = Gate::new(open_audit(&data), groups(Some(Role::Viewer)));
    let (reply, _) = exchange_with(&db, &gate, &lines).await;
    let reply = String::from_utf8(reply).unwrap();
    assert!(reply.contains("node.needs_operator") && !reply.contains("processes_page"), "{reply}");
}
