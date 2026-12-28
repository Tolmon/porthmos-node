use std::{
    fs,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
    time::Duration,
};

use nix::unistd::{Uid, User};
use porthmos_api::{Hello, MAX_MESSAGE_BYTES, Message, decode, encode};
use porthmos_audit::{Actor, AuditLog, Entry, Outcome, Record, Rotation};
use porthmos_error::Error;
use porthmos_node::{refusals::Refusals, store};
use porthmos_ops::{Subject, SubjectKind};
use rusqlite::Connection;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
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

/// The audit log the helpers below write beside a test's database.
fn audit(dir: &tempfile::TempDir) -> Refusals {
    Refusals::new(open_audit(dir))
}

fn open_audit(dir: &tempfile::TempDir) -> AuditLog {
    AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap()
}

/// What the Node sends back and how it ends, when a peer sends `bytes` and then stops writing.
async fn exchange_with(db: &Arc<Mutex<Connection>>, log: &Refusals, bytes: &[u8]) -> (Vec<u8>, Result<(), Error>) {
    let (mut peer, node) = UnixStream::pair().unwrap();
    let db = db.clone();
    let log = log.clone();
    let task = tokio::spawn(async move { porthmos_node::handle(node, LIMIT, &db, &log).await });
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

#[tokio::test]
async fn a_stale_epoch_is_refused_also_after_a_restart() {
    let (dir, db) = node_store();
    assert_eq!(ask(&db, &[request("a", 0), request("b", 7), request("c", 7)]).await, None);
    let stale = Some(refused("node.epoch_stale", Some("d")));
    assert_eq!(ask(&db, &[request("d", 6)]).await, stale);
    drop(db);
    let db = open_store(&dir);
    assert_eq!(ask(&db, &[request("d", 0)]).await, stale);
    // The refusal did not use the id up.
    assert_eq!(ask(&db, &[request("d", 7)]).await, None);
}

#[tokio::test]
async fn an_epoch_is_learned_even_from_a_repeated_operation() {
    let (_dir, db) = node_store();
    assert_eq!(ask(&db, &[request("a", 1)]).await, None);
    assert!(ask(&db, &[request("a", 2)]).await.is_some());
    assert_eq!(ask(&db, &[request("b", 1)]).await, Some(refused("node.epoch_stale", Some("b"))));
}

#[tokio::test]
async fn an_epoch_the_database_cannot_hold_is_refused() {
    let (_dir, db) = node_store();
    let too_big = Some(refused("node.epoch_unsupported", Some("a")));
    assert_eq!(ask(&db, &[request("a", u64::MAX)]).await, too_big);
    assert_eq!(ask(&db, &[request("a", 0)]).await, None);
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
         INSERT INTO operation (id) SELECT 'old-' || i FROM n",
        store::REMEMBERED_OPERATIONS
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
        let end = porthmos_node::handle(node, Duration::from_millis(50), &db, &audit(&dir)).await;
        assert_eq!(end.unwrap_err().code, "node.timeout");
        let mut reply = Vec::new();
        let _ = peer.read_to_end(&mut reply).await;
        assert_eq!(messages(&reply).last(), Some(&refused("node.timeout", None)));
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
    assert_eq!(actions, ["logs.search", "node.asking"]);
}

#[tokio::test]
async fn a_fenced_request_is_audited_and_an_accepted_one_is_not() {
    let (dir, db) = node_store();
    let log = audit(&dir);
    let _ = exchange_with(&db, &log, &[hello(), request("a", 0)].concat()).await;
    assert!(records(&dir).is_empty());
    let _ = exchange_with(&db, &log, &[hello(), request("a", 0)].concat()).await;
    assert_eq!(records(&dir)[0].payload["code"], "node.operation_repeated");
    assert_eq!(records(&dir)[0].payload["operation_id"], "a");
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
    tokio::spawn(porthmos_node::serve::<()>(porthmos_node::bind(&path).unwrap(), LIMIT, db, open_audit(&data)));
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
    let log = Refusals::new(log);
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
