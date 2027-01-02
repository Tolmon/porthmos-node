use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome, Record};
use porthmos_error::Error;
use porthmos_node::{
    handler::{Engine, Handler, Limits},
    secrets::{SecretReader, SecretValue, Secrets},
};
use porthmos_ops::{CommandRules, Grant, Grants, Mode, Operation, Policy, Risk, Subject, SubjectKind};
use rusqlite::Connection;
use serde_json::Value;

const REF: &str = "secret://shop/prod/db-password";
const VALUE: &[u8] = b"hunter2-correct-horse-battery";

fn node() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // The key goes into a folder beside the database's, so that one is not the temporary folder itself.
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    (dir, state.join("node.db"))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn audit_log(database: &Path) -> AuditLog {
    AuditLog::open(&database.with_file_name("audit.jsonl"), chrono::Utc::now).unwrap()
}

fn open(database: &Path) -> Arc<Secrets> {
    Arc::new(Secrets::open(database, audit_log(database)).unwrap())
}

fn read(secrets: &Arc<Secrets>, reference: &str) -> Result<SecretValue, Error> {
    secrets.reader(module(), &[reference])?.get(reference)
}

fn module() -> Subject {
    Subject::new(SubjectKind::System, "deploy")
}

fn ann() -> Subject {
    Subject::user("ann")
}

#[tokio::test]
async fn a_secret_is_stored_encrypted_read_by_reference_and_survives_a_restart() {
    let (dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    assert_eq!(read(&secrets, REF).unwrap().expose(), VALUE);
    drop(secrets);
    assert_eq!(read(&open(&database), REF).unwrap().expose(), VALUE);

    let key_file = dir.path().join("state-key/node.key");
    let key = fs::read(&key_file).unwrap();
    assert_eq!(key.len(), 32);
    assert_eq!(fs::metadata(&key_file).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(dir.path().join("state-key")).unwrap().permissions().mode() & 0o777, 0o700);
    // Neither the value nor the key is anywhere in the state folder: a copy of it gives up nothing.
    for entry in fs::read_dir(dir.path().join("state")).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        assert!(!contains(&bytes, VALUE), "{}", path.display());
        assert!(!contains(&bytes, &key), "{}", path.display());
    }
}

#[tokio::test]
async fn a_key_from_beside_the_database_is_moved_and_not_lost() {
    let (dir, database) = node();
    let (old, new) = (database.with_file_name("node.key"), dir.path().join("state-key/node.key"));
    open(&database).set(REF, VALUE, &ann()).unwrap();
    let key = fs::read(&new).unwrap();
    // As a Node from before left it, with no check value either.
    fs::rename(&new, &old).unwrap();
    Connection::open(&database).unwrap().execute_batch("DELETE FROM key_check").unwrap();

    assert_eq!(read(&open(&database), REF).unwrap().expose(), VALUE);
    assert!(!old.exists() && fs::read(&new).unwrap() == key);

    // Cut off between the copy and the removal.
    fs::write(&old, &key).unwrap();
    open(&database);
    assert!(!old.exists());

    // Two different keys: neither is touched.
    fs::write(&old, [7; 32]).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_unusable");
    assert_eq!((fs::read(&old).unwrap(), fs::read(&new).unwrap()), (vec![7; 32], key));
}

#[tokio::test]
async fn a_wrong_key_stops_the_node_even_before_the_first_secret() {
    let (dir, database) = node();
    let key = dir.path().join("state-key/node.key");
    open(&database);
    let good = fs::read(&key).unwrap();
    fs::write(&key, [7; 32]).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_wrong");
    fs::remove_file(&key).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_missing");

    // From before the check value: a key that opens nothing there is not taken as the database's.
    fs::write(&key, &good).unwrap();
    open(&database).set(REF, VALUE, &ann()).unwrap();
    Connection::open(&database).unwrap().execute_batch("DELETE FROM key_check").unwrap();
    fs::write(&key, [7; 32]).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_wrong");
    fs::write(&key, &good).unwrap();
    assert_eq!(read(&open(&database), REF).unwrap().expose(), VALUE);
}

#[tokio::test]
async fn a_change_that_fails_to_commit_is_not_recorded_as_done() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    // A deferred foreign key is only looked at by the commit.
    Connection::open(&database)
        .unwrap()
        .execute_batch(
            "CREATE TABLE nowhere (id INTEGER PRIMARY KEY);
             CREATE TABLE broken (id REFERENCES nowhere DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER no_set AFTER INSERT ON secret BEGIN INSERT INTO broken VALUES (1); END;
             CREATE TRIGGER no_delete AFTER DELETE ON secret BEGIN INSERT INTO broken VALUES (1); END;",
        )
        .unwrap();
    assert_eq!(secrets.set(REF, b"new", &ann()).unwrap_err().code, "node.store_failed");
    assert_eq!(secrets.delete(REF, &ann()).unwrap_err().code, "node.store_failed");
    let outcomes: Vec<Outcome> = records(&database).iter().skip(2).map(|r| r.outcome).collect();
    assert_eq!(outcomes, [Outcome::Requested, Outcome::Failed, Outcome::Requested, Outcome::Failed]);
}

#[tokio::test]
async fn repeats_of_one_refusal_do_not_hide_another_and_unknown_text_is_not_written() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set("secret://shop/prod/other", b"not yours", &ann()).unwrap();
    let reader = secrets.reader(module(), &[REF]).unwrap();
    for _ in 0..25 {
        reader.get(REF).unwrap_err();
    }
    reader.get("secret://shop/prod/other").unwrap_err();
    // Shaped like a name, but it is a value put where the name goes.
    reader.get("secret://shop/prod/hunter2").unwrap_err();
    reader.get("secret://shop/prod/hunter3").unwrap_err();

    let written = records(&database);
    let last: Vec<_> = written[written.len() - 3..].iter().map(|r| &r.payload).collect();
    assert_eq!(last[0]["resource"], "secret://shop/prod/other");
    assert_eq!((&last[1]["resource"], &last[2]["resource"]), (&Value::Null, &Value::Null));
    assert_ne!(last[1]["fingerprint"], last[2]["fingerprint"]);
    assert!(!fs::read_to_string(database.with_file_name("audit.jsonl")).unwrap().contains("hunter"));
}

#[tokio::test]
async fn a_new_value_is_a_new_version_with_its_own_nonce_and_who_set_it() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let first = secrets.set(REF, VALUE, &ann()).unwrap();
    let second = secrets.set(REF, VALUE, &Subject::agent("ops").on_behalf_of("ann")).unwrap();
    let third = secrets.set(REF, b"new", &ann()).unwrap();
    assert!(first < second && second < third);
    assert_eq!(read(&secrets, REF).unwrap().expose(), b"new");

    let db = Connection::open(&database).unwrap();
    let column = |name: &str, version: u64| -> String {
        let query = format!("SELECT hex({name}) FROM secret WHERE version = ?1");
        db.query_row(&query, [version as i64], |row| row.get(0)).unwrap()
    };
    assert_ne!(column("nonce", first), column("nonce", second));
    assert_ne!(column("ciphertext", first), column("ciphertext", second));
    // Says whether the value changed, and nothing about what it is.
    assert_eq!(column("fingerprint", first), column("fingerprint", second));
    assert_ne!(column("fingerprint", first), column("fingerprint", third));
    let by: String =
        db.query_row("SELECT created_by FROM secret WHERE version = ?1", [second as i64], |row| row.get(0)).unwrap();
    assert_eq!(serde_json::from_str::<Subject>(&by).unwrap(), Subject::agent("ops").on_behalf_of("ann"));
}

#[tokio::test]
async fn delete_removes_every_version_and_a_later_one_is_not_reused() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    let last = secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", b"kept", &ann()).unwrap();
    let ciphertext: Vec<u8> = Connection::open(&database)
        .unwrap()
        .query_row("SELECT ciphertext FROM secret WHERE version = ?1", [last as i64], |row| row.get(0))
        .unwrap();

    secrets.delete(REF, &ann()).unwrap();
    assert_eq!(read(&secrets, REF).unwrap_err().code, "node.secret_not_found");
    assert_eq!(secrets.delete(REF, &ann()).unwrap_err().code, "node.secret_not_found");
    assert_eq!(read(&secrets, "secret://shop/prod/other").unwrap().expose(), b"kept");
    // Gone from the file, not only from the table.
    assert!(!contains(&fs::read(&database).unwrap(), &ciphertext));
    assert!(secrets.set(REF, VALUE, &ann()).unwrap() > last);
}

#[tokio::test]
async fn a_tampered_row_is_refused() {
    let changes = [
        // a flipped byte
        "UPDATE secret SET ciphertext = CAST(x'00' || substr(ciphertext, 2) AS BLOB) WHERE hex(substr(ciphertext, 1, 1)) != '00';
         UPDATE secret SET ciphertext = CAST(x'01' || substr(ciphertext, 2) AS BLOB) WHERE changes() = 0",
        "UPDATE secret SET ciphertext = substr(ciphertext, 1, 4)",
        "UPDATE secret SET nonce = zeroblob(24)",
        "UPDATE secret SET nonce = x'00'",
        // moved to another name
        "UPDATE secret SET path = 'secret://shop/prod/admin'",
        // an old value put back as a newer version
        "UPDATE secret SET version = version + 1",
    ];
    for change in changes {
        let (_dir, database) = node();
        let secrets = open(&database);
        secrets.set(REF, VALUE, &ann()).unwrap();
        Connection::open(&database).unwrap().execute_batch(change).unwrap();
        let name = if change.contains("admin") { "secret://shop/prod/admin" } else { REF };
        assert_eq!(read(&secrets, name).unwrap_err().code, "node.secret_tampered", "{change}");
    }
}

#[tokio::test]
async fn a_value_never_shows_in_debug_output_or_errors() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let text = std::str::from_utf8(VALUE).unwrap();
    secrets.set(REF, VALUE, &ann()).unwrap();
    let mut seen = format!("{secrets:?} {:?}", read(&secrets, REF).unwrap());

    // A value handed in where the reference goes is not repeated back.
    for wrong in [text, "secret://shop/prod/Hunter2-correct-horse-battery", "secret://shop/prod"] {
        for error in [
            secrets.set(wrong, VALUE, &ann()).unwrap_err(),
            read(&secrets, wrong).unwrap_err(),
            secrets.delete(wrong, &ann()).unwrap_err(),
        ] {
            assert_eq!(error.code, "node.secret_ref");
            seen += &format!("{error} {error:?}");
        }
    }
    let reader = secrets.reader(module(), &[REF]).unwrap();
    seen += &format!("{reader:?}");
    for (asked, code) in [(text, "node.secret_ref"), ("secret://shop/prod/absent", "node.secret_not_granted")] {
        let error = reader.get(asked).unwrap_err();
        assert_eq!(error.code, code);
        seen += &format!("{error} {error:?}");
    }
    Connection::open(&database).unwrap().execute_batch("UPDATE secret SET nonce = zeroblob(24)").unwrap();
    let error = reader.get(REF).unwrap_err();
    seen += &format!("{error} {error:?}");

    let bytes = format!("{VALUE:?}");
    for leak in ["hunter2", "Hunter2", &bytes[1..bytes.len() - 1]] {
        assert!(!seen.contains(leak), "{seen}");
    }
}

#[tokio::test]
async fn a_missing_or_damaged_key_stops_the_node_instead_of_being_replaced() {
    let (dir, database) = node();
    let key = dir.path().join("state-key/node.key");
    open(&database).set(REF, VALUE, &ann()).unwrap();
    let good = fs::read(&key).unwrap();

    fs::remove_file(&key).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_missing");
    assert!(!key.exists());

    fs::write(&key, &good[..31]).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_unusable");

    fs::write(dir.path().join("elsewhere"), &good).unwrap();
    fs::remove_file(&key).unwrap();
    std::os::unix::fs::symlink(dir.path().join("elsewhere"), &key).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_unusable");

    // A copy or a restore left it open: closed again.
    fs::remove_file(&key).unwrap();
    fs::write(&key, &good).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    Secrets::open(&database, audit_log(&database)).unwrap();
    assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);

    // Another Node's key opens nothing.
    fs::write(&key, [7; 32]).unwrap();
    assert_eq!(Secrets::open(&database, audit_log(&database)).unwrap_err().code, "node.key_wrong");
}

#[tokio::test]
async fn a_key_half_written_at_a_crash_does_not_block_the_first_start() {
    let (dir, database) = node();
    let folder = dir.path().join("state-key");
    fs::create_dir(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(folder.join("node.key.new"), b"half").unwrap();
    Secrets::open(&database, audit_log(&database)).unwrap();
    assert_eq!(fs::read(folder.join("node.key")).unwrap().len(), 32);
    assert!(!folder.join("node.key.new").exists());
}

#[tokio::test]
async fn a_reader_reads_only_the_references_it_was_granted() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", b"not yours", &ann()).unwrap();

    let reader = secrets.reader(module(), &[REF, "secret://shop/prod/later"]).unwrap();
    assert_eq!(reader.get(REF).unwrap().expose(), VALUE);
    assert_eq!(reader.get("secret://shop/prod/later").unwrap_err().code, "node.secret_not_found");
    // The same answer whether it exists or not: a grant is not a way to look around.
    for other in ["secret://shop/prod/other", "secret://shop/prod/absent", "secret://shop/dev/db-password"] {
        assert_eq!(reader.get(other).unwrap_err().code, "node.secret_not_granted", "{other}");
    }
    assert_eq!(secrets.reader(module(), &[]).unwrap().get(REF).unwrap_err().code, "node.secret_not_granted");
    // Another project, another environment, a longer and a shorter name: none of them is the granted one.
    for near in [
        "secret://shops/prod/db-password",
        "secret://shop/staging/db-password",
        "secret://shop/prod/db-password-2",
        "secret://shop/prod/db",
    ] {
        secrets.set(near, b"not yours either", &ann()).unwrap();
        assert_eq!(reader.get(near).unwrap_err().code, "node.secret_not_granted", "{near}");
    }
    // A grant names whole secrets, never a pattern.
    assert_eq!(secrets.reader(module(), &["secret://shop/prod/*"]).unwrap_err().code, "node.secret_ref");
    assert!(!format!("{reader:?}").contains("hunter2"));
}

#[tokio::test]
async fn the_store_can_be_written_while_a_module_holds_its_reader() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let reader = secrets.reader(module(), &[REF]).unwrap();
    secrets.set(REF, VALUE, &ann()).unwrap();
    assert_eq!(reader.get(REF).unwrap().expose(), VALUE);
    secrets.set(REF, b"rotated", &ann()).unwrap();
    assert_eq!(reader.get(REF).unwrap().expose(), b"rotated");
    secrets.delete(REF, &ann()).unwrap();
    assert_eq!(reader.get(REF).unwrap_err().code, "node.secret_not_found");
}

/// A module that reads the reference it is asked about, and carelessly puts the value in its error.
struct Leaky(SecretReader);

impl Engine for Leaky {
    fn risk(&self, _: &str) -> Option<Risk> {
        Some(Risk::Read)
    }

    fn check(&self, _: &Operation) -> Result<(), Error> {
        Ok(())
    }

    async fn run(&self, operation: &Operation) -> Result<Value, Error> {
        let value = self.0.get(&operation.resource)?;
        Err(Error::new("module.failed").cause(String::from_utf8_lossy(value.expose())))
    }
}

#[tokio::test]
async fn neither_a_refused_read_nor_a_failing_module_puts_a_value_in_the_audit_log() {
    let (dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", VALUE, &ann()).unwrap();

    let path = dir.path().join("handler.jsonl");
    let log = AuditLog::open(&path, chrono::Utc::now).unwrap();
    let limits = Limits { time: Duration::from_secs(5), concurrent: 1, failures: 5, cooldown: Duration::ZERO };
    let engine = Leaky(secrets.reader(module(), &[REF]).unwrap());
    let grant = Grant { mode: Mode::Allow, rules: CommandRules::default() };
    let grants = Grants([("admin".to_string(), grant)].into());
    let handler = Handler::new("leaky", engine, grants, Policy::default(), limits, log);

    for (resource, code) in [(REF, "module.failed"), ("secret://shop/prod/other", "node.secret_not_granted")] {
        let subject = ann().with_roles(["admin"]);
        let operation = Operation::new(subject, "leaky.read", resource, Risk::Read);
        assert_eq!(handler.call(operation).await.unwrap_err().code, code);
    }
    let written = fs::read_to_string(path).unwrap();
    assert!(written.contains("module.failed") && written.contains("node.secret_not_granted"), "{written}");
    assert!(!written.contains("hunter2"), "{written}");
}

fn records(database: &Path) -> Vec<Record> {
    let mut records = porthmos_audit::read(&database.with_file_name("audit.jsonl"), 1000).unwrap().0;
    records.reverse();
    records
}

/// Action, outcome, who, reference and code of each entry.
fn audited(database: &Path) -> Vec<(String, Outcome, Value, Value, Value)> {
    records(database)
        .into_iter()
        .map(|r| {
            let field = |name: &str| r.payload[name].clone();
            (r.action.clone(), r.outcome, field("subject"), field("resource"), field("code"))
        })
        .collect()
}

#[tokio::test]
async fn every_read_set_and_delete_is_audited_without_the_value() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let text = std::str::from_utf8(VALUE).unwrap();
    let reader = secrets.reader(module(), &[REF]).unwrap();

    secrets.set(REF, VALUE, &ann()).unwrap();
    reader.get(REF).unwrap();
    reader.get("secret://shop/prod/other").unwrap_err();
    reader.get(text).unwrap_err();
    secrets.set(text, VALUE, &ann()).unwrap_err();
    secrets.delete(REF, &ann()).unwrap();
    secrets.delete(REF, &ann()).unwrap_err();
    reader.get(REF).unwrap_err();

    let (ann, module) = (Value::from(ann().label()), Value::from(module().label()));
    let entry = |action: &str, outcome, who: &Value, reference: Option<&str>, code: Option<&str>| {
        (action.to_string(), outcome, who.clone(), Value::from(reference), Value::from(code))
    };
    assert_eq!(
        audited(&database),
        [
            entry("node.secret_set", Outcome::Requested, &ann, Some(REF), None),
            entry("node.secret_set", Outcome::Ok, &ann, Some(REF), None),
            entry("node.secret_read", Outcome::Ok, &module, Some(REF), None),
            entry("node.secret_read", Outcome::Denied, &module, None, Some("node.secret_not_granted")),
            entry("node.secret_read", Outcome::Denied, &module, None, Some("node.secret_ref")),
            entry("node.secret_set", Outcome::Denied, &ann, None, Some("node.secret_ref")),
            entry("node.secret_delete", Outcome::Requested, &ann, Some(REF), None),
            entry("node.secret_delete", Outcome::Ok, &ann, Some(REF), None),
            entry("node.secret_delete", Outcome::Failed, &ann, Some(REF), Some("node.secret_not_found")),
            entry("node.secret_read", Outcome::Failed, &module, Some(REF), Some("node.secret_not_found")),
        ]
    );
    let written = fs::read_to_string(database.with_file_name("audit.jsonl")).unwrap();
    assert!(!written.contains("hunter2"), "{written}");
}

#[tokio::test]
async fn nothing_is_read_or_changed_that_cannot_be_audited() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    let reader = secrets.reader(module(), &[REF]).unwrap();
    let path = database.with_file_name("audit.jsonl");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();

    // More often than the hourly share: failed writes do not use it up.
    for _ in 0..25 {
        assert_eq!(reader.get(REF).unwrap_err().code, "audit.io");
    }
    assert_eq!(secrets.set(REF, b"new", &ann()).unwrap_err().code, "audit.io");
    assert_eq!(secrets.delete(REF, &ann()).unwrap_err().code, "audit.io");

    fs::remove_dir(&path).unwrap();
    assert_eq!(read(&secrets, REF).unwrap().expose(), VALUE);
}

#[tokio::test(start_paused = true)]
async fn a_flood_of_reads_is_counted_and_keeps_older_entries() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    let reader = secrets.reader(module(), &[REF]).unwrap();
    for _ in 0..100 {
        reader.get(REF).unwrap();
        reader.get("secret://shop/prod/guess").unwrap_err();
    }
    // The set twice, then ten allowed and ten refused reads.
    assert_eq!(records(&database).len(), 22);

    tokio::time::sleep(Duration::from_secs(60 * 60 + 1)).await;
    let counted: Vec<_> = records(&database)
        .into_iter()
        .skip(22)
        .map(|r| (r.action.clone(), r.outcome, r.payload["peer"].clone(), r.payload["suppressed"].clone()))
        .collect();
    assert_eq!(counted.len(), 2, "{counted:?}");
    let who = module().label();
    let print = records(&database)[3].payload["fingerprint"].as_str().unwrap().to_owned();
    for expected in [
        ("node.reads_suppressed".to_string(), Outcome::Ok, Value::from(format!("{who} {REF}")), Value::from(90)),
        (
            "node.refusals_suppressed".to_string(),
            Outcome::Denied,
            Value::from(format!("{who} {print}")),
            Value::from(90),
        ),
    ] {
        assert!(counted.contains(&expected), "{counted:?}");
    }
}

#[tokio::test]
async fn an_empty_value_is_refused() {
    let (_dir, database) = node();
    let secrets = open(&database);
    assert_eq!(secrets.set(REF, b"", &ann()).unwrap_err().code, "node.secret_empty");
    let record = records(&database).pop().unwrap();
    assert_eq!((record.outcome, &record.payload["code"]), (Outcome::Failed, &"node.secret_empty".into()));
}
