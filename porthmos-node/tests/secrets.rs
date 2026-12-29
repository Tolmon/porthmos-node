use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use porthmos_audit::AuditLog;
use porthmos_error::Error;
use porthmos_node::{
    handler::{Engine, Handler, Limits},
    secrets::{SecretReader, SecretValue, Secrets},
};
use porthmos_ops::{CommandRules, Grant, Grants, Mode, Operation, Policy, Risk, Subject};
use rusqlite::Connection;
use serde_json::Value;

const REF: &str = "secret://shop/prod/db-password";
const VALUE: &[u8] = b"hunter2-correct-horse-battery";

fn node() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let database = dir.path().join("node.db");
    (dir, database)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

fn open(database: &Path) -> Arc<Secrets> {
    Arc::new(Secrets::open(database).unwrap())
}

fn read(secrets: &Arc<Secrets>, reference: &str, version: Option<u64>) -> Result<SecretValue, Error> {
    secrets.reader(&[reference])?.get(reference, version)
}

fn ann() -> Subject {
    Subject::user("ann")
}

#[test]
fn a_secret_is_stored_encrypted_read_by_reference_and_survives_a_restart() {
    let (dir, database) = node();
    let secrets = open(&database);
    let version = secrets.set(REF, VALUE, &ann()).unwrap();
    assert_eq!(read(&secrets, REF, None).unwrap().expose(), VALUE);
    drop(secrets);
    assert_eq!(read(&open(&database), REF, Some(version)).unwrap().expose(), VALUE);

    let key = fs::read(dir.path().join("node.key")).unwrap();
    assert_eq!(key.len(), 32);
    assert_eq!(fs::metadata(dir.path().join("node.key")).unwrap().permissions().mode() & 0o777, 0o600);
    // Neither the value nor the key is in anything but the key file: a copy of the database gives up nothing.
    for entry in fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        let bytes = fs::read(&path).unwrap();
        assert!(!contains(&bytes, VALUE), "{}", path.display());
        assert_eq!(contains(&bytes, &key), path.ends_with("node.key"), "{}", path.display());
    }
}

#[test]
fn a_new_value_is_a_new_version_with_its_own_nonce_and_who_set_it() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let first = secrets.set(REF, VALUE, &ann()).unwrap();
    let second = secrets.set(REF, VALUE, &Subject::agent("ops").on_behalf_of("ann")).unwrap();
    let third = secrets.set(REF, b"new", &ann()).unwrap();
    assert!(first < second && second < third);
    assert_eq!(read(&secrets, REF, None).unwrap().expose(), b"new");
    assert_eq!(read(&secrets, REF, Some(first)).unwrap().expose(), VALUE);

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

#[test]
fn delete_removes_every_version_and_a_later_one_is_not_reused() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    let last = secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", b"kept", &ann()).unwrap();
    let ciphertext: Vec<u8> = Connection::open(&database)
        .unwrap()
        .query_row("SELECT ciphertext FROM secret WHERE version = ?1", [last as i64], |row| row.get(0))
        .unwrap();

    secrets.delete(REF).unwrap();
    assert_eq!(read(&secrets, REF, None).unwrap_err().code, "node.secret_not_found");
    assert_eq!(read(&secrets, REF, Some(last)).unwrap_err().code, "node.secret_not_found");
    assert_eq!(secrets.delete(REF).unwrap_err().code, "node.secret_not_found");
    assert_eq!(read(&secrets, "secret://shop/prod/other", None).unwrap().expose(), b"kept");
    // Gone from the file, not only from the table.
    assert!(!contains(&fs::read(&database).unwrap(), &ciphertext));
    assert!(secrets.set(REF, VALUE, &ann()).unwrap() > last);
}

#[test]
fn a_tampered_row_is_refused() {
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
        assert_eq!(read(&secrets, name, None).unwrap_err().code, "node.secret_tampered", "{change}");
    }
}

#[test]
fn a_value_never_shows_in_debug_output_or_errors() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let text = std::str::from_utf8(VALUE).unwrap();
    secrets.set(REF, VALUE, &ann()).unwrap();
    let mut seen = format!("{secrets:?} {:?}", read(&secrets, REF, None).unwrap());

    // A value handed in where the reference goes is not repeated back.
    for wrong in [text, "secret://shop/prod/Hunter2-correct-horse-battery", "secret://shop/prod"] {
        for error in [
            secrets.set(wrong, VALUE, &ann()).unwrap_err(),
            read(&secrets, wrong, None).unwrap_err(),
            secrets.delete(wrong).unwrap_err(),
        ] {
            assert_eq!(error.code, "node.secret_ref");
            seen += &format!("{error} {error:?}");
        }
    }
    let reader = secrets.reader(&[REF]).unwrap();
    seen += &format!("{reader:?}");
    for (asked, version, code) in [
        (text, None, "node.secret_ref"),
        ("secret://shop/prod/absent", None, "node.secret_not_granted"),
        (REF, Some(u64::MAX), "node.secret_not_found"),
    ] {
        let error = reader.get(asked, version).unwrap_err();
        assert_eq!(error.code, code);
        seen += &format!("{error} {error:?}");
    }
    Connection::open(&database).unwrap().execute_batch("UPDATE secret SET nonce = zeroblob(24)").unwrap();
    let error = reader.get(REF, None).unwrap_err();
    seen += &format!("{error} {error:?}");

    let bytes = format!("{VALUE:?}");
    for leak in ["hunter2", "Hunter2", &bytes[1..bytes.len() - 1]] {
        assert!(!seen.contains(leak), "{seen}");
    }
}

#[test]
fn a_missing_or_damaged_key_stops_the_node_instead_of_being_replaced() {
    let (dir, database) = node();
    let key = dir.path().join("node.key");
    open(&database).set(REF, VALUE, &ann()).unwrap();
    let good = fs::read(&key).unwrap();

    fs::remove_file(&key).unwrap();
    assert_eq!(Secrets::open(&database).unwrap_err().code, "node.key_missing");
    assert!(!key.exists());

    fs::write(&key, &good[..31]).unwrap();
    assert_eq!(Secrets::open(&database).unwrap_err().code, "node.key_unusable");

    fs::write(dir.path().join("elsewhere"), &good).unwrap();
    fs::remove_file(&key).unwrap();
    std::os::unix::fs::symlink(dir.path().join("elsewhere"), &key).unwrap();
    assert_eq!(Secrets::open(&database).unwrap_err().code, "node.key_unusable");

    // A copy or a restore left it open: closed again.
    fs::remove_file(&key).unwrap();
    fs::write(&key, &good).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    Secrets::open(&database).unwrap();
    assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);

    // Another Node's key opens nothing.
    fs::write(&key, [7; 32]).unwrap();
    assert_eq!(read(&open(&database), REF, None).unwrap_err().code, "node.secret_tampered");
}

#[test]
fn a_key_half_written_at_a_crash_does_not_block_the_first_start() {
    let (dir, database) = node();
    fs::write(dir.path().join("node.key.new"), b"half").unwrap();
    Secrets::open(&database).unwrap();
    assert_eq!(fs::read(dir.path().join("node.key")).unwrap().len(), 32);
    assert!(!Path::new(&dir.path().join("node.key.new")).exists());
}

#[test]
fn a_reader_reads_only_the_references_it_was_granted() {
    let (_dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", b"not yours", &ann()).unwrap();

    let reader = secrets.reader(&[REF, "secret://shop/prod/later"]).unwrap();
    assert_eq!(reader.get(REF, None).unwrap().expose(), VALUE);
    assert_eq!(reader.get("secret://shop/prod/later", None).unwrap_err().code, "node.secret_not_found");
    // The same answer whether it exists or not: a grant is not a way to look around.
    for other in ["secret://shop/prod/other", "secret://shop/prod/absent", "secret://shop/dev/db-password"] {
        assert_eq!(reader.get(other, None).unwrap_err().code, "node.secret_not_granted", "{other}");
    }
    assert_eq!(secrets.reader(&[]).unwrap().get(REF, None).unwrap_err().code, "node.secret_not_granted");
    // Another project, another environment, a longer and a shorter name: none of them is the granted one.
    for near in [
        "secret://shops/prod/db-password",
        "secret://shop/staging/db-password",
        "secret://shop/prod/db-password-2",
        "secret://shop/prod/db",
    ] {
        secrets.set(near, b"not yours either", &ann()).unwrap();
        assert_eq!(reader.get(near, None).unwrap_err().code, "node.secret_not_granted", "{near}");
    }
    // A version of the granted secret is not a way to another one's: versions are numbered across all secrets.
    let other = secrets.set("secret://shop/prod/other", b"not yours", &ann()).unwrap();
    assert_eq!(reader.get(REF, Some(other)).unwrap_err().code, "node.secret_not_found");
    // A grant names whole secrets, never a pattern.
    assert_eq!(secrets.reader(&["secret://shop/prod/*"]).unwrap_err().code, "node.secret_ref");
    assert!(!format!("{reader:?}").contains("hunter2"));
}

#[test]
fn the_store_can_be_written_while_a_module_holds_its_reader() {
    let (_dir, database) = node();
    let secrets = open(&database);
    let reader = secrets.reader(&[REF]).unwrap();
    secrets.set(REF, VALUE, &ann()).unwrap();
    assert_eq!(reader.get(REF, None).unwrap().expose(), VALUE);
    secrets.set(REF, b"rotated", &ann()).unwrap();
    assert_eq!(reader.get(REF, None).unwrap().expose(), b"rotated");
    secrets.delete(REF).unwrap();
    assert_eq!(reader.get(REF, None).unwrap_err().code, "node.secret_not_found");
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
        let value = self.0.get(&operation.resource, None)?;
        Err(Error::new("module.failed").cause(String::from_utf8_lossy(value.expose())))
    }
}

#[tokio::test]
async fn neither_a_refused_read_nor_a_failing_module_puts_a_value_in_the_audit_log() {
    let (dir, database) = node();
    let secrets = open(&database);
    secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", VALUE, &ann()).unwrap();

    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path, chrono::Utc::now).unwrap();
    let limits = Limits { time: Duration::from_secs(5), concurrent: 1, failures: 5, cooldown: Duration::ZERO };
    let engine = Leaky(secrets.reader(&[REF]).unwrap());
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
