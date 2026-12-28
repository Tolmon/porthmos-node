use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use porthmos_node::secrets::Secrets;
use porthmos_ops::Subject;
use rusqlite::Connection;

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

fn ann() -> Subject {
    Subject::user("ann")
}

#[test]
fn a_secret_is_stored_encrypted_read_by_reference_and_survives_a_restart() {
    let (dir, database) = node();
    let mut secrets = Secrets::open(&database).unwrap();
    let version = secrets.set(REF, VALUE, &ann()).unwrap();
    assert_eq!(secrets.get(REF, None).unwrap().expose(), VALUE);
    drop(secrets);
    assert_eq!(Secrets::open(&database).unwrap().get(REF, Some(version)).unwrap().expose(), VALUE);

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
    let mut secrets = Secrets::open(&database).unwrap();
    let first = secrets.set(REF, VALUE, &ann()).unwrap();
    let second = secrets.set(REF, VALUE, &Subject::agent("ops").on_behalf_of("ann")).unwrap();
    let third = secrets.set(REF, b"new", &ann()).unwrap();
    assert!(first < second && second < third);
    assert_eq!(secrets.get(REF, None).unwrap().expose(), b"new");
    assert_eq!(secrets.get(REF, Some(first)).unwrap().expose(), VALUE);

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
    let mut secrets = Secrets::open(&database).unwrap();
    secrets.set(REF, VALUE, &ann()).unwrap();
    let last = secrets.set(REF, VALUE, &ann()).unwrap();
    secrets.set("secret://shop/prod/other", b"kept", &ann()).unwrap();
    let ciphertext: Vec<u8> = Connection::open(&database)
        .unwrap()
        .query_row("SELECT ciphertext FROM secret WHERE version = ?1", [last as i64], |row| row.get(0))
        .unwrap();

    secrets.delete(REF).unwrap();
    assert_eq!(secrets.get(REF, None).unwrap_err().code, "node.secret_not_found");
    assert_eq!(secrets.get(REF, Some(last)).unwrap_err().code, "node.secret_not_found");
    assert_eq!(secrets.delete(REF).unwrap_err().code, "node.secret_not_found");
    assert_eq!(secrets.get("secret://shop/prod/other", None).unwrap().expose(), b"kept");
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
        let mut secrets = Secrets::open(&database).unwrap();
        secrets.set(REF, VALUE, &ann()).unwrap();
        Connection::open(&database).unwrap().execute_batch(change).unwrap();
        let name = if change.contains("admin") { "secret://shop/prod/admin" } else { REF };
        assert_eq!(secrets.get(name, None).unwrap_err().code, "node.secret_tampered", "{change}");
    }
}

#[test]
fn a_value_never_shows_in_debug_output_or_errors() {
    let (_dir, database) = node();
    let mut secrets = Secrets::open(&database).unwrap();
    let text = std::str::from_utf8(VALUE).unwrap();
    secrets.set(REF, VALUE, &ann()).unwrap();
    let mut seen = format!("{secrets:?} {:?}", secrets.get(REF, None).unwrap());

    // A value handed in where the reference goes is not repeated back.
    for wrong in [text, "secret://shop/prod/Hunter2-correct-horse-battery", "secret://shop/prod"] {
        for error in [
            secrets.set(wrong, VALUE, &ann()).unwrap_err(),
            secrets.get(wrong, None).unwrap_err(),
            secrets.delete(wrong).unwrap_err(),
        ] {
            assert_eq!(error.code, "node.secret_ref");
            seen += &format!("{error} {error:?}");
        }
    }
    Connection::open(&database).unwrap().execute_batch("UPDATE secret SET nonce = zeroblob(24)").unwrap();
    let error = secrets.get(REF, None).unwrap_err();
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
    Secrets::open(&database).unwrap().set(REF, VALUE, &ann()).unwrap();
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
    assert_eq!(Secrets::open(&database).unwrap().get(REF, None).unwrap_err().code, "node.secret_tampered");
}

#[test]
fn a_key_half_written_at_a_crash_does_not_block_the_first_start() {
    let (dir, database) = node();
    fs::write(dir.path().join("node.key.new"), b"half").unwrap();
    Secrets::open(&database).unwrap();
    assert_eq!(fs::read(dir.path().join("node.key")).unwrap().len(), 32);
    assert!(!Path::new(&dir.path().join("node.key.new")).exists());
}
