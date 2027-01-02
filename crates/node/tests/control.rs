//! The control plane's store: what is recorded survives a restart and shows in the status report.

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// One run of the binary, so every call is also a restart.
fn control(database: &Path, words: &[&str], stdin: &str) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_porthmos-node"));
    command.arg("control").arg(database).args(words).env("SUDO_USER", "alice");
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // A command that reads nothing may have ended already.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

fn done(database: &Path, words: &[&str], stdin: &str) -> Value {
    let out = control(database, words, stdin);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

fn refused(database: &Path, words: &[&str], stdin: &str, code: &str) {
    let out = control(database, words, stdin);
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && why.starts_with(code), "{words:?}: {why}");
}

#[test]
fn changes_survive_a_restart_and_show_in_the_status_report() {
    let dir = private_dir();
    let database = dir.path().join("node.db");
    drop(porthmos_node::store::open(&database, porthmos_node::store::MIGRATIONS).unwrap());
    let status = || done(&database, &["status"], "");
    assert_eq!(status(), json!({ "revision": 0, "servers": {}, "desired": {} }));

    assert_eq!(done(&database, &["set", "server", "web-1"], r#"{"address":"10.0.0.2"}"#)["revision"], 1);
    assert_eq!(done(&database, &["set", "desired", "shop/prod/web"], r#"{"replicas": 2}"#)["revision"], 2);
    // The same again, however it is written, is no change.
    assert_eq!(done(&database, &["set", "desired", "shop/prod/web"], "{ \"replicas\":2 }\n")["revision"], 2);
    let server = json!({ "revision": 1, "body": { "address": "10.0.0.2" } });
    let app = json!({ "revision": 2, "body": { "replicas": 2 } });
    assert_eq!(status(), json!({ "revision": 2, "servers": { "web-1": server }, "desired": { "shop/prod/web": app } }));

    assert_eq!(done(&database, &["remove", "desired", "shop/prod/web"], "")["revision"], 3);
    assert_eq!(status(), json!({ "revision": 3, "servers": { "web-1": server }, "desired": {} }));

    // One log entry for each revision, and an audit entry naming who.
    let db = rusqlite::Connection::open(&database).unwrap();
    let logged: i64 = db.query_row("SELECT count(*) FROM change", [], |row| row.get(0)).unwrap();
    assert_eq!(logged, 3);
    let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
    // The set that changed nothing is there too.
    assert_eq!(audit.lines().count(), 4);
    assert!(audit.contains("user:alice") && audit.contains("node.control_remove"), "{audit}");
}

#[test]
fn what_cannot_be_recorded_or_audited_changes_nothing() {
    let dir = private_dir();
    let database = dir.path().join("node.db");
    refused(&database, &["status"], "", "node.control_no_database");
    assert!(!database.exists());
    drop(porthmos_node::store::open(&database, porthmos_node::store::MIGRATIONS).unwrap());

    let big = format!(r#"{{"a":"{}"}}"#, "x".repeat(porthmos_node::control::MAX_BODY_BYTES));
    for body in ["", "[1]", "3", "{", &big] {
        refused(&database, &["set", "desired", "a"], body, "node.control_invalid");
    }
    for name in ["", "a\nb", &"a".repeat(129)] {
        refused(&database, &["set", "desired", name], "{}", "node.control_invalid");
    }
    refused(&database, &["set", "secret", "a"], "{}", "node.control_invalid");
    refused(&database, &["remove", "server", "gone"], "", "node.control_not_found");

    // The audit log cannot be written.
    fs::create_dir(dir.path().join("audit.jsonl.lock")).unwrap();
    assert!(!control(&database, &["set", "desired", "a"], "{}").status.success());
    assert_eq!(done(&database, &["status"], "")["revision"], 0);
}

#[test]
fn the_change_log_keeps_only_the_newest_entries() {
    let dir = private_dir();
    let database = dir.path().join("node.db");
    drop(porthmos_node::store::open(&database, porthmos_node::store::MIGRATIONS).unwrap());
    // Older entries written straight in, not through a thousand audited changes.
    let db = rusqlite::Connection::open(&database).unwrap();
    db.execute_batch(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
         INSERT INTO change (at, changed_by, kind, name) SELECT 0, '', 'server', 'old' FROM n",
    )
    .unwrap();
    assert_eq!(done(&database, &["set", "server", "web"], "{}")["revision"], 1001);
    let kept = "SELECT count(*), min(revision) FROM change";
    let kept: (i64, i64) = db.query_row(kept, [], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
    assert_eq!(kept, (1000, 2));
}
