use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use porthmos_node::store::open;

const V1: &str = "CREATE TABLE app (name TEXT PRIMARY KEY);";
const V2: &str = "ALTER TABLE app ADD COLUMN port INTEGER NOT NULL DEFAULT 80;";

fn private_dir(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
    dir
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn version(db: &rusqlite::Connection) -> i64 {
    db.query_row("PRAGMA user_version", [], |row| row.get(0)).unwrap()
}

fn apps(db: &rusqlite::Connection) -> Vec<String> {
    let mut query = db.prepare("SELECT name FROM app ORDER BY name").unwrap();
    query.query_map([], |row| row.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
}

#[test]
fn data_survives_a_restart_and_an_upgrade_migrates_it() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.db");
    let db = open(&path, &[V1]).unwrap();
    db.execute("INSERT INTO app VALUES ('web')", []).unwrap();
    drop(db);
    assert_eq!(apps(&open(&path, &[V1]).unwrap()), ["web"]);

    let db = open(&path, &[V1, V2]).unwrap();
    assert_eq!(version(&db), 2);
    assert_eq!(db.query_row("SELECT port FROM app WHERE name = 'web'", [], |row| row.get::<_, i64>(0)), Ok(80));
}

#[test]
fn a_failed_upgrade_leaves_the_data_as_it_was() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.db");
    open(&path, &[V1]).unwrap().execute("INSERT INTO app VALUES ('web')", []).unwrap();
    let before = fs::read(&path).unwrap();

    // The second step succeeds and the third fails part way: neither may stay.
    let broken = "DELETE FROM app; INSERT INTO missing VALUES (1);";
    let error = open(&path, &[V1, V2, broken]).unwrap_err();
    assert_eq!(error.code, "node.store_failed");
    assert_eq!(fs::read(&path).unwrap(), before);
    let db = open(&path, &[V1]).unwrap();
    assert_eq!((version(&db), apps(&db)), (1, vec!["web".to_owned()]));
}

#[test]
fn rebuilding_a_table_keeps_the_rows_that_point_at_it() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.db");
    let v1 = "CREATE TABLE app (name TEXT PRIMARY KEY);
              CREATE TABLE port (app TEXT REFERENCES app(name) ON DELETE CASCADE);
              INSERT INTO app VALUES ('web'); INSERT INTO port VALUES ('web');";
    drop(open(&path, &[v1]).unwrap());
    let rebuild = "CREATE TABLE new (name TEXT PRIMARY KEY); INSERT INTO new SELECT name FROM app;
                   DROP TABLE app; ALTER TABLE new RENAME TO app;";
    let db = open(&path, &[v1, rebuild]).unwrap();
    assert_eq!(db.query_row("SELECT count(*) FROM port", [], |row| row.get::<_, i64>(0)), Ok(1));
    // Enforced again once the upgrade is over.
    assert!(db.execute("INSERT INTO port VALUES ('gone')", []).is_err());
    drop(db);

    // A step that leaves a row pointing nowhere is refused.
    assert!(open(&path, &[v1, rebuild, "DELETE FROM app;"]).is_err());
    assert_eq!(apps(&open(&path, &[v1, rebuild]).unwrap()), ["web"]);
}

#[test]
fn a_database_from_a_newer_node_is_refused_untouched() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.db");
    drop(open(&path, &[V1, V2]).unwrap());
    let before = fs::read(&path).unwrap();
    assert_eq!(open(&path, &[V1]).unwrap_err().code, "node.store_too_new");
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn the_database_is_closed_to_everyone_else() {
    let dir = private_dir(0o700);
    let path = dir.path().join("node.db");
    drop(open(&path, &[V1]).unwrap());
    assert_eq!(mode(&path), 0o600);
    // A file left open, by a copy or a restore, is closed again.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    drop(open(&path, &[V1]).unwrap());
    assert_eq!(mode(&path), 0o600);

    for open_to_others in [0o750, 0o701, 0o720] {
        let dir = private_dir(open_to_others);
        let path = dir.path().join("node.db");
        assert_eq!(open(&path, &[V1]).unwrap_err().code, "node.store_exposed", "{open_to_others:o}");
        assert!(!path.exists());
    }
}
