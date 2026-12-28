//! The Node's data: one SQLite file, closed to every other user, upgraded by numbered migrations.

use std::{
    fs, io,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use nix::unistd::Uid;
use porthmos_error::Error;
use rusqlite::{Connection, TransactionBehavior};

/// The schema, one step per version. A module adds its tables by appending a step; a released step never changes.
pub const MIGRATIONS: &[&str] = &[
    // Secrets (see `secrets`). AUTOINCREMENT: a version is never handed out twice, even after a delete.
    "CREATE TABLE secret (
        version INTEGER PRIMARY KEY AUTOINCREMENT,
        path TEXT NOT NULL,
        ciphertext BLOB NOT NULL,
        nonce BLOB NOT NULL,
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        fingerprint BLOB NOT NULL
    );
    CREATE INDEX secret_path ON secret (path, version);",
];

/// Opens the database at `path`, creating it if needed, and brings it to `migrations.len()`.
/// An upgrade happens whole or not at all. The directory must be ours and closed to everyone else.
pub fn open(path: &Path, migrations: &[&str]) -> Result<Connection, Error> {
    let Some(parent) = path.parent() else { return Err(Error::new("node.store_exposed")) };
    let directory = fs::symlink_metadata(parent).map_err(failed)?;
    if !directory.is_dir() || directory.uid() != Uid::effective().as_raw() || directory.mode() & 0o077 != 0 {
        return Err(Error::new("node.store_exposed").cause("the database directory must be ours and closed to others"));
    }
    // Made here so it never exists with a wider mode. SQLite gives its journal the same one.
    create_private(path).map_err(failed)?;

    let mut db = Connection::open(path).map_err(failed)?;
    // Off while migrating: with it on, rebuilding a table deletes the rows that point at it.
    db.pragma_update(None, "foreign_keys", false).map_err(failed)?;
    migrate(&mut db, migrations)?;
    db.pragma_update(None, "foreign_keys", true).map_err(failed)?;
    Ok(db)
}

fn create_private(path: &Path) -> io::Result<()> {
    let file = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

/// shortcut: no copy is kept from before an upgrade; take one here once a release can ship a wrong step.
fn migrate(db: &mut Connection, migrations: &[&str]) -> Result<(), Error> {
    let upgrade = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)?;
    let version: u32 = upgrade.query_row("PRAGMA user_version", [], |row| row.get(0)).map_err(failed)?;
    let (version, latest) = (version as usize, migrations.len());
    if version > latest {
        return Err(Error::new("node.store_too_new").cause(format!("schema {version}, we know {latest}")));
    }
    if version == latest {
        return Ok(());
    }
    for step in &migrations[version..] {
        upgrade.execute_batch(step).map_err(failed)?;
    }
    if upgrade.prepare("PRAGMA foreign_key_check").and_then(|mut broken| broken.exists([])).map_err(failed)? {
        return Err(Error::new("node.store_failed").cause("an upgrade left a row pointing nowhere"));
    }
    upgrade.pragma_update(None, "user_version", latest as u32).map_err(failed)?;
    upgrade.commit().map_err(failed)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}
