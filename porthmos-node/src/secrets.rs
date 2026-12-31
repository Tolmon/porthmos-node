//! The Node's secrets: rows in its database, each sealed with XChaCha20-Poly1305 under the Node's own key.
//!
//! The key is a file readable by the Node's user only, in a folder of its own beside the database's: `<folder>-key`.
//! That protects a copy of the database or of its folder, not a stolen host or a backup of everything.
//! No value goes into a log line, an error or `Debug` output.
//!
//! Every read, set and delete is audited, allowed or not: who, which reference and the outcome. Nothing is read
//! or changed that cannot be recorded. Repeated reads and refusals are counted instead (see `refusals`).

use std::{
    fmt, fs, io,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, KeyInit, Mac};
use nix::unistd::Uid;
use porthmos_api::secret::{Listed, MAX_LISTED, Message};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_manifest::SecretRef;
use porthmos_ops::Subject;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{handler, refusals::Refusals, store};

const READ: &str = "node.secret_read";
pub(crate) const SET: &str = "node.secret_set";
pub(crate) const DELETE: &str = "node.secret_delete";

/// The versions kept of one secret; only the newest can be read, so older ones only take room.
pub const MAX_VERSIONS: u32 = 10;

/// A decrypted value, wiped when dropped. It has no `Display`, and `Debug` shows nothing of it.
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretValue(..)")
    }
}

/// The secret store. Secrets are named `secret://<project>/<environment>/<name>`, as in the manifest.
pub struct Secrets {
    /// The Node's one connection; see `database`.
    db: Arc<Mutex<Connection>>,
    cipher: XChaCha20Poly1305,
    /// Keys the fingerprint: a plain hash of a weak password could be guessed back.
    fingerprints: Zeroizing<[u8; 32]>,
    log: AuditLog,
    /// The same log, for allowed reads and for refusals, which are written only so often. Apart, so that
    /// refused probes cannot use up the places that tell allowed reads apart.
    reads: Refusals,
    refused: Refusals,
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secrets")
    }
}

impl Secrets {
    /// Opens the database at `database` and its key, which is made at the first start: `node.key` in the folder
    /// named as the database's with `-key` added. A key that did not seal this database is refused.
    /// Reading a secret must happen inside a Tokio runtime, as must a refused change.
    pub fn open(database: &Path, log: AuditLog) -> Result<Self, Error> {
        let db = store::open(database, store::MIGRATIONS)?;
        // A deleted secret is overwritten in the file, not only unlinked.
        db.pragma_update(None, "secure_delete", true).map_err(failed)?;
        let in_use: bool =
            db.query_row("SELECT EXISTS (SELECT 1 FROM secret)", [], |row| row.get(0)).map_err(failed)?;
        let checked: Option<Vec<u8>> =
            db.query_row("SELECT value FROM key_check", [], |row| row.get(0)).optional().map_err(failed)?;
        let path = key_path(database)?;
        move_key(&database.with_file_name("node.key"), &path)?;
        let key = node_key(&path, in_use || checked.is_some())?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| unusable("wrong length"))?;
        let fingerprints = Zeroizing::new(hmac(&*key, &[b"porthmos-node secret fingerprint v1"]));
        let check = hmac(&*key, &[b"porthmos-node key check v1"]);
        let wrong = || Error::new("node.key_wrong").cause("node.key is not the key of this database");
        match checked {
            Some(stored) if stored != check => return Err(wrong()),
            Some(_) => {}
            // From before the check value: the key has to open something that is already there.
            None if in_use && !opens_any(&db, &cipher)? => return Err(wrong()),
            None => {
                db.execute("INSERT INTO key_check (value) VALUES (?1)", [check]).map_err(failed)?;
            }
        }
        let (reads, refused) = (Refusals::new(log.clone()), Refusals::new(log.clone()));
        Ok(Self { db: Arc::new(Mutex::new(db)), cipher, fingerprints, log, reads, refused })
    }

    /// The Node's database, for the other modules to share.
    pub fn database(&self) -> Arc<Mutex<Connection>> {
        self.db.clone()
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().expect("no holder of the lock panics")
    }

    /// Stores `value` as a new version of the secret and returns that version. Versions are never reused,
    /// so a changed number always means a changed secret. The newest `MAX_VERSIONS` stay until the secret is deleted.
    pub fn set(&self, reference: &str, value: &[u8], by: &Subject) -> Result<u64, Error> {
        self.insert(reference, value, by).inspect_err(|error| self.audit_failure(by, SET, reference, error))
    }

    fn insert(&self, reference: &str, value: &[u8], by: &Subject) -> Result<u64, Error> {
        let mut db = self.lock();
        let change = db.transaction().map_err(failed)?;
        let version = self.set_in(&change, reference, value, by)?;
        change.commit().map_err(failed)?;
        self.audit_done(by, SET, reference, None, Some(version));
        Ok(version)
    }

    /// `set` as part of the caller's transaction on `database`. After its commit, call `audit_done`.
    pub(crate) fn set_in(
        &self, change: &Transaction, reference: &str, value: &[u8], by: &Subject,
    ) -> Result<u64, Error> {
        check(reference)?;
        if value.is_empty() {
            return Err(Error::new("node.secret_empty").cause("a secret value cannot be empty"));
        }
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(failed)?;
        let fingerprint = hmac(&*self.fingerprints, &[reference.as_bytes(), b"\0", value]);
        let created_by = serde_json::to_string(by).map_err(failed)?;

        change
            .execute(
                "INSERT INTO secret (path, ciphertext, nonce, created_by, created_at, fingerprint)
                 VALUES (?1, x'', ?2, ?3, unixepoch(), ?4)",
                params![reference, nonce, created_by, &fingerprint[..8]],
            )
            .map_err(failed)?;
        // The version is part of what is sealed, and the database hands it out.
        let version = change.last_insert_rowid();
        let sealed = self
            .cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: value, aad: &bound_to(reference, version) })
            .map_err(|_| Error::new("node.store_failed").cause("the value could not be encrypted"))?;
        change
            .execute("UPDATE secret SET ciphertext = ?1 WHERE version = ?2", params![sealed, version])
            .map_err(failed)?;
        change
            .execute(
                "DELETE FROM secret WHERE path = ?1 AND version NOT IN
                 (SELECT version FROM secret WHERE path = ?1 ORDER BY version DESC LIMIT ?2)",
                params![reference, MAX_VERSIONS],
            )
            .map_err(failed)?;
        self.audit(by, SET, reference, Outcome::Requested)?;
        Ok(version as u64)
    }

    /// What a module's engine gets instead of the store: it reads the secrets listed here and no others, and
    /// writes nothing. It is the only way to read a value. `who` is named in the audit log.
    /// An entry is a whole reference, never a pattern, and
    /// covers the newest value only: a rotated-away one is not readable.
    ///
    /// shortcut: this limits an engine that is handed only the reader; other code in this process can open the
    /// store. A module's own process is kept from the key by `sandbox`; `notify` and `repo` alone are sent what they may read.
    pub fn reader(self: &Arc<Self>, who: Subject, granted: &[&str]) -> Result<SecretReader, Error> {
        granted.iter().try_for_each(|reference| check(reference))?;
        let granted = granted.iter().map(|&reference| reference.to_owned()).collect();
        Ok(SecretReader { secrets: self.clone(), who, granted })
    }

    /// The newest value.
    fn get(&self, reference: &str) -> Result<SecretValue, Error> {
        let (version, nonce, sealed): (i64, Vec<u8>, Vec<u8>) = self
            .lock()
            .query_row(
                "SELECT version, nonce, ciphertext FROM secret
                 WHERE path = ?1 ORDER BY version DESC LIMIT 1",
                params![reference],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(failed)?
            .ok_or_else(not_found)?;
        let tampered = || Error::new("node.secret_tampered").cause("the stored value does not match its name and key");
        let nonce = XNonce::try_from(nonce.as_slice()).map_err(|_| tampered())?;
        self.cipher
            .decrypt(&nonce, Payload { msg: &sealed, aad: &bound_to(reference, version) })
            .map(|value| SecretValue(Zeroizing::new(value)))
            .map_err(|_| tampered())
    }

    /// The `secret_list` of the names after `after`, with each one's newest version; no value is read.
    /// Not audited, as no other read of names is.
    pub(crate) fn list(&self, after: Option<&str>) -> Result<Message, Error> {
        let db = self.lock();
        let query = "SELECT path, MAX(version) FROM secret WHERE path > ?1 GROUP BY path ORDER BY path LIMIT ?2";
        let mut statement = db.prepare(query).map_err(failed)?;
        let rows = statement
            .query_map(params![after.unwrap_or_default(), MAX_LISTED as i64 + 1], |row| {
                Ok(Listed { reference: row.get(0)?, version: row.get::<_, i64>(1)? as u64 })
            })
            .map_err(failed)?;
        let mut secrets = rows.collect::<Result<Vec<_>, _>>().map_err(failed)?;
        let more = secrets.len() > MAX_LISTED;
        secrets.truncate(MAX_LISTED);
        let next = secrets.last().filter(|_| more).map(|last| last.reference.clone());
        Ok(Message::SecretList { secrets, next })
    }

    /// Removes every version of the secret.
    pub fn delete(&self, reference: &str, by: &Subject) -> Result<(), Error> {
        self.remove(reference, by).inspect_err(|error| self.audit_failure(by, DELETE, reference, error))
    }

    fn remove(&self, reference: &str, by: &Subject) -> Result<(), Error> {
        let mut db = self.lock();
        let change = db.transaction().map_err(failed)?;
        self.delete_in(&change, reference, by)?;
        change.commit().map_err(failed)?;
        self.audit_done(by, DELETE, reference, None, None);
        Ok(())
    }

    /// `delete` as part of the caller's transaction; see `set_in`.
    pub(crate) fn delete_in(&self, change: &Transaction, reference: &str, by: &Subject) -> Result<(), Error> {
        check(reference)?;
        if change.execute("DELETE FROM secret WHERE path = ?1", [reference]).map_err(failed)? == 0 {
            return Err(not_found());
        }
        self.audit(by, DELETE, reference, Outcome::Requested)
    }

    /// A change is written in full twice: as asked for before it is committed, so that nothing changes that
    /// cannot be recorded, and as done only once it is.
    /// The socket bounds how many changes one account makes; see `roles::MAX_WRITES`.
    fn audit(&self, by: &Subject, action: &str, reference: &str, outcome: Outcome) -> Result<(), Error> {
        handler::append(&self.log, by, action, outcome, entry(by, reference, None))
    }

    /// The change stands, and its `requested` entry is there, whether or not this can be written.
    /// `operation_id` is the socket's, `version` the one a set made.
    pub(crate) fn audit_done(
        &self, by: &Subject, action: &str, reference: &str, operation_id: Option<&str>, version: Option<u64>,
    ) {
        let mut payload = entry(by, reference, None);
        payload["operation_id"] = operation_id.into();
        payload["version"] = version.into();
        if let Err(unwritten) = handler::append(&self.log, by, action, Outcome::Ok, payload) {
            tracing::error!("audit of a finished secret change failed: {}", unwritten.code);
        }
    }

    fn stored(&self, reference: &str) -> bool {
        let query = "SELECT EXISTS (SELECT 1 FROM secret WHERE path = ?1)";
        self.lock().query_row(query, [reference], |row| row.get(0)).unwrap_or(false)
    }

    /// The failure stands whether or not it could be written down.
    fn audit_failure(&self, who: &Subject, action: &str, reference: &str, error: &Error) {
        let outcome = match error.code.as_ref() {
            "node.secret_ref" | "node.secret_not_granted" => Outcome::Denied,
            _ => Outcome::Failed,
        };
        let mut payload = entry(who, reference, Some(&error.code));
        // A name that was not granted and is not stored is the caller's own text, and could be a value put
        // where the name goes. A keyed fingerprint still tells one probe from another.
        if error.code == "node.secret_not_granted" && !self.stored(reference) {
            let print = hmac(&*self.fingerprints, &[b"reference\0", reference.as_bytes()]);
            payload["resource"] = Value::Null;
            payload["fingerprint"] = print[..8].iter().map(|byte| format!("{byte:02x}")).collect::<String>().into();
        }
        // A share for each name, so that repeats of one do not hide another.
        let name = payload["resource"].as_str().or(payload["fingerprint"].as_str()).unwrap_or_default();
        let share = format!("{} {name}", who.label());
        if let Err(unwritten) = self.refused.append(&share, who, action, outcome, payload) {
            tracing::error!("audit of a refused secret operation failed: {}", unwritten.code);
        }
    }
}

/// A text that is not a reference may be a value handed in by mistake, so it is left out.
fn entry(who: &Subject, reference: &str, code: Option<&str>) -> Value {
    json!({
        "subject": who.label(),
        "role": who.roles.first(),
        "on_behalf_of": who.on_behalf_of,
        "device": who.device,
        "resource": SecretRef::parse(reference).map(|_| reference),
        "code": code,
    })
}

/// Reading for one module, limited to what it was granted; see `Secrets::reader`.
#[derive(Debug)]
pub struct SecretReader {
    secrets: Arc<Secrets>,
    who: Subject,
    granted: Vec<String>,
}

impl SecretReader {
    /// The newest value. A reader's repeated reads of one secret are counted past the hourly share.
    pub fn get(&self, reference: &str) -> Result<SecretValue, Error> {
        let Self { secrets, who, .. } = self;
        self.granted_value(reference)
            .and_then(|value| {
                // Recorded before the value is handed out.
                let share = format!("{} {reference}", who.label());
                secrets.reads.append(&share, who, READ, Outcome::Ok, entry(who, reference, None))?;
                Ok(value)
            })
            .inspect_err(|error| secrets.audit_failure(who, READ, reference, error))
    }

    fn granted_value(&self, reference: &str) -> Result<SecretValue, Error> {
        check(reference)?;
        if !self.granted.iter().any(|granted| granted == reference) {
            return Err(Error::new("node.secret_not_granted"));
        }
        self.secrets.get(reference)
    }
}

/// The newest version of a secret, on the Node's database; no value is read.
pub(crate) fn newest(db: &Connection, reference: &str) -> rusqlite::Result<Option<u64>> {
    let query = "SELECT MAX(version) FROM secret WHERE path = ?1";
    db.query_row(query, [reference], |row| Ok(row.get::<_, Option<i64>>(0)?.map(|version| version as u64)))
}

/// The cause never repeats the text: a caller may have passed the value where the name belongs.
fn check(reference: &str) -> Result<(), Error> {
    match SecretRef::parse(reference) {
        Some(_) => Ok(()),
        None => Err(Error::new("node.secret_ref").cause("must be secret://<project>/<environment>/<name>")),
    }
}

/// What a sealed value belongs to: moved to another name or version, it no longer opens.
fn bound_to(reference: &str, version: i64) -> Vec<u8> {
    format!("{reference}#{version}").into_bytes()
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes a key of any length");
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().into_bytes().into()
}

/// `<folder>-key/node.key` for a database in `<folder>`, made closed to others.
fn key_path(database: &Path) -> Result<PathBuf, Error> {
    let folder = database.parent().unwrap_or(Path::new("."));
    let mut folder = fs::canonicalize(folder).map_err(unusable)?.into_os_string();
    folder.push("-key");
    let folder = PathBuf::from(folder);
    match fs::DirBuilder::new().mode(0o700).create(&folder) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(unusable(error)),
        _ => {}
    }
    let found = fs::symlink_metadata(&folder).map_err(unusable)?;
    if !found.is_dir() || found.uid() != Uid::effective().as_raw() || found.mode() & 0o077 != 0 {
        return Err(unusable("the key folder must be ours and closed to others"));
    }
    Ok(folder.join("node.key"))
}

/// Moves a key from beside the database, where it used to be made. It is whole in its new place before the
/// old one is removed; a copy, not a rename, as the two folders can be separate mounts.
fn move_key(old: &Path, new: &Path) -> Result<(), Error> {
    if let Err(error) = fs::symlink_metadata(old) {
        return if error.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(unusable(error)) };
    }
    let key = node_key(old, true)?;
    if fs::symlink_metadata(new).is_err() {
        write_key(new, &*key).map_err(unusable)?;
    } else if *node_key(new, true)? != *key {
        return Err(unusable("two different keys: one beside the database, one in the key folder"));
    }
    fs::remove_file(old).map_err(unusable)?;
    fs::File::open(old.parent().unwrap_or(Path::new("."))).and_then(|folder| folder.sync_all()).map_err(unusable)
}

/// Whether `cipher` opens any of the stored secrets.
fn opens_any(db: &Connection, cipher: &XChaCha20Poly1305) -> Result<bool, Error> {
    let mut all = db.prepare("SELECT path, version, nonce, ciphertext FROM secret").map_err(failed)?;
    let mut rows = all.query([]).map_err(failed)?;
    while let Some(row) = rows.next().map_err(failed)? {
        let (path, version): (String, i64) = (row.get(0).map_err(failed)?, row.get(1).map_err(failed)?);
        let (nonce, sealed): (Vec<u8>, Vec<u8>) = (row.get(2).map_err(failed)?, row.get(3).map_err(failed)?);
        let sealed = Payload { msg: &sealed, aad: &bound_to(&path, version) };
        if XNonce::try_from(nonce.as_slice()).is_ok_and(|nonce| cipher.decrypt(&nonce, sealed).is_ok()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Reads the Node key, or makes it. With secrets already stored, a missing key is never replaced.
fn node_key(path: &Path, in_use: bool) -> Result<Zeroizing<[u8; 32]>, Error> {
    match fs::symlink_metadata(path) {
        Ok(found) if !found.is_file() => Err(unusable("not a plain file")),
        Ok(_) => {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(unusable)?;
            let bytes = Zeroizing::new(fs::read(path).map_err(unusable)?);
            let key = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| unusable("wrong length"))?;
            Ok(Zeroizing::new(key))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if in_use {
                return Err(Error::new("node.key_missing").cause("this database has a key, but node.key is gone"));
            }
            let mut key = Zeroizing::new([0; 32]);
            getrandom::fill(&mut *key).map_err(unusable)?;
            write_key(path, &*key).map_err(unusable)?;
            Ok(key)
        }
        Err(error) => Err(unusable(error)),
    }
}

/// Whole or not at all, and on disk before anything is encrypted with it.
fn write_key(path: &Path, key: &[u8]) -> io::Result<()> {
    let new = path.with_extension("key.new");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(key)?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
}

fn unusable(error: impl fmt::Display) -> Error {
    Error::new("node.key_unusable").cause(error)
}

fn not_found() -> Error {
    Error::new("node.secret_not_found")
}

fn failed(error: impl fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}
