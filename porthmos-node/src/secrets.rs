//! The Node's secrets: rows in its database, each sealed with XChaCha20-Poly1305 under the Node's own key.
//!
//! The key is a file next to the database, readable by the Node's user only. That protects a copy of the
//! database, not a stolen host. A backup or snapshot of the database must never take the key with it.
//! No value goes into a log line, an error or `Debug` output.

use std::{
    fmt, fs, io,
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex, MutexGuard},
};

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, KeyInit, Mac};
use porthmos_error::Error;
use porthmos_manifest::SecretRef;
use porthmos_ops::Subject;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::store;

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
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secrets")
    }
}

impl Secrets {
    /// Opens the database at `database` and the key `node.key` beside it, which is made at the first start.
    pub fn open(database: &Path) -> Result<Self, Error> {
        let db = store::open(database, store::MIGRATIONS)?;
        // A deleted secret is overwritten in the file, not only unlinked.
        db.pragma_update(None, "secure_delete", true).map_err(failed)?;
        let in_use: bool =
            db.query_row("SELECT EXISTS (SELECT 1 FROM secret)", [], |row| row.get(0)).map_err(failed)?;
        let key = node_key(&database.with_file_name("node.key"), in_use)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&*key).map_err(|_| unusable("wrong length"))?;
        let fingerprints = Zeroizing::new(hmac(&*key, &[b"porthmos-node secret fingerprint v1"]));
        Ok(Self { db: Arc::new(Mutex::new(db)), cipher, fingerprints })
    }

    /// The Node's database, for the other modules to share.
    pub fn database(&self) -> Arc<Mutex<Connection>> {
        self.db.clone()
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().expect("no holder of the lock panics")
    }

    /// Stores `value` as a new version of the secret and returns that version. Versions are never reused,
    /// so a changed number always means a changed secret. Earlier versions stay until the secret is deleted.
    pub fn set(&self, reference: &str, value: &[u8], by: &Subject) -> Result<u64, Error> {
        check(reference)?;
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(failed)?;
        let fingerprint = hmac(&*self.fingerprints, &[reference.as_bytes(), b"\0", value]);
        let by = serde_json::to_string(by).map_err(failed)?;

        let mut db = self.lock();
        let change = db.transaction().map_err(failed)?;
        change
            .execute(
                "INSERT INTO secret (path, ciphertext, nonce, created_by, created_at, fingerprint)
                 VALUES (?1, x'', ?2, ?3, unixepoch(), ?4)",
                params![reference, nonce, by, &fingerprint[..8]],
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
        change.commit().map_err(failed)?;
        Ok(version as u64)
    }

    /// What a module's engine gets instead of the store: it reads the secrets listed here and no others, and
    /// writes nothing. It is the only way to read a value. An entry is a whole reference, never a pattern, and
    /// covers every version of that secret.
    ///
    /// shortcut: this limits an engine that is handed only the reader; other code in this process can open the
    /// store. A module's own process is kept from the key by `sandbox` and is sent no secret yet.
    pub fn reader(self: &Arc<Self>, granted: &[&str]) -> Result<SecretReader, Error> {
        granted.iter().try_for_each(|reference| check(reference))?;
        let granted = granted.iter().map(|&reference| reference.to_owned()).collect();
        Ok(SecretReader { secrets: self.clone(), granted })
    }

    /// The value of `version`, or of the newest one.
    fn get(&self, reference: &str, version: Option<u64>) -> Result<SecretValue, Error> {
        let version = version.map(|version| i64::try_from(version).map_err(|_| not_found())).transpose()?;
        let (version, nonce, sealed): (i64, Vec<u8>, Vec<u8>) = self
            .lock()
            .query_row(
                "SELECT version, nonce, ciphertext FROM secret
                 WHERE path = ?1 AND (?2 IS NULL OR version = ?2) ORDER BY version DESC LIMIT 1",
                params![reference, version],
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

    /// Removes every version of the secret.
    pub fn delete(&self, reference: &str) -> Result<(), Error> {
        check(reference)?;
        match self.lock().execute("DELETE FROM secret WHERE path = ?1", [reference]).map_err(failed)? {
            0 => Err(not_found()),
            _ => Ok(()),
        }
    }
}

/// Reading for one module, limited to what it was granted; see `Secrets::reader`.
#[derive(Debug)]
pub struct SecretReader {
    secrets: Arc<Secrets>,
    granted: Vec<String>,
}

impl SecretReader {
    /// The value of `version`, or of the newest one.
    pub fn get(&self, reference: &str, version: Option<u64>) -> Result<SecretValue, Error> {
        check(reference)?;
        if !self.granted.iter().any(|granted| granted == reference) {
            return Err(Error::new("node.secret_not_granted"));
        }
        self.secrets.get(reference, version)
    }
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
                return Err(Error::new("node.key_missing").cause("secrets are stored but node.key is gone"));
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
