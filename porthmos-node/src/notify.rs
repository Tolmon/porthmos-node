//! What the Node does for the notify module: passes it the `channel` entries and the values of the secrets they
//! name, and only those, and lets the server's owner set such a secret on the server.

use std::{ffi::OsString, fs, io, io::Read, path::Path, sync::Arc, time::Duration};

use porthmos_error::Error;
use porthmos_module_notify::{Channel, Config, Named, SECRETS};
use porthmos_ops::{Subject, SubjectKind};
use serde_json::json;
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::{NOTIFY, bus, bus::Bus, control, secrets::Secrets};

/// How soon a change made by another process, such as the `control` command, is seen.
const LOOK: Duration = Duration::from_secs(2);
/// The longest value `secret set` takes: a token, a password or an address.
const MAX_VALUE_BYTES: u64 = 4096;

/// A channel's name and entry, with the newest version of each secret it names (0 when not set).
type Entry = (String, Channel, Vec<(String, i64)>);

/// Tells the module its channels when it connects and whenever they or their secrets change.
pub async fn run(secrets: Arc<Secrets>, bus: Bus) {
    let mut told: Option<(u64, Vec<Entry>)> = None;
    loop {
        sleep(LOOK).await;
        let Some(connection) = bus.connection(NOTIFY) else { continue };
        let entries = match entries(&secrets) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!("cannot read the channels: {}", error.code);
                continue;
            }
        };
        let now = (connection, entries);
        if told.as_ref() == Some(&now) {
            continue;
        }
        match config(&secrets, &now.1) {
            Ok(config) if bus.tell(NOTIFY, bus::CONFIG, &config) => told = Some(now),
            Ok(_) => {}
            Err(error) => tracing::warn!("cannot pass the channels on: {}", error.code),
        }
    }
}

fn entries(secrets: &Secrets) -> Result<Vec<Entry>, Error> {
    let db = secrets.database();
    let db = db.lock().expect("no holder of the lock panics");
    let mut query = db.prepare("SELECT name, body FROM item WHERE kind = 'channel' ORDER BY name").map_err(failed)?;
    let mut version = db.prepare("SELECT COALESCE(MAX(version), 0) FROM secret WHERE path = ?1").map_err(failed)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(failed)?;
    let mut entries = Vec::new();
    for row in rows {
        let (name, body) = row.map_err(failed)?;
        // Checked again: a reference outside notify's own must never be read for it.
        let Some(channel) = serde_json::from_str::<Channel>(&body).ok().filter(|c| c.check().is_ok()) else {
            tracing::warn!("channel {name} cannot be used");
            continue;
        };
        let versions = channel
            .secrets()
            .map(|reference| Ok((reference.to_owned(), version.query_row([reference], |row| row.get(0))?)))
            .collect::<rusqlite::Result<_>>()
            .map_err(failed)?;
        entries.push((name, channel, versions));
    }
    Ok(entries)
}

/// The line for the module. Wiped when dropped, as it holds the values.
fn config(secrets: &Arc<Secrets>, entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let who = Subject::new(SubjectKind::System, "porthmos-module-notify");
    let granted: Vec<&str> =
        entries.iter().flat_map(|(_, _, versions)| versions.iter().map(|(r, _)| r.as_str())).collect();
    debug_assert!(granted.iter().all(|reference| reference.starts_with(SECRETS)));
    // Each read is audited by the reader.
    let reader = secrets.reader(who, &granted)?;
    let channels = entries
        .iter()
        .map(|(name, channel, versions)| {
            let set = versions.iter().filter(|(_, version)| *version > 0);
            let values = set.filter_map(|(reference, _)| match reader.get(reference) {
                Ok(value) => std::str::from_utf8(value.expose()).ok().map(|v| (reference.clone(), v.to_owned())),
                Err(error) => {
                    tracing::warn!("channel {name}: a secret cannot be read: {}", error.code);
                    None
                }
            });
            Named { name: name.clone(), channel: channel.clone(), secrets: values.collect() }
        })
        .collect();
    let server = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_owned();
    serde_json::to_vec(&Config { server, channels }).map(Zeroizing::new).map_err(failed)
}

/// `porthmos-node secret set <database> <reference>`, run on the server as the Node's own user. The value is
/// read from stdin, never an argument; one line break at its end is not part of it. Returns what to print.
/// Must run inside a Tokio runtime.
pub fn set_secret(args: Vec<OsString>) -> Result<String, Error> {
    let usage = || invalid("usage: secret set <database> <reference>, with the value on stdin");
    let [verb, database, reference] = <[OsString; 3]>::try_from(args).map_err(|_| usage())?;
    let reference = reference.into_string().map_err(|_| usage())?;
    let database = Path::new(&database);
    if verb != "set" {
        return Err(usage());
    }
    // A mistyped path must not make an empty store.
    if !database.is_file() {
        return Err(Error::new("node.control_no_database").cause("no Node database at this path"));
    }
    // Sized once, so that growing leaves no copy behind.
    let mut value = Zeroizing::new(Vec::with_capacity(MAX_VALUE_BYTES as usize + 2));
    read_value(io::stdin().lock(), &mut value)?;
    let secrets = Secrets::open(database, control::audit(database)?)?;
    let version = secrets.set(&reference, &value, &control::operator()?)?;
    Ok(json!({ "version": version }).to_string())
}

fn read_value(from: impl Read, value: &mut Vec<u8>) -> Result<(), Error> {
    from.take(MAX_VALUE_BYTES + 2).read_to_end(value).map_err(|_| invalid("the value cannot be read"))?;
    if value.ends_with(b"\n") {
        value.pop();
    }
    if value.is_empty() || value.len() as u64 > MAX_VALUE_BYTES {
        return Err(invalid("the value is 1 to 4096 bytes"));
    }
    Ok(())
}

fn invalid(why: &str) -> Error {
    Error::new("node.secret_value").cause(why)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}
