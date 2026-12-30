//! What the Node does for the repo module: passes it the `repo` entries and the deploy key each one names, and
//! only those. The Node itself opens no connection and reads no repository.

use std::{sync::Arc, time::Duration};

use porthmos_error::Error;
use porthmos_module_repo::{Config, Named, Repo, SECRETS, project_name};
use porthmos_ops::{Subject, SubjectKind};
use tokio::time::sleep;
use zeroize::Zeroizing;

use crate::{REPO, bus, bus::Bus, secrets::Secrets};

/// How soon a change made by another process, such as the `control` command, is seen.
const LOOK: Duration = Duration::from_secs(2);

/// A project, its entry and the newest version of its key (0 when not set).
type Entry = (String, Repo, i64);

/// Tells the module its repositories when it connects and whenever they or their keys change.
pub async fn run(secrets: Arc<Secrets>, bus: Bus) {
    let mut told: Option<(u64, Vec<Entry>)> = None;
    loop {
        sleep(LOOK).await;
        let Some(connection) = bus.connection(REPO) else { continue };
        let entries = match entries(&secrets) {
            Ok(entries) => entries,
            Err(error) => {
                tracing::warn!("cannot read the repositories: {}", error.code);
                continue;
            }
        };
        let now = (connection, entries);
        if told.as_ref() == Some(&now) {
            continue;
        }
        match config(&secrets, &now.1) {
            Ok(config) if bus.tell(REPO, bus::CONFIG, &config) => told = Some(now),
            Ok(_) => {}
            Err(error) => tracing::warn!("cannot pass the repositories on: {}", error.code),
        }
    }
}

fn entries(secrets: &Secrets) -> Result<Vec<Entry>, Error> {
    let db = secrets.database();
    let db = db.lock().expect("no holder of the lock panics");
    let mut query = db.prepare("SELECT name, body FROM item WHERE kind = 'repo' ORDER BY name").map_err(failed)?;
    let mut version = db.prepare("SELECT COALESCE(MAX(version), 0) FROM secret WHERE path = ?1").map_err(failed)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(failed)?;
    let mut entries = Vec::new();
    for row in rows {
        let (name, body) = row.map_err(failed)?;
        // Checked again: a reference outside repo's own must never be read for it.
        let repo = serde_json::from_str::<Repo>(&body).ok().filter(|repo| repo.validate().is_ok());
        let (Some(repo), true) = (repo, project_name(&name)) else {
            tracing::warn!("a repository entry cannot be used");
            continue;
        };
        let newest = version.query_row([&repo.key], |row| row.get(0)).map_err(failed)?;
        entries.push((name, repo, newest));
    }
    Ok(entries)
}

/// The line for the module. Wiped when dropped, as it holds the keys.
fn config(secrets: &Arc<Secrets>, entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let who = Subject::new(SubjectKind::System, "porthmos-module-repo");
    let granted: Vec<&str> = entries.iter().map(|(_, repo, _)| repo.key.as_str()).collect();
    debug_assert!(granted.iter().all(|reference| reference.starts_with(SECRETS)));
    // Each read is audited by the reader.
    let reader = secrets.reader(who, &granted)?;
    let repos = entries
        .iter()
        .map(|(name, repo, version)| {
            let value = (*version > 0).then(|| reader.get(&repo.key));
            let key = value.and_then(|value| match value {
                Ok(value) => std::str::from_utf8(value.expose()).ok().map(str::to_owned),
                Err(error) => {
                    tracing::warn!("repo {name}: the key cannot be read: {}", error.code);
                    None
                }
            });
            Named { name: name.clone(), repo: repo.clone(), version: *version, key }
        })
        .collect();
    // Sized generously once, so that growing leaves no copy behind.
    let mut line = Zeroizing::new(Vec::with_capacity(entries.len() * 16 * 1024));
    serde_json::to_writer(&mut *line, &Config { repos }).map_err(failed)?;
    Ok(line)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}
