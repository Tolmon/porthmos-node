//! Reads each project's manifest repository over SSH with the system's `git` and `ssh`, and keeps the last
//! checkout that validated.
//!
//! The Node passes it the `repo` entries and the deploy key each one names (`Config`). The repository and the
//! server are not trusted: the fetch is shallow, over SSH alone, to the one host key the entry pins, bounded in
//! time and disk, and nothing is checked out. Only the manifest's own files are written, from their blobs, so
//! no hook, filter, submodule or symbolic link has a say. A key is in a file only while it is used, in
//! `runtime`, and what `git` and `ssh` print is never repeated.

mod entry;
mod fetch;

use std::{
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    sync::Arc,
};

use tokio::sync::watch;

pub use entry::{Config, MAX_REPOS, Named, Repo, SECRETS, project_name};
pub use fetch::{Fetcher, LIMITS, Limits, Users};

/// How the module announces `repo.read` and `repo.failed`, with the project's name.
pub type Publish = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// Fetches whatever is new in the newest `Config`, one repository at a time, until the sender is gone or the user
/// names are replaced, when only a new process can read them.
pub async fn run(fetcher: Fetcher, mut configs: watch::Receiver<Option<Arc<Config>>>, publish: Publish) {
    while configs.changed().await.is_ok() {
        let Some(config) = configs.borrow_and_update().clone() else { continue };
        if !apply(&fetcher, &config, &publish).await {
            return;
        }
    }
}

/// One `Config`: an entry is fetched when it, its key or its `check` number changed since the last try.
/// False if it has to be done by a new process.
async fn apply(fetcher: &Fetcher, config: &Config, publish: &Publish) -> bool {
    forget_removed(fetcher, config);
    for named in config.repos.iter().take(MAX_REPOS) {
        // Checked again: the name becomes a path.
        if !project_name(&named.name) || named.repo.validate().is_err() {
            tracing::warn!("a repository entry cannot be used");
            continue;
        }
        let marker = fetcher.folder.join(format!("tried-{}", named.name));
        let entry = digest(named);
        let noted = fs::read_to_string(&marker).unwrap_or_default();
        if noted == entry {
            continue;
        }
        if fetcher.users.replaced() {
            tracing::info!("the user names were replaced: starting again to read them");
            return false;
        }
        // Noted before the fetch too: one that takes the module with it (the memory limit, the watchdog) must not
        // be repeated for ever, nor keep the others waiting.
        let started = noted.strip_prefix(&entry).and_then(|count| count.trim().parse().ok()).unwrap_or(0);
        let fetched = if started < ATTEMPTS {
            note(&marker, &format!("{entry} {}", started + 1));
            fetcher.fetch(named).await
        } else {
            Err("repo.interrupted")
        };
        match fetched {
            Ok(commit) => {
                tracing::info!("repo {}: read commit {commit}", named.name);
                publish("repo.read", &named.name);
            }
            Err(code) => {
                tracing::warn!("repo {}: {code}", named.name);
                publish("repo.failed", &named.name);
            }
        }
        // After a failure too: the next try is for whoever raises `check`.
        note(&marker, &entry);
    }
    true
}

fn note(marker: &Path, text: &str) {
    if let Err(error) = fs::write(marker, text) {
        tracing::warn!("cannot note a fetch: {}", error.kind());
    }
}

/// Of the entry and the key's version, never the key.
fn digest(named: &Named) -> String {
    let mut hash = DefaultHasher::new();
    (serde_json::to_vec(&named.repo).unwrap_or_default(), named.version).hash(&mut hash);
    format!("{:016x}", hash.finish())
}

fn forget_removed(fetcher: &Fetcher, config: &Config) {
    let kept = |name: &str| config.repos.iter().any(|named| named.name == name);
    let names = |folder: PathBuf| {
        let entries = fs::read_dir(folder).into_iter().flatten().flatten();
        entries.filter_map(|entry| entry.file_name().into_string().ok()).collect::<Vec<_>>()
    };
    for name in names(fetcher.folder.join(CHECKOUTS)).iter().filter(|name| !kept(name)) {
        let _ = fs::remove_dir_all(fetcher.checkout(Path::new(name)));
    }
    for file in names(fetcher.folder.clone()) {
        if file.strip_prefix("tried-").is_some_and(|name| !kept(name)) {
            let _ = fs::remove_file(fetcher.folder.join(file));
        }
    }
}

const CHECKOUTS: &str = "checkout";
/// How often one fetch is started before it is given up, as it never ended.
const ATTEMPTS: u32 = 2;

#[cfg(test)]
mod tests;
