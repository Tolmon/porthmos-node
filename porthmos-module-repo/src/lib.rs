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
    collections::{BTreeMap, HashMap},
    fs,
    hash::{DefaultHasher, Hash, Hasher},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use porthmos_manifest::EnvValue;
use tokio::{
    sync::watch,
    time::{Instant, sleep_until},
};

pub use entry::{
    App, Blueprint, Build, Config, MAX_REPOS, Named, Polled, Port, Repo, Route, SECRETS, Tls, project_name,
};
pub use fetch::{Fetcher, LIMITS, Limits, Users};

/// How the module announces `repo.read` and `repo.failed`, with the project's name.
pub type Publish = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// How the module hands the Node what a poll found.
pub type Report = Arc<dyn Fn(&Polled) + Send + Sync>;

/// Fetches whatever is new in the newest `Config` and polls the entries that name a host, one repository at a
/// time, until the sender is gone or the user names are replaced, when only a new process can read them.
pub async fn run(
    fetcher: Fetcher, mut configs: watch::Receiver<Option<Arc<Config>>>, publish: Publish, report: Report,
) {
    let mut config: Option<Arc<Config>> = None;
    // Each polled entry's digest, state and when it is next due.
    let mut polls: HashMap<String, (String, Poll, Instant)> = HashMap::new();
    loop {
        let due = polls.values().map(|(_, _, due)| *due).min();
        tokio::select! {
            changed = configs.changed() => {
                if changed.is_err() {
                    return;
                }
                let Some(new) = configs.borrow_and_update().clone() else { continue };
                if !apply(&fetcher, &new, &publish).await {
                    return;
                }
                let mut next = HashMap::new();
                for named in polled(&new) {
                    let entry = digest(named);
                    let kept = polls.remove(&named.name).filter(|(old, ..)| *old == entry);
                    next.insert(named.name.clone(), kept.unwrap_or((entry, Poll::default(), Instant::now())));
                }
                polls = next;
                config = Some(new);
            }
            () = sleep_until(due.unwrap_or_else(Instant::now)), if due.is_some() => {}
        }
        for named in config.iter().flat_map(|config| polled(config)) {
            let Some((_, state, due)) = polls.get_mut(&named.name) else { continue };
            if *due > Instant::now() {
                continue;
            }
            if fetcher.users.replaced() {
                tracing::info!("the user names were replaced: starting again to read them");
                return;
            }
            report(&poll(&fetcher, named, state, &publish).await);
            *due = Instant::now() + state.wait(&named.repo);
        }
    }
}

/// The entries that can be used, checked again: the name becomes a path.
fn usable(config: &Config) -> impl Iterator<Item = &Named> {
    config.repos.iter().take(MAX_REPOS).filter(|named| {
        let usable = project_name(&named.name) && named.repo.validate().is_ok();
        if !usable {
            tracing::warn!("a repository entry cannot be used");
        }
        usable
    })
}

fn polled(config: &Config) -> impl Iterator<Item = &Named> {
    usable(config).filter(|named| named.repo.host.is_some())
}

/// One `Config`: an entry is fetched when it, its key or its `check` number changed since the last try.
/// False if it has to be done by a new process.
async fn apply(fetcher: &Fetcher, config: &Config, publish: &Publish) -> bool {
    forget_removed(fetcher, config);
    // The polled ones are fetched by their polls.
    for named in usable(config).filter(|named| named.repo.host.is_none()) {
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
        let prefixes = ["tried-", "moved-", "commit-"];
        if prefixes.iter().any(|prefix| file.strip_prefix(prefix).is_some_and(|name| !kept(name))) {
            let _ = fs::remove_file(fetcher.folder.join(file));
        }
    }
}

const CHECKOUTS: &str = "checkout";
/// How often one fetch is started before it is given up, as it never ended.
const ATTEMPTS: u32 = 2;

/// What is kept between the polls of one repository.
#[derive(Default)]
struct Poll {
    /// Polls in a row that could not reach what they wanted.
    failures: u32,
    failing: Option<String>,
}

impl Poll {
    /// `every`, doubled for each failure in a row, up to 15 minutes.
    fn wait(&self, repo: &Repo) -> Duration {
        let longest = MAX_WAIT.max(repo.every);
        Duration::from_secs(repo.every.saturating_mul(1 << self.failures.min(16)).min(longest))
    }
}

/// One poll: the branch is looked at, and fetched only when it has moved.
async fn poll(fetcher: &Fetcher, named: &Named, state: &mut Poll, publish: &Publish) -> Polled {
    let repo = &named.repo;
    // The checkout's commit, and whether this very entry read it.
    let record = fs::read_to_string(fetcher.record(&named.name)).unwrap_or_default();
    let mut record = record.split(' ');
    let mut have = None;
    let mut current = false;
    if let (Some(commit), Some(url), Some(branch), Some(entry)) =
        (record.next(), record.next(), record.next(), record.next())
        && url == repo.url
        && branch == repo.branch
    {
        have = Some(commit.to_owned());
        current = entry == digest(named);
    }
    // `bad` is the commit that was fetched and cannot be used; `said` is set when it was announced before.
    let (mut bad, mut error, mut said, mut reached) = (None, None, false, true);
    // As `tried-` in `apply`, for one commit: `entry commit starts [code]`.
    let marker = fetcher.folder.join(format!("moved-{}", named.name));
    match fetcher.tip(named).await {
        Err(code) => {
            (error, reached) = (Some(code.to_owned()), false);
            // The branch was last seen at a commit that cannot be used: the one before is not offered again.
            let noted = fs::read_to_string(&marker).unwrap_or_default();
            let mut words = noted.split_ascii_whitespace();
            if words.next() == Some(&digest(named)) {
                bad = words.next().filter(|_| words.nth(1).is_some()).map(str::to_owned);
            }
        }
        Ok(tip) if current && have.as_ref() == Some(&tip) => {
            let _ = fs::remove_file(&marker);
        }
        Ok(tip) => {
            let noted = fs::read_to_string(&marker).unwrap_or_default();
            let about = format!("{} {tip}", digest(named));
            let mut rest = noted.strip_prefix(&about).unwrap_or_default().split_ascii_whitespace();
            let started: u32 = rest.next().and_then(|count| count.parse().ok()).unwrap_or(0);
            if let Some(code) = rest.next() {
                (bad, error, said) = (Some(tip), Some(code.to_owned()), true);
            } else if started >= ATTEMPTS {
                note(&marker, &format!("{about} {started} repo.interrupted"));
                (bad, error) = (Some(tip), Some("repo.interrupted".into()));
            } else {
                note(&marker, &format!("{about} {}", started + 1));
                match fetcher.fetch(named).await {
                    Ok(commit) => {
                        tracing::info!("repo {}: read commit {commit}", named.name);
                        publish("repo.read", &named.name);
                        let _ = fs::remove_file(&marker);
                        have = Some(commit);
                    }
                    // What the commit holds, which fetching it again would not change.
                    Err(code @ ("repo.invalid" | "repo.other_project" | "repo.unsafe_file" | "repo.too_large")) => {
                        note(&marker, &format!("{about} {} {code}", started + 1));
                        (bad, error) = (Some(tip), Some(code.to_owned()));
                    }
                    Err(code) => {
                        let _ = fs::remove_file(&marker);
                        (error, reached) = (Some(code.to_owned()), false);
                    }
                }
            }
        }
    }
    state.failures = if reached { 0 } else { state.failures.saturating_add(1) };
    let environment = repo.environment.clone().unwrap_or_default();
    let host = repo.host.clone().unwrap_or_default();
    let (mut routes, mut apps, mut blueprints, mut not_applied) = (None, BTreeMap::new(), BTreeMap::new(), Vec::new());
    if bad.is_none() && have.is_some() {
        match read_host(&fetcher.checkout(Path::new(&named.name)), &environment, &host) {
            Ok(read) => {
                (routes, apps, blueprints) = (Some(read.routes), read.apps, read.blueprints);
                not_applied = read.not_applied;
            }
            Err(code) => error = error.or(Some(code.into())),
        }
    }
    if let Some(code) = &error
        && !said
        && state.failing.as_ref() != Some(code)
    {
        tracing::warn!("repo {}: {code}", named.name);
        publish("repo.failed", &named.name);
    }
    state.failing = error.clone();
    Polled {
        project: named.name.clone(),
        url: repo.url.clone(),
        branch: repo.branch.clone(),
        environment,
        host,
        commit: bad.or(have),
        routes,
        apps,
        blueprints,
        not_applied,
        error,
    }
}

struct ForHost {
    routes: BTreeMap<String, Route>,
    apps: BTreeMap<String, Option<App>>,
    blueprints: BTreeMap<String, Blueprint>,
    not_applied: Vec<String>,
}

/// From the checkout: the routes, apps and blueprints for `host`, and the names of what else is meant for it.
fn read_host(checkout: &Path, environment: &str, host: &str) -> Result<ForHost, &'static str> {
    let manifest = porthmos_manifest::load(checkout).map_err(|_| "repo.invalid")?;
    // A mistyped name must not read as "no routes", which would take every route away.
    if !manifest.hosts.iter().any(|known| known == host) {
        return Err("repo.no_host");
    }
    let environment = manifest.environments.get(environment).ok_or("repo.no_environment")?;
    let here = |hosts: &[String]| hosts.iter().any(|named| named == host);
    let routes: BTreeMap<String, Route> = environment
        .routes
        .iter()
        .filter(|(_, route)| environment.apps.get(&route.app).is_some_and(|app| here(&app.hosts)))
        .map(|(name, route)| {
            let tls = match route.tls {
                porthmos_manifest::Tls::Auto => Tls::Auto,
                porthmos_manifest::Tls::Off => Tls::Off,
            };
            (name.clone(), Route { app: route.app.clone(), port: route.port, tls })
        })
        .collect();
    if serde_json::to_vec(&routes).map_or(true, |text| text.len() > MAX_ROUTES_BYTES) {
        return Err("repo.too_large");
    }
    let apps: BTreeMap<String, Option<App>> = environment
        .apps
        .iter()
        .filter(|(_, app)| here(&app.hosts))
        .map(|(name, app)| (name.clone(), deployable(app)))
        .collect();
    if apps.len() > MAX_APPS || serde_json::to_vec(&apps).map_or(true, |text| text.len() > MAX_APPS_BYTES) {
        return Err("repo.too_large");
    }
    let secret = apps.iter().filter(|(_, app)| app.is_none()).map(|(name, _)| format!("app/{name} secret files"));
    // Only what each names: a file of the repository is never read for the Node.
    let blueprints: BTreeMap<String, Blueprint> = environment
        .blueprints
        .iter()
        .filter(|(_, blueprint)| here(&blueprint.hosts))
        .map(|(name, one)| (name.clone(), Blueprint { source: one.source.clone(), version: one.version }))
        .collect();
    if blueprints.len() > MAX_BLUEPRINTS || blueprints.values().any(|one| one.source.len() > 80) {
        return Err("repo.too_large");
    }
    let mut not_applied: Vec<String> = secret.collect();
    if not_applied.len() > MAX_NOT_APPLIED {
        let more = not_applied.len() - MAX_NOT_APPLIED;
        not_applied.truncate(MAX_NOT_APPLIED);
        not_applied.push(format!("and {more} more"));
    }
    Ok(ForHost { routes, apps, blueprints, not_applied })
}

/// The app as it is deployed, or `None` when it needs secret files. A secret variable stays a reference: the
/// module never has its value.
fn deployable(app: &porthmos_manifest::App) -> Option<App> {
    if !app.files.is_empty() {
        return None;
    }
    let env = app.env.iter().map(|(name, value)| match value {
        EnvValue::Plain(plain) => (name.clone(), plain.plain.clone()),
        EnvValue::Text(text) => (name.clone(), text.clone()),
    });
    let ports = app.ports.iter().map(|port| Port { host: port.host, container: port.container });
    let build = app.build.as_ref().map(|build| Build {
        git: build.git.clone(),
        commit: build.commit.clone(),
        folder: build.folder.clone(),
    });
    Some(App { image: app.image.clone().unwrap_or_default(), build, ports: ports.collect(), env: env.collect() })
}

/// The longest a failed poll waits, in seconds, unless `every` is longer.
const MAX_WAIT: u64 = 900;
/// So that the routes still fit in a desired body, and the report in one line.
const MAX_ROUTES_BYTES: usize = 30 * 1024;
const MAX_NOT_APPLIED: usize = 64;
const MAX_BLUEPRINTS: usize = 16;
/// As many as one server takes, and so that they fit in a desired body beside the routes.
const MAX_APPS: usize = 32;
const MAX_APPS_BYTES: usize = 24 * 1024;

#[cfg(test)]
mod tests;
