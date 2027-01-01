//! Brings this server's routes to what each manifest repository says, one approval at a time.
//!
//! The repo module polls and reports this host's routes (`Polled`); it is not trusted, so all of it is checked
//! here. A difference from the `desired` entry `<project>/<environment>` is a plan. Nothing is applied until
//! someone on the server approves it by its id, which covers the commit and the exact entry before and after:
//! the plan is made again at approval, and any change in either gives another id.
//!
//! Blueprints and apps are planned and approved the same way, and `apps` brings them to the server: first the
//! blueprints, then the apps, then the routes, stopping at a blueprint that fails.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_manifest::{SecretRef, Tls as ProxyTls};
use porthmos_module_repo::{App, Polled, Port, Repo, Route, Tls, project_name};
use porthmos_ops::Subject;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::{sync::broadcast::error::RecvError, time::interval};

use crate::{
    PROXY, approval, blueprints,
    bus::{Bus, Event},
    control::{self, Kind},
    deploy, handler, secrets,
};
use apps::{Built, Deployed, Step, Waiting};

mod apps;
mod builds;
mod report;

pub use apps::{Sockets, run as run_apps};
pub use builds::{build_log, run as run_builds};
pub(crate) use report::page;

/// How soon a poll, a change of the desired state and the proxy's answer are seen.
const EVERY: Duration = Duration::from_secs(2);
/// What the proxy module announces once Caddy serves the routes it was told, and when it cannot.
pub const SERVED: &str = "proxy.served";
pub const UNSERVED: &str = "proxy.unserved";

type Routes = BTreeMap<String, Route>;

/// The proxy's last word: of which routes (their `digest`), and why they are not served.
pub struct Served {
    pub digest: String,
    pub failure: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Plan {
    id: String,
    commit: String,
    added: Routes,
    /// As they will be.
    changed: Routes,
    /// As they are.
    removed: Routes,
    #[serde(default)]
    apps_added: BTreeMap<String, Shown>,
    /// As they will be; one that failed or is gone is here again.
    #[serde(default)]
    apps_changed: BTreeMap<String, Shown>,
    #[serde(default)]
    apps_removed: Vec<String>,
    /// Those that will run, by their name in the manifest.
    #[serde(default)]
    blueprints: BTreeMap<String, Steps>,
    #[serde(default)]
    warnings: Vec<String>,
    not_applied: Vec<String>,
}

/// An app as a plan shows it: of the environment only the names.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Shown {
    image: String,
    ports: Vec<Port>,
    env: Vec<String>,
}

impl From<&App> for Shown {
    fn from(app: &App) -> Self {
        // What is built is shown as what it is built from.
        let image = app.build.as_ref().map_or_else(
            || app.image.clone(),
            |one| {
                let folder = one.folder.as_ref().map(|folder| format!(" folder {folder}")).unwrap_or_default();
                format!("build {} commit {}{folder}", one.git, one.commit)
            },
        );
        Self { image, ports: app.ports.clone(), env: app.env.keys().cloned().collect() }
    }
}

/// A blueprint as a plan shows it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Steps {
    name: String,
    version: u32,
    /// Each step's title.
    steps: Vec<String>,
}

/// What approving a plan does.
struct Change {
    /// The desired entry as it will be.
    body: String,
    routes: Routes,
    /// Every app the server will have; `None` for a project that never had one.
    apps: Option<BTreeMap<String, Deployed>>,
    blueprints: BTreeMap<String, Built>,
    /// Apps still to be taken away, as `<environment>/<name>`, with the ports they hold.
    remove: BTreeMap<String, Vec<u16>>,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Stage {
    Applying,
    Applied,
    Failed,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Approved {
    plan: String,
    commit: String,
    routes: Routes,
    state: Stage,
    error: Option<String>,
    /// The apps' and `remove`'s.
    #[serde(default)]
    environment: String,
    #[serde(default)]
    apps: Option<BTreeMap<String, Deployed>>,
    #[serde(default)]
    remove: BTreeMap<String, Vec<u16>>,
    #[serde(default)]
    blueprints: BTreeMap<String, Built>,
    #[serde(default)]
    waiting: Option<Waiting>,
}

/// One project's row.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct State {
    /// The entry's, for `status`.
    environment: String,
    polled: Option<Polled>,
    /// When the module last reported, in seconds since 1970.
    polled_at: i64,
    pending: Option<Plan>,
    error: Option<String>,
    approved: Option<Approved>,
}

/// What tells the routes of one telling from another's.
pub fn digest(routes: &[u8]) -> String {
    let mut short = hash(routes);
    short.truncate(16);
    short
}

/// The whole of it: an approval names a plan by nothing else, so no two plans may be made to share one.
fn hash(of: &[u8]) -> String {
    Sha256::digest(of).iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The polled `repo` entries, by project.
fn entries(db: &Connection) -> Result<BTreeMap<String, Repo>, Error> {
    let mut query = db.prepare("SELECT name, body FROM item WHERE kind = 'repo'").map_err(failed)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(failed)?;
    let mut entries = BTreeMap::new();
    for row in rows {
        let (name, body) = row.map_err(failed)?;
        let repo = serde_json::from_str::<Repo>(&body).ok().filter(|repo| repo.validate().is_ok());
        if let Some(repo) = repo.filter(|repo| repo.host.is_some() && project_name(&name)) {
            entries.insert(name, repo);
        }
    }
    Ok(entries)
}

/// Whether what the module says can be shown and compared. The routes are judged when planned.
fn believable(polled: &Polled) -> bool {
    let plain = |text: &str, extra: &[u8]| {
        !text.is_empty() && text.len() <= 80 && text.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    polled.commit.as_ref().is_none_or(|commit| matches!(commit.len(), 40 | 64) && plain(commit, b""))
        && polled.error.as_ref().is_none_or(|code| plain(code, b"._"))
        && polled.not_applied.len() <= 65
        && polled.not_applied.iter().all(|name| plain(name, b"-/ "))
        && polled.routes.iter().flatten().all(|(_, route)| plain(&route.app, b"-"))
        && polled.apps.len() <= deploy::MAX_APPS
        && polled.apps.keys().all(|name| plain(name, b"-"))
        && polled.blueprints.len() <= 16
        && polled.blueprints.iter().all(|(name, one)| plain(name, b"-") && plain(&one.source, b"-_.:/"))
}

/// The secrets an app names, as variable to newest version, if the app can be taken. A project names only its
/// own environment's: the name in a repository's manifest is the repository's word, `project` is the server's.
fn checked(
    db: &Connection, project: &str, environment: &str, name: &str, app: &App,
) -> Result<BTreeMap<String, u64>, &'static str> {
    let (mut versions, mut blank) = (BTreeMap::new(), deploy::Values::new());
    for (key, value) in app.env.iter().filter(|(_, value)| value.starts_with("secret://")) {
        let own = SecretRef::parse(value).is_some_and(|one| one.project == project && one.environment == environment);
        if !own {
            return Err("deploy.secret_refused");
        }
        let version = secrets::newest(db, value).map_err(|_| "node.store_failed")?.ok_or("deploy.secret_missing")?;
        versions.insert(key.clone(), version);
        blank.insert(key.clone(), deploy::Secret { version, value: String::new() });
    }
    deploy::refused(project, environment, name, &deploy::filled(app, &blank)?)?;
    Ok(versions)
}

/// The plan to get from the desired entry and the approved apps to what was read, and what makes it so; `None`
/// when there is nothing to do or nothing usable was read. An error is why it cannot be applied.
fn plan(
    db: &Connection, project: &str, repo: &Repo, polled: &Polled, approved: Option<&Approved>,
) -> Result<Option<(Plan, Change)>, String> {
    let (Some(environment), Some(host)) = (&repo.environment, &repo.host) else { return Ok(None) };
    // Read under an older entry.
    if (&polled.url, &polled.branch, &polled.environment, &polled.host) != (&repo.url, &repo.branch, environment, host)
    {
        return Ok(None);
    }
    let (Some(commit), Some(target)) = (&polled.commit, &polled.routes) else { return Ok(None) };
    let store = |_: rusqlite::Error| "node.store_failed".to_owned();
    let name = format!("{project}/{environment}");
    let query = "SELECT body FROM item WHERE kind = 'desired' AND name = ?1";
    let before: Option<String> = db.query_row(query, [&name], |row| row.get(0)).optional().map_err(store)?;
    let parsed = |text: &str| serde_json::from_str::<Map<String, Value>>(text).map_err(|_| "reconcile.current_invalid");
    let mut body = before.as_deref().map(parsed).transpose()?.unwrap_or_default();
    // What an approval that is still being carried out will write counts as written.
    let waiting = approved.and_then(|approved| approved.waiting.as_ref());
    let current = match waiting {
        Some(waiting) => routes_of(&parsed(&waiting.after)?),
        None => routes_of(&body),
    };
    let current = current.ok_or("reconcile.current_invalid")?;

    // The apps of another environment are all to go, and this one's all to come.
    let had = approved.and_then(|approved| approved.apps.as_ref());
    let same = approved.is_some_and(|approved| approved.environment == *environment);
    let had_here = had.filter(|_| same);
    let mut apps = BTreeMap::new();
    let (mut apps_added, mut apps_changed) = (BTreeMap::new(), BTreeMap::new());
    let mut not_applied = polled.not_applied.clone();
    for (app_name, offered) in &polled.apps {
        let one = had_here.and_then(|had| had.get(app_name));
        let taken = offered.as_ref().and_then(|app| match checked(db, project, environment, app_name, app) {
            Ok(versions) => Some((app, versions)),
            Err(code) => {
                not_applied.push(format!("app/{app_name} {code}"));
                None
            }
        });
        match (taken, one) {
            // Left as it is, whatever the repository now asks: never partly run, and not taken away.
            (None, Some(one)) => drop(apps.insert(app_name.clone(), one.clone())),
            (None, None) => {}
            (Some((app, versions)), Some(one))
                if one.app == *app && one.secrets == versions && one.state != Step::Failed =>
            {
                apps.insert(app_name.clone(), one.clone());
            }
            (Some((app, versions)), one) => {
                let shown = if one.is_some() { &mut apps_changed } else { &mut apps_added };
                shown.insert(app_name.clone(), Shown::from(app));
                apps.insert(app_name.clone(), Deployed::new(app.clone(), versions));
            }
        }
    }
    let built = approved.filter(|_| same).map(|approved| &approved.blueprints);
    let (mut blueprints, mut to_run) = (BTreeMap::new(), BTreeMap::new());
    for (entry, wanted) in &polled.blueprints {
        let one = built.and_then(|built| built.get(entry));
        let taken = match wanted.source.strip_prefix("builtin:") {
            // A file of the repository would be any command as root.
            None => Err("blueprint.own_refused".to_owned()),
            Some(name) => match blueprints::builtin(name) {
                None => Err("blueprint.unknown".to_owned()),
                Some((_, found)) if found.version() != wanted.version => {
                    Err(format!("blueprint.version (built in: {})", found.version()))
                }
                Some((_, found)) => Ok(found),
            },
        };
        match taken {
            Err(why) => {
                not_applied.push(format!("blueprint/{entry} {why}"));
                // What was run is still known.
                if let Some(one) = one.filter(|one| one.state == Step::Applied) {
                    blueprints.insert(entry.clone(), one.clone());
                }
            }
            Ok(found) => match one {
                Some(one)
                    if one.name == found.name() && one.version == found.version() && one.state != Step::Failed =>
                {
                    blueprints.insert(entry.clone(), one.clone());
                }
                _ => {
                    let steps = found.steps().iter().map(|step| step.title.clone()).collect();
                    let shown = Steps { name: found.name().into(), version: found.version(), steps };
                    to_run.insert(entry.clone(), shown);
                    blueprints.insert(entry.clone(), Built::new(found.name(), found.version()));
                }
            },
        }
    }
    let gone = had.into_iter().flatten().filter(|(app_name, _)| !same || !polled.apps.contains_key(*app_name));
    let old_environment = approved.map(|approved| approved.environment.as_str()).unwrap_or_default();
    let mut remove = approved.map(|approved| approved.remove.clone()).unwrap_or_default();
    let mut apps_removed = Vec::new();
    for (app_name, one) in gone {
        apps_removed.push(if same { app_name.clone() } else { format!("{old_environment}/{app_name}") });
        let ports = one.app.ports.iter().map(|port| port.host.get()).collect();
        remove.insert(format!("{old_environment}/{app_name}"), ports);
    }
    remove.retain(|key, _| key.split_once('/').is_none_or(|(of, app)| of != environment || !apps.contains_key(app)));
    let apps_work = !(apps_added.is_empty() && apps_changed.is_empty() && apps_removed.is_empty());
    if current == *target && !apps_work && to_run.is_empty() {
        return Ok(None);
    }

    conflicts(db, &name, target)?;
    ports_free(db, project, &apps)?;

    if target.is_empty() {
        body.remove("routes");
    } else {
        body.insert("routes".into(), serde_json::to_value(target).map_err(|_| "reconcile.invalid")?);
    }
    let apps = (had.is_some() || !apps.is_empty()).then_some(apps);
    if let Some(apps) = &apps {
        let table: BTreeMap<&String, &App> = apps.iter().map(|(name, one)| (name, &one.app)).collect();
        if table.is_empty() {
            body.remove("apps");
        } else {
            body.insert("apps".into(), serde_json::to_value(table).map_err(|_| "reconcile.invalid")?);
        }
    }
    let after = Value::Object(body).to_string();
    if after.len() > control::MAX_BODY_BYTES {
        return Err("reconcile.too_large".into());
    }
    let changes: Vec<&String> = apps_added.keys().chain(apps_changed.keys()).chain(&apps_removed).collect();
    let named: BTreeMap<&String, (&String, u32)> =
        blueprints.iter().map(|(entry, one)| (entry, (&one.name, one.version))).collect();
    // All that an approval stands for: of secrets the versions, never the values.
    let versions: BTreeMap<&String, &BTreeMap<String, u64>> =
        apps.iter().flatten().map(|(name, one)| (name, &one.secrets)).collect();
    let bound = json!([
        name,
        repo.url,
        repo.branch,
        host,
        commit,
        before,
        after,
        not_applied,
        changes,
        versions,
        named,
        to_run
    ]);
    let new = |(host, _): &(&String, &Route)| !current.contains_key(*host);
    let owned = |(host, route): (&String, &Route)| (host.clone(), route.clone());
    let mut warnings: Vec<String> = apps_added
        .iter()
        .chain(&apps_changed)
        .filter(|(_, app)| !app.image.contains('@') && !app.image.starts_with("build "))
        .map(|(name, _)| format!("{name}: no digest, so a tag that moves in the registry is not noticed"))
        .collect();
    for name in apps_added.keys().chain(apps_changed.keys()) {
        let Some(one) = apps.as_ref().and_then(|apps| apps.get(name)) else { continue };
        for (key, version) in &one.secrets {
            let reference = &one.app.env[key];
            warnings.push(format!(
                "{name}: {key} is {reference} version {version}; Docker keeps a variable on disk in clear and shows it"
            ));
        }
    }
    let plan = Plan {
        id: hash(bound.to_string().as_bytes()),
        commit: commit.clone(),
        added: target.iter().filter(new).map(owned).collect(),
        changed: target
            .iter()
            .filter(|(host, route)| current.get(*host).is_some_and(|old| old != *route))
            .map(owned)
            .collect(),
        removed: current.iter().filter(|(host, _)| !target.contains_key(*host)).map(owned).collect(),
        apps_added,
        apps_changed,
        apps_removed,
        blueprints: to_run,
        warnings,
        not_applied,
    };
    Ok(Some((plan, Change { body: after, routes: target.clone(), apps, blueprints, remove })))
}

/// Whether the proxy would take `routes` as the entry `name`, beside every other entry's: it refuses all of them
/// for one it cannot serve.
fn conflicts(db: &Connection, name: &str, routes: &Routes) -> Result<(), String> {
    let store = |_: rusqlite::Error| "node.store_failed".to_owned();
    let mut query = db.prepare("SELECT body FROM item WHERE kind = 'desired' AND name <> ?1").map_err(store)?;
    let others = query.query_map([name], |row| row.get::<_, String>(0)).map_err(store)?;
    let mut all = proxied(routes);
    refused(&all)?;
    for other in others {
        let other: Map<String, Value> =
            serde_json::from_str(&other.map_err(store)?).map_err(|_| "reconcile.current_invalid")?;
        for (host, route) in proxied(&routes_of(&other).ok_or("proxy.route_invalid")?) {
            if all.insert(host.clone(), route).is_some() {
                return Err(format!("reconcile.host_taken {}", host.escape_default()));
            }
        }
    }
    refused(&all)
}

/// That no two apps on this server, of any project, would take the same port.
fn ports_free(db: &Connection, project: &str, apps: &BTreeMap<String, Deployed>) -> Result<(), String> {
    let store = |_| "node.store_failed".to_owned();
    let mut query = db.prepare("SELECT project FROM reconcile WHERE project <> ?1").map_err(|_| "node.store_failed")?;
    let others = query.query_map([project], |row| row.get::<_, String>(0)).map_err(|_| "node.store_failed")?;
    let mut taken = std::collections::BTreeSet::new();
    let mut count = apps.len();
    for other in others {
        let other = other.map_err(|_| "node.store_failed")?;
        let approved = load(db, &other).map_err(store)?.and_then(|state| state.approved);
        for one in approved.and_then(|approved| approved.apps).iter().flatten() {
            count += 1;
            taken.extend(one.1.app.ports.iter().map(|port| port.host));
        }
    }
    if count > deploy::MAX_APPS {
        return Err("reconcile.too_many_apps".into());
    }
    for port in apps.values().flat_map(|one| &one.app.ports) {
        if !taken.insert(port.host) {
            return Err(format!("reconcile.port_taken {}", port.host));
        }
    }
    Ok(())
}

fn routes_of(body: &Map<String, Value>) -> Option<Routes> {
    body.get("routes").map_or(Some(Routes::new()), |routes| Routes::deserialize(routes).ok())
}

fn proxied(routes: &Routes) -> BTreeMap<String, porthmos_manifest::Route> {
    let one = |route: &Route| porthmos_manifest::Route {
        app: route.app.clone(),
        port: route.port,
        tls: match route.tls {
            Tls::Auto => ProxyTls::Auto,
            Tls::Off => ProxyTls::Off,
        },
    };
    routes.iter().map(|(host, route)| (host.clone(), one(route))).collect()
}

/// By the proxy module's own rules.
fn refused(routes: &BTreeMap<String, porthmos_manifest::Route>) -> Result<(), String> {
    porthmos_module_proxy::caddyfile(routes)
        .map(drop)
        .map_err(|error| format!("{} {}", error.code, error.affects).trim_end().to_owned())
}

fn load(db: &Connection, project: &str) -> Result<Option<State>, Error> {
    let query = "SELECT state FROM reconcile WHERE project = ?1";
    let state: Option<String> = db.query_row(query, [project], |row| row.get(0)).optional().map_err(failed)?;
    state.map(|state| serde_json::from_str(&state).map_err(failed)).transpose()
}

fn save(db: &Connection, project: &str, state: &State) -> Result<(), Error> {
    let state = serde_json::to_string(state).map_err(failed)?;
    db.execute("INSERT OR REPLACE INTO reconcile (project, state) VALUES (?1, ?2)", [project, &state])
        .map_err(failed)?;
    Ok(())
}

fn begin(db: &mut Connection) -> Result<Transaction<'_>, Error> {
    db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)
}

/// Takes in what the module reported and the proxy said, plans anew and returns what there is to tell.
fn step(db: &mut Connection, polls: Vec<Vec<u8>>, served: Option<&Served>, now: i64) -> Result<Vec<Event>, Error> {
    let change = begin(db)?;
    let entries = entries(&change)?;
    let mut said: BTreeMap<String, Polled> = BTreeMap::new();
    for line in polls {
        match serde_json::from_slice::<Polled>(&line) {
            Ok(polled) => drop(said.insert(polled.project.clone(), polled)),
            // Not the line itself: it could forge lines in our log.
            Err(_) => tracing::warn!("a report of the repo module cannot be read"),
        }
    }
    let watched: Vec<String> = {
        let mut query = change.prepare("SELECT project FROM reconcile").map_err(failed)?;
        let rows = query.query_map([], |row| row.get(0)).map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)?
    };
    for gone in watched.iter().filter(|project| !entries.contains_key(*project)) {
        // A row with apps stays, so that what was approved is still known if the entry comes back.
        match load(&change, gone)? {
            Some(state) if !apps::idle(&state) => {
                let kept = State { environment: state.environment, approved: state.approved, ..State::default() };
                save(&change, gone, &kept)?;
            }
            _ => drop(change.execute("DELETE FROM reconcile WHERE project = ?1", [gone]).map_err(failed)?),
        }
    }
    let current = digest(&control::routes(&change)?);
    let mut events = Vec::new();
    for (project, repo) in &entries {
        let stored = load(&change, project)?;
        let mut state = stored.clone().unwrap_or_default();
        let mut invalid = false;
        if let Some(polled) = said.remove(project) {
            state.polled_at = now;
            if believable(&polled) {
                state.polled = Some(polled);
            } else {
                invalid = true;
            }
        }
        state.environment = repo.environment.clone().unwrap_or_default();
        if let Some(polled) = &state.polled {
            match plan(&change, project, repo, polled, state.approved.as_ref()) {
                Ok(planned) => (state.pending, state.error) = (planned.map(|(plan, _)| plan), polled.error.clone()),
                Err(code) => (state.pending, state.error) = (None, Some(code)),
            }
        } else if !invalid && stored.is_none() {
            // Nothing heard of it yet.
            continue;
        }
        if invalid {
            state.error = Some("reconcile.invalid".into());
        }
        if let (Some(approved), Some(served)) = (&mut state.approved, served)
            && served.digest == current
            && approved.state != Stage::Applied
            && approved.waiting.is_none()
            && approved.error.as_deref() != Some("reconcile.stale")
            && approved.apps.iter().flatten().all(|(_, one)| one.state == Step::Applied)
            && approved.blueprints.values().all(|one| one.state == Step::Applied)
        {
            approved.state = if served.failure.is_none() { Stage::Applied } else { Stage::Failed };
            approved.error = served.failure.clone();
        }
        if stored.as_ref() != Some(&state) {
            tell(project, stored.as_ref(), &state, &mut events);
            save(&change, project, &state)?;
        }
    }
    change.commit().map_err(failed)?;
    Ok(events)
}

/// An event for each thing that is new.
fn tell(project: &str, old: Option<&State>, new: &State, events: &mut Vec<Event>) {
    let mut event = |kind: &str, what: &str| {
        // Cut to what an event can hold.
        let about = format!("{project} {what}").chars().take(200).collect();
        events.push(Event { source: "node".into(), kind: kind.into(), about });
    };
    if let Some(plan) = &new.pending
        && old.and_then(|old| old.pending.as_ref()).map(|plan| &plan.id) != Some(&plan.id)
    {
        event("reconcile.pending", &plan.id);
    }
    if let Some(error) = &new.error
        && old.and_then(|old| old.error.as_ref()) != Some(error)
    {
        event("reconcile.failed", error);
    }
    if let Some(approved) = &new.approved
        && old.and_then(|old| old.approved.as_ref()).map(|old| old.state) != Some(approved.state)
    {
        match approved.state {
            Stage::Applied => event("reconcile.applied", &approved.plan),
            Stage::Failed => event("reconcile.failed", approved.error.as_deref().unwrap_or_default()),
            Stage::Applying => {}
        }
    }
}

/// The pending plan `id`, if it still says what it said: made again from what is here now.
fn pending(change: &Connection, id: &str) -> Result<(String, State, Plan, Change), Error> {
    let projects: Vec<String> = {
        let mut query = change.prepare("SELECT project FROM reconcile").map_err(failed)?;
        let rows = query.query_map([], |row| row.get(0)).map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)?
    };
    let mut found = None;
    for project in projects {
        if let Some(state) = load(change, &project)?
            && state.pending.as_ref().is_some_and(|plan| plan.id == id)
        {
            found = Some((project, state));
        }
    }
    let Some((project, state)) = found else {
        return Err(Error::new("node.reconcile_no_plan").cause("no plan of this id is pending: see `status`"));
    };
    let stale = |why: String| Error::new("node.reconcile_stale").cause(why);
    let repo = entries(change)?.remove(&project).ok_or_else(|| stale("the repository entry is gone".into()))?;
    let polled = state.polled.as_ref().ok_or_else(|| stale("nothing was read".into()))?;
    let (plan, made) = plan(change, &project, &repo, polled, state.approved.as_ref())
        .map_err(stale)?
        .filter(|(plan, _)| plan.id == id)
        .ok_or_else(|| stale("the repository or this server has changed since: see `status`".into()))?;
    Ok((project, state, plan, made))
}

/// What root is shown of the pending plan `id`, and what is stored if root approves it (see `approval`).
pub fn statement(db: &mut Connection, id: &str) -> Result<approval::Record, Error> {
    let change = begin(db)?;
    let (project, state, plan, made) = pending(&change, id)?;
    let environment = state.polled.map(|polled| polled.environment).unwrap_or_default();
    // Only what is still to be run: what has run is not allowed to run again.
    let to_run = made.blueprints.into_values().filter(|one| one.state != apps::Step::Applied);
    let approved = |one: Deployed| approval::Approved { app: one.app, secrets: one.secrets };
    Ok(approval::Record {
        project,
        environment,
        plan: plan.id,
        approved_at: String::new(),
        blueprints: to_run.map(|one| (one.name, one.version)).collect(),
        apps: made.apps.into_iter().flatten().map(|(name, one)| (name, approved(one))).collect(),
        remove: made.remove.into_keys().collect(),
    })
}

/// Applies the pending plan `id`. Returns the revision of the desired state. The two root services run only
/// what `approval` has recorded of it, whoever calls this.
pub fn approve(db: &mut Connection, log: &AuditLog, by: &Subject, id: &str) -> Result<u64, Error> {
    let change = begin(db)?;
    let (project, mut state, plan, made) = pending(&change, id)?;
    let polled = state.polled.as_ref().ok_or_else(|| Error::new("node.reconcile_stale"))?;
    let name = format!("{project}/{}", polled.environment);
    // With apps to bring up first, the entry is written by `apps` when they are there.
    let defer = !plan.blueprints.is_empty()
        || !(plan.apps_added.is_empty() && plan.apps_changed.is_empty() && plan.apps_removed.is_empty())
        || state.approved.as_ref().is_some_and(|approved| approved.waiting.is_some());
    let query = "SELECT body FROM item WHERE kind = 'desired' AND name = ?1";
    let before: Option<String> = change.query_row(query, [&name], |row| row.get(0)).optional().map_err(failed)?;
    let (revision, waiting) = if defer {
        let waiting = Waiting { by: by.clone(), before, after: made.body };
        (control::revision(&change)?, Some(waiting))
    } else {
        (control::change_in(&change, log, by, Kind::Desired, &name, Some(&made.body))?, None)
    };
    state.approved = Some(Approved {
        plan: plan.id,
        commit: plan.commit.clone(),
        routes: made.routes,
        state: Stage::Applying,
        error: None,
        environment: polled.environment.clone(),
        apps: made.apps,
        remove: made.remove,
        blueprints: made.blueprints,
        waiting,
    });
    state.pending = None;
    save(&change, &project, &state)?;
    let payload = json!({ "subject": by.label(), "resource": name, "plan": id, "commit": plan.commit });
    handler::append(log, by, "node.reconcile_approve", Outcome::Ok, payload)?;
    change.commit().map_err(failed)?;
    Ok(revision)
}

/// Each polled project's part of `control status`.
pub fn status(db: &Connection) -> Result<Map<String, Value>, Error> {
    let mut query = db.prepare("SELECT project, state FROM reconcile ORDER BY project").map_err(failed)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(failed)?;
    let mut projects = Map::new();
    for row in rows {
        let (project, state) = row.map_err(failed)?;
        let state: State = serde_json::from_str(&state).map_err(failed)?;
        // The entry was edited by hand after the last approval.
        // Not after a blueprint that failed: nothing of that approval was written.
        let written = |approved: &&Approved| {
            approved.waiting.is_none() && approved.blueprints.values().all(|one| one.state == Step::Applied)
        };
        let drifted = match state.approved.as_ref().filter(written) {
            Some(approved) => {
                let query = "SELECT body FROM item WHERE kind = 'desired' AND name = ?1";
                let name = format!("{project}/{}", state.environment);
                let body: Option<String> = db.query_row(query, [name], |row| row.get(0)).optional().map_err(failed)?;
                let body = body.map(|body| serde_json::from_str(&body).map_err(failed)).transpose()?;
                let body: Map<String, Value> = body.unwrap_or_default();
                let apps = approved.apps.as_ref().filter(|apps| !apps.is_empty());
                let apps: Option<BTreeMap<&String, &App>> =
                    apps.map(|apps| apps.iter().map(|(name, one)| (name, &one.app)).collect());
                let apps = apps.map(serde_json::to_value).transpose().map_err(failed)?;
                routes_of(&body).as_ref() != Some(&approved.routes)
                    || approved.apps.is_some() && body.get("apps") != apps.as_ref()
            }
            None => false,
        };
        let commit = state.polled.as_ref().and_then(|polled| polled.commit.as_deref());
        let mut approved = serde_json::to_value(&state.approved).map_err(failed)?;
        // A desired body of its own: shown as `desired` once it is written.
        if let Some(approved) = approved.as_object_mut() {
            approved.remove("waiting");
        }
        let apps = approved.get_mut("apps").and_then(Value::as_object_mut);
        apps.into_iter().flat_map(|apps| apps.values_mut()).for_each(|one| control::env_names(one.get_mut("app")));
        let one = json!({
            "environment": state.environment, "last_poll": state.polled_at, "commit": commit,
            "pending": state.pending, "approved": approved, "error": state.error, "drifted": drifted,
        });
        projects.insert(project, one);
    }
    Ok(projects)
}

/// Runs for as long as the Node does.
pub async fn run(database: Arc<Mutex<Connection>>, bus: Bus) {
    let mut events = bus.subscribe();
    let mut ticks = interval(EVERY);
    let mut served = None;
    loop {
        tokio::select! {
            event = events.recv() => match event {
                Ok(event) if event.source == PROXY && event.kind == SERVED => {
                    served = Some(Served { digest: event.about, failure: None });
                }
                Ok(event) if event.source == PROXY && event.kind == UNSERVED => {
                    let (digest, code) = event.about.split_once(' ').unwrap_or((&event.about, "proxy.refused"));
                    served = Some(Served { digest: digest.into(), failure: Some(code.into()) });
                }
                Ok(_) | Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => return,
            },
            _ = ticks.tick() => {
                let now = chrono::Utc::now().timestamp();
                let mut db = database.lock().expect("no holder of the lock panics");
                match step(&mut db, bus.take_polled(), served.as_ref(), now) {
                    // Nobody listening is not a failure.
                    Ok(events) => events.into_iter().for_each(|event| drop(bus.send(event))),
                    Err(error) => tracing::warn!("cannot reconcile: {error}"),
                }
            }
        }
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use porthmos_module_repo::{Route, Tls};

    use super::*;
    use crate::{secrets::Secrets, store};

    struct Node {
        dir: tempfile::TempDir,
        db: Connection,
        log: AuditLog,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
            // Of its own, as the secret store puts its key in a folder beside the database's.
            std::fs::create_dir(dir.path().join("data")).unwrap();
            std::fs::set_permissions(dir.path().join("data"), PermissionsExt::from_mode(0o700)).unwrap();
            let db = store::open(&dir.path().join("data/node.db"), store::MIGRATIONS).unwrap();
            let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
            let mut node = Self { dir, db, log };
            node.watch("shop");
            node
        }

        fn set(&mut self, kind: Kind, name: &str, body: Option<&str>) {
            control::change(&mut self.db, &self.log, &Subject::user("root"), kind, name, body).unwrap();
        }

        fn secrets(&self) -> Arc<Secrets> {
            Arc::new(Secrets::open(&self.dir.path().join("data/node.db"), self.log.clone()).unwrap())
        }

        fn watch(&mut self, project: &str) {
            let body = format!(
                r#"{{"url":"ssh://git@h/{project}","branch":"main","host_key":"ssh-ed25519 AAAA",
                "key":"secret://node/repo/{project}","environment":"prod","host":"web1"}}"#
            );
            self.set(Kind::Repo, project, Some(&body));
        }

        fn step(&mut self, polls: &[Polled], served: Option<&Served>) -> Vec<String> {
            let polls = polls.iter().map(|polled| serde_json::to_vec(polled).unwrap()).collect();
            let events = step(&mut self.db, polls, served, 1000).unwrap();
            events.into_iter().map(|event| format!("{} {}", event.kind, event.about)).collect()
        }

        fn approve(&mut self, plan: &str) -> Result<u64, Error> {
            approve(&mut self.db, &self.log, &Subject::user("root"), plan)
        }

        fn status(&self, project: &str) -> Value {
            Value::Object(status(&self.db).unwrap())[project].clone()
        }

        fn plan(&self, project: &str) -> String {
            self.status(project)["pending"]["id"].as_str().expect("a plan is pending").to_owned()
        }

        fn desired(&self) -> Option<String> {
            let query = "SELECT body FROM item WHERE kind = 'desired' AND name = 'shop/prod'";
            self.db.query_row(query, [], |row| row.get(0)).optional().unwrap()
        }

        /// What the proxy would announce, having taken the routes as they are now.
        fn served(&self, failure: Option<&str>) -> Served {
            Served { digest: digest(&control::routes(&self.db).unwrap()), failure: failure.map(Into::into) }
        }
    }

    fn polled(project: &str, commit: char, routes: &[(&str, u16)]) -> Polled {
        let route = |port: u16| Route { app: "web".into(), port: port.try_into().unwrap(), tls: Tls::Auto };
        Polled {
            project: project.into(),
            url: format!("ssh://git@h/{project}"),
            branch: "main".into(),
            environment: "prod".into(),
            host: "web1".into(),
            commit: Some(commit.to_string().repeat(40)),
            routes: Some(routes.iter().map(|&(host, port)| (host.into(), route(port))).collect()),
            apps: BTreeMap::new(),
            blueprints: BTreeMap::new(),
            not_applied: vec!["app/web".into()],
            error: None,
        }
    }

    #[test]
    fn nothing_is_applied_until_the_plan_is_approved() {
        let mut node = Node::new();
        node.set(Kind::Desired, "shop/prod", Some(r#"{"replicas":2}"#));
        let shop = polled("shop", 'a', &[("a.example.com", 8080)]);
        let events = node.step(std::slice::from_ref(&shop), None);
        let plan = node.plan("shop");
        assert_eq!(events, [format!("reconcile.pending shop {plan}")]);
        let pending = &node.status("shop")["pending"];
        assert_eq!(pending["added"]["a.example.com"]["port"], 8080);
        assert_eq!(pending["not_applied"][0], "app/web");
        assert_eq!(node.desired().unwrap(), r#"{"replicas":2}"#);
        // The same poll again says nothing new, and keeps the id.
        assert!(node.step(std::slice::from_ref(&shop), None).is_empty());
        assert_eq!(node.plan("shop"), plan);

        assert_eq!(node.approve("0000000000000000").unwrap_err().code, "node.reconcile_no_plan");
        node.approve(&plan).unwrap();
        assert_eq!(node.desired().unwrap(), r#"{"replicas":2,"routes":{"a.example.com":{"app":"web","port":8080}}}"#);
        assert_eq!(node.status("shop")["approved"]["state"], "applying");
        assert_eq!(node.status("shop")["pending"], Value::Null);
        assert_eq!(node.approve(&plan).unwrap_err().code, "node.reconcile_no_plan", "once");
        let audit = std::fs::read_to_string(node.dir.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("node.reconcile_approve") && audit.contains(&plan));

        // Applied only once the proxy says it serves these very routes.
        let other = Served { digest: "old".into(), failure: None };
        assert!(node.step(&[], Some(&other)).is_empty());
        let served = node.served(None);
        assert_eq!(node.step(&[], Some(&served)), [format!("reconcile.applied shop {plan}")]);
        assert!(node.step(&[], Some(&served)).is_empty());
        assert_eq!(node.status("shop")["approved"]["state"], "applied");
        assert_eq!(node.status("shop")["drifted"], false);

        node.set(Kind::Desired, "shop/prod", Some("{}"));
        assert_eq!(node.status("shop")["drifted"], true);
    }

    /// The id is all an approval names: too short and a second set of contents with the same one can be made.
    #[test]
    fn a_plan_is_named_by_its_whole_hash_and_its_event_still_fits() {
        let mut node = Node::new();
        // The longest project name there is.
        let project = "p".repeat(63);
        node.watch(&project);
        let events = node.step(&[polled(&project, 'a', &[("a.example.com", 8080)])], None);
        let plan = node.plan(&project);
        assert_eq!(plan.len(), 64, "{plan}");
        assert_eq!(events, [format!("reconcile.pending {project} {plan}")]);
        assert!(format!("{project} {plan}").len() <= porthmos_api::MAX_TEXT_BYTES);
        node.approve(&plan).unwrap();
    }

    #[test]
    fn a_refusal_by_the_proxy_fails_the_plan() {
        let mut node = Node::new();
        node.step(&[polled("shop", 'a', &[("a.example.com", 8080)])], None);
        let plan = node.plan("shop");
        node.approve(&plan).unwrap();
        let served = node.served(Some("proxy.caddy_refused"));
        assert_eq!(node.step(&[], Some(&served)), ["reconcile.failed shop proxy.caddy_refused"]);
        assert_eq!(node.status("shop")["approved"]["state"], "failed");
        assert_eq!(node.status("shop")["pending"], Value::Null, "not planned again by itself");
    }

    #[test]
    fn an_approval_binds_to_the_commit_and_to_what_the_server_holds() {
        let mut node = Node::new();
        node.step(&[polled("shop", 'a', &[("a.example.com", 8080)])], None);
        let first = node.plan("shop");
        // A newer commit with the very same routes.
        node.step(&[polled("shop", 'b', &[("a.example.com", 8080)])], None);
        assert_eq!(node.approve(&first).unwrap_err().code, "node.reconcile_no_plan");
        // The entry is changed by hand after the plan was shown: the stored id no longer holds.
        let second = node.plan("shop");
        node.set(Kind::Desired, "shop/prod", Some(r#"{"replicas":3}"#));
        assert_eq!(node.approve(&second).unwrap_err().code, "node.reconcile_stale");
        assert_eq!(node.desired().unwrap(), r#"{"replicas":3}"#);
        node.step(&[], None);
        let third = node.plan("shop");
        assert_ne!(third, second);
        // The repository entry is changed: what was read under the old one is not applied.
        node.set(
            Kind::Repo,
            "shop",
            Some(
                r#"{"url":"ssh://git@h/shop","branch":"main","host_key":"ssh-ed25519 AAAA",
                "key":"secret://node/repo/shop","environment":"prod","host":"web2"}"#,
            ),
        );
        assert_eq!(node.approve(&third).unwrap_err().code, "node.reconcile_stale");
        node.set(Kind::Repo, "shop", None);
        assert_eq!(node.approve(&third).unwrap_err().code, "node.reconcile_stale");
        node.step(&[], None);
        assert_eq!(node.status("shop"), Value::Null);
    }

    #[test]
    fn an_approval_is_held_to_the_limit_of_desired_entries() {
        let mut node = Node::new();
        node.step(&[polled("shop", 'a', &[("a.example.com", 8080)])], None);
        let plan = node.plan("shop");
        let fill = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000)
                    INSERT INTO item (kind, name, body, revision) SELECT 'desired', i, '{}', 1 FROM n";
        node.db.execute(fill, []).unwrap();
        assert_eq!(node.approve(&plan).unwrap_err().code, "node.control_invalid");
        assert_eq!(node.desired(), None);
        assert_eq!(node.plan("shop"), plan, "still pending");
    }

    #[test]
    fn a_conflicting_or_refused_set_fails_at_plan_time() {
        let mut node = Node::new();
        node.set(Kind::Desired, "blog/prod", Some(r#"{"routes":{"a.example.com":{"app":"b","port":81}}}"#));
        let events = node.step(&[polled("shop", 'a', &[("a.example.com", 8080)])], None);
        assert_eq!(events, ["reconcile.failed shop reconcile.host_taken a.example.com"]);
        assert_eq!(node.status("shop")["pending"], Value::Null);
        for (commit, host, port, code) in
            [('b', "b.example.com", 2019, "proxy.route_port b.example.com"), ('c', "b {", 8080, "proxy.route_host b {")]
        {
            let events = node.step(&[polled("shop", commit, &[(host, port)])], None);
            assert_eq!(events, [format!("reconcile.failed shop {code}")]);
        }
        // A conflict that appears after the plan was shown stops the approval.
        node.step(&[polled("shop", 'd', &[("c.example.com", 8080)])], None);
        let plan = node.plan("shop");
        node.set(Kind::Desired, "blog/prod", Some(r#"{"routes":{"c.example.com":{"app":"b","port":81}}}"#));
        assert_eq!(node.approve(&plan).unwrap_err().code, "node.reconcile_stale");
        assert_eq!(node.desired(), None);
    }

    #[test]
    fn what_the_module_says_is_not_taken_on_trust_and_a_bad_commit_drops_the_plan() {
        let mut node = Node::new();
        node.step(&[polled("shop", 'a', &[("a.example.com", 8080)])], None);
        // A project that no entry watches, and nonsense.
        assert!(node.step(&[polled("evil", 'a', &[("e.example.com", 80)])], None).is_empty());
        assert!(step(&mut node.db, vec![b"nonsense".to_vec()], None, 0).unwrap().is_empty());
        let mut forged = polled("shop", 'b', &[]);
        forged.not_applied = vec!["x\nforged".into()];
        assert_eq!(node.step(&[forged], None), ["reconcile.failed shop reconcile.invalid"]);
        // Unreachable: the plan stays. Invalid manifest: it goes.
        let mut unreachable = polled("shop", 'a', &[("a.example.com", 8080)]);
        unreachable.error = Some("repo.unreachable".into());
        node.step(std::slice::from_ref(&unreachable), None);
        let plan = node.plan("shop");
        let mut invalid = polled("shop", 'c', &[]);
        (invalid.routes, invalid.error) = (None, Some("repo.invalid".into()));
        assert_eq!(node.step(&[invalid], None), ["reconcile.failed shop repo.invalid"]);
        assert_eq!(node.approve(&plan).unwrap_err().code, "node.reconcile_no_plan");
    }

    #[test]
    fn taking_every_route_away_is_planned_and_an_unchanged_set_is_not() {
        let mut node = Node::new();
        assert!(node.step(&[polled("shop", 'a', &[])], None).is_empty());
        node.set(
            Kind::Desired,
            "shop/prod",
            Some(r#"{"routes":{"a.example.com":{"app":"web","port":8000,"tls":"auto"}}}"#),
        );
        assert!(
            node.step(&[polled("shop", 'a', &[("a.example.com", 8000)])], None).iter().all(|e| !e.contains("pending"))
        );
        node.step(&[polled("shop", 'b', &[])], None);
        assert_eq!(node.status("shop")["pending"]["removed"]["a.example.com"]["port"], 8000);
        let plan = node.plan("shop");
        node.approve(&plan).unwrap();
        assert_eq!(node.desired().unwrap(), "{}");
    }

    /// A stand-in for porthmos-deploy: it fails an image whose name says so, and keeps what it was asked.
    fn service(dir: &std::path::Path) -> (std::path::PathBuf, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let path = dir.join("deploy.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let kept = asked.clone();
        tokio::spawn(async move {
            // An app to build is missing its image once for each of the two approvals of the test that builds.
            let mut missed = 0;
            loop {
                let mut stream = BufReader::new(listener.accept().await.unwrap().0);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                let image = request["app"]["image"].as_str().unwrap_or_default();
                // Asked as `porthmos-blueprints`: what has no operation.
                if request["operation"].is_null() {
                    let (name, version) = (request["name"].as_str().unwrap(), &request["version"]);
                    assert_eq!(request.as_object().unwrap().len(), 4, "a project, a name, a version and the plan");
                    kept.lock().unwrap().push(format!("blueprint {name}@{version}"));
                    let reply = if name == "k3s-server" {
                        r#"{"failed":{"code":"blueprint.command_failed step k3s-service action","changed":["k3s-binary"]}}"#
                    } else {
                        r#"{"done":["one"]}"#
                    };
                    stream.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                    continue;
                }
                let name = request["name"].as_str().unwrap_or_default();
                let operation = request["operation"].as_str().unwrap();
                let secrets: String = request["secrets"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(key, one)| format!(" {key}={}@{}", one["value"].as_str().unwrap(), one["version"]))
                    .collect();
                kept.lock().unwrap().push(format!("{operation} {name} {image}{secrets}").trim_end().to_owned());
                let missing = operation == "apply" && request["app"]["build"].is_object() && missed < 2;
                missed += u8::from(missing);
                let reply = match image.contains("bad") {
                    true => r#"{"error":"deploy.start_failed"}"#,
                    false if missing => r#"{"error":"deploy.image_missing"}"#,
                    false => r#"{"done":true}"#,
                };
                stream.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
            }
        });
        (path, asked)
    }

    fn with_apps(commit: char, apps: &[(&str, Option<(&str, u16)>)], routes: &[(&str, &str, u16)]) -> Polled {
        let mut polled = polled("shop", commit, &[]);
        polled.not_applied = Vec::new();
        let app = |&(image, host): &(&str, u16)| App {
            image: image.into(),
            ports: vec![Port { host: host.try_into().unwrap(), container: 80.try_into().unwrap() }],
            env: [("TOKEN".into(), "hunter2".into())].into(),
            ..App::default()
        };
        polled.apps = apps.iter().map(|(name, one)| ((*name).to_owned(), one.as_ref().map(app))).collect();
        let route = |app: &str, port: u16| Route { app: app.into(), port: port.try_into().unwrap(), tls: Tls::Auto };
        polled.routes = Some(routes.iter().map(|&(host, app, port)| (host.into(), route(app, port))).collect());
        polled
    }

    /// Carries out all that is approved, and gives the events.
    async fn drive(node: Node, socket: &std::path::Path) -> (Node, Vec<String>) {
        let secrets = node.secrets();
        let events = Mutex::new(Vec::new());
        let send = |event: Event| events.lock().unwrap().push(format!("{} {}", event.kind, event.about));
        let mut driver = apps::Driver::default();
        let sockets = Sockets { deploy: socket.into(), blueprints: socket.into() };
        while driver.turn(&secrets, &node.log, &sockets, &send).await.ok().expect("the service answers") {}
        (node, events.into_inner().unwrap())
    }

    /// Every entry of `apps`, asked one to a page.
    fn reported(node: &Node) -> Vec<Value> {
        let (mut entries, mut after) = (Vec::new(), None);
        loop {
            let (page, next) = report::page(&node.db, after.as_ref(), 1).unwrap();
            assert!(page.len() <= 1);
            entries.extend(page.into_iter().map(|entry| serde_json::to_value(entry).unwrap()));
            assert!(entries.len() < 100, "the pages do not end");
            after = next;
            if after.is_none() {
                return entries;
            }
        }
    }

    fn with_blueprints(mut polled: Polled, blueprints: &[(&str, &str, u32)]) -> Polled {
        let wanted = |&(entry, source, version): &(&str, &str, u32)| {
            (entry.to_owned(), porthmos_module_repo::Blueprint { source: source.into(), version })
        };
        polled.blueprints = blueprints.iter().map(wanted).collect();
        polled
    }

    fn version(name: &str) -> u32 {
        blueprints::builtin(name).unwrap().1.version()
    }

    #[tokio::test]
    async fn blueprints_run_once_approved_before_the_apps_and_the_routes() {
        let mut node = Node::new();
        let (socket, asked) = service(node.dir.path());
        let (caddy, docker) = (version("caddy"), version("docker-host"));
        // By name `a-web` would come first: they run in the order they need each other in.
        let shop = with_blueprints(
            with_apps('a', &[("web", Some(("nginx", 8080)))], &[("a.example.com", "web", 8080)]),
            &[
                ("a-web", "builtin:caddy", caddy),
                ("b-host", "builtin:docker-host", docker),
                ("own", "blueprints/own.toml", 1),
                ("self", "builtin:node", version_of_node()),
                ("old", "builtin:ssh-ca", 999),
            ],
        );
        node.step(std::slice::from_ref(&shop), None);
        let pending = node.status("shop")["pending"].clone();
        assert_eq!(pending["blueprints"].as_object().unwrap().keys().collect::<Vec<_>>(), ["a-web", "b-host"]);
        assert!(!pending["blueprints"]["a-web"]["steps"].as_array().unwrap().is_empty());
        let refused = pending["not_applied"].to_string();
        for why in ["blueprint/own blueprint.own_refused", "blueprint/self blueprint.unknown", "blueprint.version"] {
            assert!(refused.contains(why), "{refused}");
        }
        let (mut node, _) = drive(node, &socket).await;
        assert!(asked.lock().unwrap().is_empty(), "nothing before the approval");

        let plan = node.plan("shop");
        // What root is shown: all that the two services will be asked.
        let record = statement(&mut node.db, &plan).unwrap();
        let named = [("caddy".to_owned(), caddy), ("docker-host".to_owned(), docker)];
        assert_eq!(record.blueprints, named.into());
        assert_eq!(record.apps["web"].app.image, "nginx");
        node.approve(&plan).unwrap();
        assert_eq!(node.desired(), None);
        // Nothing new to plan while they run.
        node.step(std::slice::from_ref(&shop), None);
        assert_eq!(node.status("shop")["pending"], Value::Null);
        let (mut node, _) = drive(node, &socket).await;
        let order = [format!("blueprint docker-host@{docker}"), format!("blueprint caddy@{caddy}")];
        assert_eq!(asked.lock().unwrap()[..2], order);
        assert!(asked.lock().unwrap()[2].starts_with("apply web nginx"));
        assert!(node.desired().unwrap().contains("a.example.com"));
        let served = node.served(None);
        node.step(&[], Some(&served));
        let approved = node.status("shop")["approved"].clone();
        assert_eq!(
            (approved["state"].as_str(), &approved["blueprints"]["a-web"]["changed"][0]),
            (Some("applied"), &Value::from("one"))
        );
        assert_eq!(node.status("shop")["pending"], Value::Null, "not run again");
        // A later plan keeps them out of what is allowed to run.
        let next = with_blueprints(
            with_apps('b', &[("web", Some(("nginx:2", 8080)))], &[("a.example.com", "web", 8080)]),
            &[("a-web", "builtin:caddy", caddy), ("b-host", "builtin:docker-host", docker)],
        );
        node.step(std::slice::from_ref(&next), None);
        let plan = node.plan("shop");
        assert!(statement(&mut node.db, &plan).unwrap().blueprints.is_empty());
    }

    fn version_of_node() -> u32 {
        porthmos_blueprint::Blueprint::parse(porthmos_blueprint::NODE).unwrap().version()
    }

    #[tokio::test]
    async fn a_failed_blueprint_stops_the_approval_and_reverts_nothing() {
        let mut node = Node::new();
        let (socket, asked) = service(node.dir.path());
        let shop = with_blueprints(
            with_apps('a', &[("web", Some(("nginx", 8080)))], &[("a.example.com", "web", 8080)]),
            &[("k", "builtin:k3s-server", version("k3s-server")), ("z", "builtin:argocd", version("argocd"))],
        );
        node.step(std::slice::from_ref(&shop), None);
        let plan = node.plan("shop");
        node.approve(&plan).unwrap();
        let (mut node, events) = drive(node, &socket).await;
        assert_eq!(asked.lock().unwrap().len(), 1, "nothing after it");
        assert_eq!(events, ["reconcile.failed shop blueprint.command_failed step k3s-service action"]);
        assert_eq!(node.desired(), None);
        let status = node.status("shop");
        assert_eq!(status["approved"]["state"], "failed");
        assert_eq!(status["approved"]["blueprints"]["k"]["changed"][0], "k3s-binary");
        assert_eq!(status["approved"]["blueprints"]["z"]["error"], "reconcile.not_run");
        assert_eq!(status["approved"]["apps"]["web"]["error"], "reconcile.not_run");
        assert_eq!(status["drifted"], false);
        // The proxy's word changes nothing about it, and it is offered again, not run again.
        let served = node.served(None);
        node.step(std::slice::from_ref(&shop), Some(&served));
        assert_eq!(node.status("shop")["approved"]["state"], "failed");
        assert!(node.status("shop")["pending"]["blueprints"]["k"].is_object());
        let (_, events) = drive(node, &socket).await;
        assert!(events.is_empty() && asked.lock().unwrap().len() == 1);
    }

    #[tokio::test]
    async fn apps_run_only_once_approved_and_before_their_routes() {
        let mut node = Node::new();
        let (socket, asked) = service(node.dir.path());
        // What an operator can write starts nothing.
        node.set(Kind::Desired, "shop/prod", Some(r#"{"apps":{"evil":{"image":"evil"}}}"#));
        let (mut node, _) = drive(node, &socket).await;
        let one = with_apps('a', &[("web", Some(("nginx:1", 8080))), ("db", None)], &[("a.example.com", "web", 8080)]);
        node.step(std::slice::from_ref(&one), None);
        let (mut node, _) = drive(node, &socket).await;
        assert!(asked.lock().unwrap().is_empty());
        let pending = node.status("shop")["pending"].clone();
        assert_eq!(
            pending["apps_added"]["web"],
            json!({"image":"nginx:1","ports":[{"host":8080,"container":80}],"env":["TOKEN"]})
        );
        assert!(!pending.to_string().contains("hunter2"));
        assert_eq!(pending["warnings"].as_array().unwrap().len(), 1);
        let shown = reported(&node);
        assert_eq!(shown[0]["plan"], pending["id"]);
        assert_eq!(shown[1]["name"], "web");
        assert_eq!(shown[1]["state"], Value::Null);
        assert_eq!(shown[1]["pending"]["change"], "added");
        assert_eq!(shown[1]["pending"]["spec"]["env"], json!(["TOKEN"]));

        node.approve(&node.plan("shop")).unwrap();
        assert!(!node.desired().unwrap().contains("routes"), "not before the app");
        node.step(std::slice::from_ref(&one), None);
        assert_eq!(node.status("shop")["pending"], Value::Null);
        let (mut node, events) = drive(node, &socket).await;
        assert_eq!(*asked.lock().unwrap(), ["apply web nginx:1"]);
        assert_eq!(events, ["deploy.applied shop web"]);
        assert!(node.desired().unwrap().contains("a.example.com"));
        let served = node.served(None);
        node.step(std::slice::from_ref(&one), Some(&served));
        let status = node.status("shop");
        assert_eq!((&status["approved"]["state"], &status["drifted"]), (&json!("applied"), &json!(false)));
        assert_eq!(status["pending"], Value::Null);
        assert_eq!(status["approved"]["apps"]["web"]["state"], "applied");
        assert!(!status.to_string().contains("hunter2"), "names only");

        // A new image that does not start: the old route stays, the new one is not written, and it is planned again.
        let two = with_apps(
            'b',
            &[("web", Some(("bad:2", 8080))), ("api", Some(("bad:1", 9000)))],
            &[("a.example.com", "web", 8080), ("b.example.com", "api", 9000)],
        );
        node.step(std::slice::from_ref(&two), None);
        let plan = node.plan("shop");
        node.approve(&plan).unwrap();
        let (mut node, events) = drive(node, &socket).await;
        assert_eq!(events[0], "deploy.failed shop api deploy.start_failed");
        assert!(!node.desired().unwrap().contains("b.example.com"));
        node.step(std::slice::from_ref(&two), None);
        let status = node.status("shop");
        assert_eq!(status["approved"]["state"], "failed");
        assert_eq!(status["pending"]["apps_changed"].as_object().unwrap().len(), 2, "one try for each approval");
        let shown = reported(&node);
        assert_eq!((&shown[0]["approved"], &shown[1]["name"]), (&json!("failed"), &json!("api")));
        assert_eq!((&shown[1]["state"], &shown[1]["code"]), (&json!("failed"), &json!("deploy.start_failed")));
        assert_eq!(shown[1]["pending"]["change"], "changed");
        assert!(!json!(shown).to_string().contains("hunter2"), "names only");
        assert_eq!(asked.lock().unwrap().len(), 3);

        // Gone from the manifest, taken away once approved; first what holds a port a new one needs.
        asked.lock().unwrap().clear();
        let three = with_apps('c', &[("site", Some(("nginx:3", 8080)))], &[]);
        node.step(std::slice::from_ref(&three), None);
        assert_eq!(node.status("shop")["pending"]["apps_removed"], json!(["api", "web"]));
        let plan = node.plan("shop");
        let record = statement(&mut node.db, &plan).unwrap();
        assert_eq!(record.remove, ["prod/api".to_owned(), "prod/web".to_owned()].into());
        assert_eq!(record.apps.keys().collect::<Vec<_>>(), ["site"]);
        node.approve(&plan).unwrap();
        let (node, _) = drive(node, &socket).await;
        assert_eq!(*asked.lock().unwrap(), ["remove web", "apply site nginx:3", "remove api"]);
        assert!(!node.desired().unwrap().contains("routes"));
    }

    /// A stand-in for what porthmos-deploy says of a build, which gives each answer to one build, in order.
    fn builder(dir: &std::path::Path, answers: &'static [&str]) -> std::path::PathBuf {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let path = dir.join("build.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            for answer in answers {
                let mut stream = BufReader::new(listener.accept().await.unwrap().0);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                let request: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(request["operation"], "build");
                assert_eq!((&request["project"], &request["name"]), (&json!("shop"), &json!("web")));
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        path
    }

    #[tokio::test]
    async fn a_missing_image_is_built_and_then_applied() {
        let mut node = Node::new();
        let (socket, _) = service(node.dir.path());
        let build = porthmos_module_repo::Build {
            git: "https://github.com/acme/shop.git".into(),
            commit: "a".repeat(40),
            folder: Some("web".into()),
        };
        let port = Port { host: 8080.try_into().unwrap(), container: 80.try_into().unwrap() };
        let mut polled = with_apps('a', &[], &[("a.example.com", "web", 8080)]);
        let app = App { build: Some(build), ports: vec![port], ..App::default() };
        polled.apps = [("web".to_owned(), Some(app))].into();
        node.step(std::slice::from_ref(&polled), None);
        let pending = node.status("shop")["pending"].clone();
        let shown = format!("build https://github.com/acme/shop.git commit {} folder web", "a".repeat(40));
        assert_eq!(pending["apps_added"]["web"]["image"], shown);
        assert_eq!(pending["warnings"], json!([]));

        // The first build fails and says why; the route is not written.
        node.approve(&node.plan("shop")).unwrap();
        let answers = &["{\"error\":\"build.failed\",\"log\":7}\nno\u{1b}[2J\n", "{\"log\":3}\nok\n"];
        let build_socket = builder(node.dir.path(), answers);
        let folder = node.dir.path().join("builds");
        let database = node.secrets().database();
        let events = Mutex::new(Vec::new());
        let send = |event: Event| events.lock().unwrap().push(format!("{} {}", event.kind, event.about));
        let turn = || builds::turn(&database, &build_socket, &folder, &send);

        let (mut node, _) = drive(node, &socket).await;
        assert_eq!(node.status("shop")["approved"]["apps"]["web"]["state"], "building");
        assert!(!node.desired().unwrap_or_default().contains("a.example.com"), "not before the app");
        assert!(turn().await.ok().unwrap());
        assert!(!turn().await.ok().unwrap(), "one try for each approval");
        assert_eq!(build_log(&folder, "shop", "web").unwrap(), "no[2J\n");
        assert_eq!(build_log(&folder, "shop", "api"), None);
        assert_eq!(*events.lock().unwrap(), ["deploy.failed shop web build.failed"]);

        node.step(std::slice::from_ref(&polled), None);
        node.approve(&node.plan("shop")).unwrap();
        let (node, _) = drive(node, &socket).await;
        assert!(turn().await.ok().unwrap());
        let (mut node, events) = drive(node, &socket).await;
        assert_eq!(events, ["deploy.applied shop web"]);
        assert!(node.desired().unwrap().contains("a.example.com"));
        node.step(&[], None);
        assert_eq!(node.status("shop")["approved"]["apps"]["web"]["state"], "applied");
    }

    #[tokio::test]
    async fn a_secret_reaches_the_service_and_nothing_else() {
        let mut node = Node::new();
        let (socket, asked) = service(node.dir.path());
        let secrets = node.secrets();
        let owner = Subject::user("root");
        let token = "secret://shop/prod/token";
        secrets.set(token, b"s3cr3t-one", &owner).unwrap();
        secrets.set("secret://blog/prod/token", b"not-yours", &owner).unwrap();

        let app = |reference: &str, host: u16| {
            let port = Port { host: host.try_into().unwrap(), container: 80.try_into().unwrap() };
            let env = [("TOKEN".into(), reference.into())].into();
            Some(App { image: "nginx:1".into(), ports: vec![port], env, ..App::default() })
        };
        let mut polled = polled("shop", 'a', &[]);
        polled.apps = [
            ("web".to_owned(), app(token, 8080)),
            ("other".to_owned(), app("secret://blog/prod/token", 8081)),
            ("dev".to_owned(), app("secret://shop/dev/token", 8082)),
            ("unset".to_owned(), app("secret://shop/prod/unset", 8083)),
        ]
        .into();
        node.step(std::slice::from_ref(&polled), None);
        let pending = node.status("shop")["pending"].clone();
        assert_eq!(pending["apps_added"].as_object().unwrap().keys().collect::<Vec<_>>(), ["web"]);
        let refused = ["app/dev deploy.secret_refused", "app/other deploy.secret_refused"];
        assert_eq!(
            pending["not_applied"],
            json!(["app/web", refused[0], refused[1], "app/unset deploy.secret_missing"])
        );
        assert!(pending["warnings"].to_string().contains("TOKEN is secret://shop/prod/token version "));

        // A new value is a new plan: the one that was shown approves nothing.
        let first = node.plan("shop");
        secrets.set(token, b"s3cr3t-two", &owner).unwrap();
        assert_eq!(node.approve(&first).unwrap_err().code, "node.reconcile_stale");
        node.step(&[], None);
        // Bound by version, never by value.
        let plan = node.plan("shop");
        let record = statement(&mut node.db, &plan).unwrap();
        assert!(!serde_json::to_string(&record).unwrap().contains("s3cr3t"));
        assert_eq!(record.apps["web"].secrets.keys().collect::<Vec<_>>(), ["TOKEN"]);
        node.approve(&plan).unwrap();
        // Set again after the approval: the value nobody approved is not deployed.
        secrets.set(token, b"s3cr3t-three", &owner).unwrap();
        let (mut node, events) = drive(node, &socket).await;
        assert_eq!(events[0], "deploy.failed shop web deploy.secret_changed");
        assert!(asked.lock().unwrap().is_empty());

        node.step(&[], None);
        node.approve(&node.plan("shop")).unwrap();
        let (mut node, events) = drive(node, &socket).await;
        assert_eq!(events, ["deploy.applied shop web"]);
        let sent = asked.lock().unwrap().join("\n");
        assert!(sent.starts_with("apply web nginx:1 TOKEN=s3cr3t-three@"), "{sent}");
        node.step(&[], None);
        assert_eq!(node.status("shop")["pending"], Value::Null);

        // Rotated: planned again, once.
        secrets.set(token, b"s3cr3t-four", &owner).unwrap();
        node.step(&[], None);
        assert!(node.status("shop")["pending"]["apps_changed"]["web"].is_object());

        let status = control::status(&mut node.db).unwrap();
        assert_eq!(status["desired"]["shop/prod"]["body"]["apps"]["web"]["env"], json!(["TOKEN"]));
        assert_eq!(status["reconcile"]["shop"]["approved"]["apps"]["web"]["app"]["env"], json!(["TOKEN"]));
        drop((secrets, node.db));
        for file in ["data/node.db", "audit.jsonl"] {
            let kept = std::fs::read(node.dir.path().join(file)).unwrap();
            let kept = String::from_utf8_lossy(&kept);
            assert!(!kept.contains("s3cr3t") && !kept.contains("not-yours"), "{file}");
        }
        assert!(!format!("{status}{events:?}").contains("s3cr3t"));
    }

    #[tokio::test]
    async fn an_app_that_cannot_be_taken_is_left_as_it_runs() {
        let mut node = Node::new();
        let (socket, asked) = service(node.dir.path());
        node.step(&[with_apps('a', &[("web", Some(("nginx:1", 8080)))], &[])], None);
        node.approve(&node.plan("shop")).unwrap();
        let (mut node, _) = drive(node, &socket).await;
        // It now wants a secret, or a port the proxy holds: neither run half nor taken away.
        for (commit, offered) in [('b', None), ('c', Some(("nginx:2", 80)))] {
            node.step(&[with_apps(commit, &[("web", offered)], &[])], None);
            assert_eq!(node.status("shop")["pending"], Value::Null);
        }
        // Two apps on one port is no plan at all.
        let clash = with_apps('d', &[("web", Some(("nginx:1", 8080))), ("api", Some(("nginx:1", 8080)))], &[]);
        node.step(&[clash], None);
        assert_eq!(node.status("shop")["error"], "reconcile.port_taken 8080");
        // The repository entry is removed: what runs is left, and still known.
        node.set(Kind::Repo, "shop", None);
        node.step(&[], None);
        assert_eq!(node.status("shop")["approved"]["apps"]["web"]["state"], "applied");
        let (_, events) = drive(node, &socket).await;
        assert!(events.is_empty());
        assert_eq!(asked.lock().unwrap().len(), 1);
    }
}
