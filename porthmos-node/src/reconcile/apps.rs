//! The blueprints and apps of an approved plan, brought to the server through `porthmos-blueprints` and
//! `porthmos-deploy` (see `blueprints` and `deploy`).
//!
//! Only what is in an approved row is ever started or taken away: a `desired` entry, which an operator can
//! write, is never read from here. Each app is tried once for each approval. One that fails or is found gone
//! is in the next plan again.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use porthmos_audit::AuditLog;
use porthmos_error::Error;
use porthmos_module_repo::App;
use porthmos_ops::{Subject, SubjectKind};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::time::{Instant, sleep};

use super::{Stage, State, begin, conflicts, failed, load, routes_of, save};
use crate::{
    blueprints::{self, NoReply},
    bus::{Bus, Event},
    control::{self, Kind},
    deploy::{self, Reply, Request, Running},
    secrets::{self, Secrets},
};

const EVERY: Duration = Duration::from_secs(2);
/// How often what runs is looked at.
const LOOK: Duration = Duration::from_secs(10);
/// How long to wait when the service or Docker cannot be had, which changes nothing.
const AGAIN: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Step {
    Pending,
    /// The service does not have the image it is to be built as: see `builds`.
    Building,
    /// Asked of the service, which pulls and replaces.
    Pulling,
    /// It was still running 10 s after its start.
    Applied,
    Failed,
}

/// One approved app and what became of it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Deployed {
    pub app: App,
    /// The approved version of each variable that is a secret reference.
    #[serde(default)]
    pub secrets: BTreeMap<String, u64>,
    pub state: Step,
    pub error: Option<String>,
    /// Docker's word for it now, and the digest of the image it runs.
    pub running: Option<String>,
    pub digest: Option<String>,
    /// Built and loaded once for this approval.
    #[serde(default)]
    pub built: bool,
}

impl Deployed {
    pub fn new(app: App, secrets: BTreeMap<String, u64>) -> Self {
        Self { app, secrets, state: Step::Pending, error: None, running: None, digest: None, built: false }
    }
}

/// One approved blueprint and what became of it.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Built {
    pub name: String,
    pub version: u32,
    pub state: Step,
    pub error: Option<String>,
    /// The ids of the steps that changed something.
    pub changed: Vec<String>,
}

impl Built {
    pub fn new(name: &str, version: u32) -> Self {
        Self { name: name.into(), version, state: Step::Pending, error: None, changed: Vec::new() }
    }
}

/// The desired entry that is written once the apps are there, so a route never comes before its app.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub(super) struct Waiting {
    pub by: Subject,
    pub before: Option<String>,
    pub after: String,
}

enum Work {
    Blueprint { entry: String, name: String, version: u32 },
    Apply { environment: String, name: String, app: App, versions: BTreeMap<String, u64> },
    Remove { environment: String, name: String },
    Routes,
}

/// What an approval asked for and is not done, and which project's it is.
struct Found {
    project: String,
    plan: String,
    work: Work,
}

pub(super) fn projects(db: &Connection) -> Result<Vec<String>, Error> {
    let mut query = db.prepare("SELECT project FROM reconcile ORDER BY project").map_err(failed)?;
    let rows = query.query_map([], |row| row.get(0)).map_err(failed)?;
    rows.collect::<Result<_, _>>().map_err(failed)
}

/// The next thing to do, skipping what is in `later`. First the blueprints, and nothing more of a project one of
/// whose blueprints failed. Then the removals that hold a port a new app needs,
/// then the apps, then the routes, then the other removals.
fn next(db: &Connection, later: &BTreeSet<String>) -> Result<Option<Found>, Error> {
    for project in projects(db)? {
        let Some(approved) = load(db, &project)?.and_then(|state| state.approved) else { continue };
        let unbuilt = approved.blueprints.iter().filter(|(_, one)| one.state == Step::Pending);
        // In the order they need each other in.
        let place = |one: &Built| blueprints::builtin(&one.name).map_or(usize::MAX, |(at, _)| at);
        if let Some((entry, one)) = unbuilt.min_by_key(|(_, one)| place(one)) {
            let work = Work::Blueprint { entry: entry.clone(), name: one.name.clone(), version: one.version };
            return Ok(Some(Found { project, plan: approved.plan, work }));
        }
        if approved.blueprints.values().any(|one| one.state == Step::Failed) {
            continue;
        }
        // The routes, and the removals after them, wait for this approval's builds; other projects do not.
        let building = approved.apps.iter().flatten().any(|(_, one)| one.state == Step::Building);
        let apps = approved.apps.iter().flatten();
        let mut pending = apps.filter(|(_, app)| matches!(app.state, Step::Pending | Step::Pulling)).peekable();
        let needed: BTreeSet<u16> =
            pending.clone().flat_map(|(_, one)| one.app.ports.iter().map(|port| port.host.get())).collect();
        let remove = |key: &String| {
            let (environment, name) = key.split_once('/').unwrap_or_default();
            Work::Remove { environment: environment.into(), name: name.into() }
        };
        let free = |key: &&String| !later.contains(&format!("{project}/{}/{key}", approved.plan));
        let first = approved.remove.iter().filter(|(_, ports)| ports.iter().any(|port| needed.contains(port)));
        let work = if let Some(key) = first.map(|(key, _)| key).find(free) {
            Some(remove(key))
        } else if let Some((name, one)) = pending.next() {
            let (environment, app, versions) = (approved.environment.clone(), one.app.clone(), one.secrets.clone());
            Some(Work::Apply { environment, name: name.clone(), app, versions })
        } else if approved.waiting.is_some() {
            (!building).then_some(Work::Routes)
        } else {
            approved.remove.keys().find(free).map(remove)
        };
        if let Some(work) = work {
            return Ok(Some(Found { project, plan: approved.plan, work }));
        }
    }
    Ok(None)
}

/// Writes the desired entry the approval stands for, but for the routes to an app that failed, which stay as
/// they were.
fn write_routes(db: &mut Connection, log: &AuditLog, project: &str) -> Result<Vec<Event>, Error> {
    let change = begin(db)?;
    let Some(mut state) = load(&change, project)? else { return Ok(Vec::new()) };
    let old = state.clone();
    let Some(approved) = &mut state.approved else { return Ok(Vec::new()) };
    let Some(waiting) = approved.waiting.take() else { return Ok(Vec::new()) };
    let name = format!("{project}/{}", approved.environment);
    let query = "SELECT body FROM item WHERE kind = 'desired' AND name = ?1";
    let now: Option<String> = change.query_row(query, [&name], |row| row.get(0)).optional().map_err(failed)?;
    let parsed = |text: &str| serde_json::from_str::<Map<String, Value>>(text).map_err(failed);
    let before = waiting.before.as_deref().map(parsed).transpose()?.unwrap_or_default();
    let mut after = parsed(&waiting.after)?;

    let broken = |app: &str| approved.apps.iter().flatten().any(|(name, one)| name == app && one.state == Step::Failed);
    let had = routes_of(&before).unwrap_or_default();
    let mut routes = routes_of(&after).unwrap_or_default();
    routes = routes
        .into_iter()
        .filter_map(|(host, route)| match had.get(&host) {
            Some(old) if *old != route && broken(&route.app) => Some((host, old.clone())),
            None if broken(&route.app) => None,
            _ => Some((host, route)),
        })
        .collect();
    if routes.is_empty() {
        after.remove("routes");
    } else {
        after.insert("routes".into(), serde_json::to_value(&routes).map_err(failed)?);
    }
    // Blueprints and no routes: a server without Caddy would never hear from the proxy.
    let unrouted = !approved.blueprints.is_empty() && had.is_empty() && routes.is_empty();
    approved.routes = routes;

    let code = approved.apps.iter().flatten().find_map(|(_, one)| one.error.clone());
    // Changed by hand, or another project has taken a host, while the apps were pulled.
    let stale = now != waiting.before || conflicts(&change, &name, &approved.routes).is_err();
    if stale {
        (approved.state, approved.error) = (Stage::Failed, Some("reconcile.stale".into()));
    } else {
        control::change_in(&change, log, &waiting.by, Kind::Desired, &name, Some(&Value::Object(after).to_string()))?;
        if let Some(code) = code {
            (approved.state, approved.error) = (Stage::Failed, Some(code));
        } else if unrouted {
            approved.state = Stage::Applied;
        }
    }
    let mut events = Vec::new();
    super::tell(project, Some(&old), &state, &mut events);
    save(&change, project, &state)?;
    change.commit().map_err(failed)?;
    Ok(events)
}

/// Takes in what a blueprint came to. One that failed stops its approval: nothing after it is run, and neither
/// apps nor routes are touched. Nothing is reverted.
fn built(
    db: &mut Connection, project: &str, plan: &str, entry: &str, outcome: Result<Vec<String>, (String, Vec<String>)>,
) -> Result<Vec<Event>, Error> {
    let mut events = Vec::new();
    record(db, project, plan, |state| {
        let old = state.clone();
        let Some(approved) = &mut state.approved else { return };
        let Some(one) = approved.blueprints.get_mut(entry) else { return };
        match outcome {
            Ok(changed) => (one.state, one.changed) = (Step::Applied, changed),
            Err((code, changed)) => {
                (one.state, one.error, one.changed) = (Step::Failed, Some(code.clone()), changed);
                (approved.state, approved.error) = (Stage::Failed, Some(code));
                let not_run = || Some("reconcile.not_run".to_owned());
                for one in approved.blueprints.values_mut().filter(|one| one.state == Step::Pending) {
                    (one.state, one.error) = (Step::Failed, not_run());
                }
                for (_, app) in approved.apps.iter_mut().flatten() {
                    if matches!(app.state, Step::Pending | Step::Building | Step::Pulling) {
                        (app.state, app.error) = (Step::Failed, not_run());
                    }
                }
                // The routes stay as they are, which is what is now approved of them.
                let before = approved.waiting.take().and_then(|waiting| waiting.before);
                let before = before.and_then(|text| serde_json::from_str::<Map<String, Value>>(&text).ok());
                approved.routes = before.as_ref().and_then(routes_of).unwrap_or_default();
            }
        }
        super::tell(project, Some(&old), state, &mut events);
    })?;
    Ok(events)
}

/// Changes the row of `project` if it still is that approval's.
pub(super) fn record(
    db: &mut Connection, project: &str, plan: &str, what: impl FnOnce(&mut State),
) -> Result<(), Error> {
    let change = begin(db)?;
    if let Some(mut state) = load(&change, project)?
        && state.approved.as_ref().is_some_and(|approved| approved.plan == plan)
    {
        what(&mut state);
        save(&change, project, &state)?;
        change.commit().map_err(failed)?;
    }
    Ok(())
}

pub(super) fn event(kind: &str, about: String) -> Event {
    Event { source: "node".into(), kind: kind.into(), about: about.chars().take(200).collect() }
}

/// Takes in what runs: an applied app that is gone, or runs as something else, has failed.
fn looked(db: &mut Connection, running: &[Running]) -> Result<Vec<Event>, Error> {
    let change = begin(db)?;
    let mut events = Vec::new();
    for project in projects(&change)? {
        let Some(mut state) = load(&change, &project)? else { continue };
        let old = state.clone();
        let Some(approved) = &mut state.approved else { continue };
        let environment = approved.environment.clone();
        for (name, one) in approved.apps.iter_mut().flatten() {
            if one.state != Step::Applied {
                continue;
            }
            let id = format!("{project}/{environment}/{name}");
            match running
                .iter()
                .find(|running| running.app == id && running.spec == deploy::spec(&one.app, &one.secrets))
            {
                Some(found) => (one.running, one.digest) = (Some(found.state.clone()), Some(found.digest.clone())),
                None => {
                    (one.state, one.error, one.running) = (Step::Failed, Some("deploy.missing".into()), None);
                    events.push(event("deploy.failed", format!("{project} {name} deploy.missing")));
                }
            }
        }
        if state != old {
            save(&change, &project, &state)?;
        }
    }
    change.commit().map_err(failed)?;
    Ok(events)
}

fn deployed(db: &Connection) -> Result<bool, Error> {
    for project in projects(db)? {
        let approved = load(db, &project)?.and_then(|state| state.approved);
        if approved.and_then(|approved| approved.apps).is_some_and(|apps| !apps.is_empty()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Of an app that is built, whether that was done for this approval; `None` for one that is pulled.
fn app_is_built(db: &Connection, project: &str, name: &str) -> Result<Option<bool>, Error> {
    let approved = load(db, project)?.and_then(|state| state.approved);
    let one = approved.and_then(|approved| approved.apps).and_then(|mut apps| apps.remove(name));
    Ok(one.filter(|one| one.app.build.is_some()).map(|one| one.built))
}

/// The approved values of an app's secrets, each read through a reader that can read these and no other. The
/// inner error is a code for the app, when what was approved can no longer be had.
fn values(
    store: &Arc<Secrets>, app: &App, versions: &BTreeMap<String, u64>,
) -> Result<Result<deploy::Values, &'static str>, Error> {
    let references: Vec<&str> = versions.keys().filter_map(|key| app.env.get(key)).map(String::as_str).collect();
    let reader = store.reader(Subject::new(SubjectKind::System, "node/deploy"), &references)?;
    let database = store.database();
    let mut values = deploy::Values::new();
    for (key, &version) in versions {
        let Some(reference) = app.env.get(key) else { return Ok(Err("deploy.secret_changed")) };
        let value = match reader.get(reference) {
            Ok(value) => value,
            Err(error) if error.code == "node.secret_not_found" => return Ok(Err("deploy.secret_changed")),
            Err(error) => return Err(error),
        };
        // Asked after the read: versions only grow, so the one just read is the approved one.
        let newest = secrets::newest(&database.lock().expect("no holder of the lock panics"), reference);
        if newest.map_err(super::failed)? != Some(version) {
            return Ok(Err("deploy.secret_changed"));
        }
        let Ok(value) = std::str::from_utf8(value.expose()) else { return Ok(Err("deploy.secret_invalid")) };
        values.insert(key.clone(), deploy::Secret { version, value: value.to_owned() });
    }
    Ok(Ok(values))
}

/// Where the two root services listen.
#[derive(Clone)]
pub struct Sockets {
    pub deploy: PathBuf,
    pub blueprints: PathBuf,
}

/// What the loop remembers between two turns.
#[derive(Default)]
pub(super) struct Driver {
    /// Removals the service would not do, until the next approval or start.
    later: BTreeSet<String>,
}

impl Driver {
    /// Does one thing, asking the service at its socket. `Ok(true)` when there may be more at once.
    pub(super) async fn turn(
        &mut self, store: &Arc<Secrets>, log: &AuditLog, sockets: &Sockets, send: &(dyn Fn(Event) + Send + Sync),
    ) -> Result<bool, Failure> {
        let socket = sockets.deploy.as_path();
        let database = store.database();
        let locked = || database.lock().expect("no holder of the lock panics");
        let found = next(&locked(), &self.later)?;
        let Some(Found { project, plan, work }) = found else { return Ok(false) };
        match work {
            Work::Blueprint { entry, name, version } => {
                let (project_, plan_) = (project.clone(), plan.clone());
                let request = blueprints::Request { project: project_, name, version, plan: plan_ };
                let outcome = match blueprints::ask(&sockets.blueprints, &request).await {
                    Ok(blueprints::Reply::Done(changed)) => Ok(changed),
                    Ok(blueprints::Reply::Failed { code, changed }) => Err((code, changed)),
                    // Part of it may have run, so it is not tried again without a new approval.
                    Err(NoReply::Lost) => Err(("blueprint.interrupted".into(), Vec::new())),
                    Err(NoReply::Away) => {
                        record(&mut locked(), &project, &plan, |state| {
                            let one = state.approved.as_mut().and_then(|approved| approved.blueprints.get_mut(&entry));
                            one.into_iter().for_each(|one| one.error = Some("blueprint.unavailable".into()));
                        })?;
                        return Err(Failure::Away);
                    }
                };
                built(&mut locked(), &project, &plan, &entry, outcome)?.into_iter().for_each(send);
            }
            Work::Routes => write_routes(&mut locked(), log, &project)?.into_iter().for_each(send),
            Work::Apply { environment, name, app, versions } => {
                let mark = |state: &mut State, step, error: Option<String>| {
                    let apps = state.approved.as_mut().and_then(|approved| approved.apps.as_mut());
                    if let Some(one) = apps.and_then(|apps| apps.get_mut(&name)) {
                        (one.state, one.error) = (step, error);
                    }
                };
                record(&mut locked(), &project, &plan, |state| mark(state, Step::Pulling, None))?;
                let reply = match values(store, &app, &versions)? {
                    Ok(secrets) => {
                        let (project, name) = (project.clone(), name.clone());
                        deploy::ask(socket, &Request::Apply { project, environment, name, app, secrets }).await
                    }
                    Err(code) => Ok(Reply::Error(code.into())),
                };
                let built = app_is_built(&locked(), &project, &name)?;
                let (step, error) = match reply {
                    Ok(Reply::Done(_)) => (Step::Applied, None),
                    // Built once for each approval: an image that is gone again is a failure, not a loop.
                    Ok(Reply::Error(code)) if code == "deploy.image_missing" && built == Some(false) => {
                        (Step::Building, None)
                    }
                    Ok(Reply::Error(code)) if code != "deploy.docker_unavailable" => (Step::Failed, Some(code)),
                    // Asked again later, and said why meanwhile; the service does nothing twice.
                    other => {
                        let why = match other {
                            Ok(Reply::Error(code)) => code,
                            _ => "deploy.unavailable".into(),
                        };
                        record(&mut locked(), &project, &plan, |state| mark(state, Step::Pending, Some(why)))?;
                        return Err(Failure::Away);
                    }
                };
                record(&mut locked(), &project, &plan, |state| mark(state, step, error.clone()))?;
                match &error {
                    Some(code) => send(event("deploy.failed", format!("{project} {name} {code}"))),
                    None if step == Step::Applied => send(event("deploy.applied", format!("{project} {name}"))),
                    None => {}
                }
            }
            Work::Remove { environment, name } => {
                let key = format!("{environment}/{name}");
                let request = Request::Remove { project: project.clone(), environment, name };
                match deploy::ask(socket, &request).await {
                    Ok(Reply::Done(_)) => record(&mut locked(), &project, &plan, |state| {
                        state.approved.iter_mut().for_each(|approved| drop(approved.remove.remove(&key)));
                    })?,
                    Ok(Reply::Error(code)) if code != "deploy.docker_unavailable" => {
                        send(event("deploy.failed", format!("{project} {key} {code}")));
                        self.later.insert(format!("{project}/{plan}/{key}"));
                    }
                    _ => return Err(Failure::Away),
                }
            }
        }
        Ok(true)
    }
}

/// Runs for as long as the Node does.
pub async fn run(store: Arc<Secrets>, log: AuditLog, bus: Bus, sockets: Sockets) {
    let database = store.database();
    let send = {
        let bus = bus.clone();
        // Nobody listening is not a failure.
        move |event| drop(bus.send(event))
    };
    let mut driver = Driver::default();
    let mut look = Instant::now();
    loop {
        match driver.turn(&store, &log, &sockets, &send).await {
            Ok(true) => continue,
            Ok(false) => sleep(EVERY).await,
            Err(Failure::Away) => sleep(AGAIN).await,
            Err(Failure::Store(error)) => {
                tracing::warn!("cannot deploy: {error}");
                sleep(AGAIN).await;
            }
        }
        let any = || deployed(&database.lock().expect("no holder of the lock panics")).unwrap_or(false);
        if Instant::now() >= look && any() {
            look = Instant::now() + LOOK;
            if let Ok(Reply::Apps(running)) = deploy::ask(&sockets.deploy, &Request::Report {}).await {
                match looked(&mut database.lock().expect("no holder of the lock panics"), &running) {
                    Ok(events) => events.into_iter().for_each(&send),
                    Err(error) => tracing::warn!("cannot deploy: {error}"),
                }
            }
        }
    }
}

/// Why a turn did nothing.
pub(super) enum Failure {
    /// The service or Docker cannot be had.
    Away,
    Store(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Store(error)
    }
}

/// Of a row: whether it holds nothing that a removed repository entry would leave behind.
pub(super) fn idle(state: &State) -> bool {
    state.approved.as_ref().is_none_or(|approved| {
        approved.apps.as_ref().is_none_or(BTreeMap::is_empty)
            && approved.remove.is_empty()
            && approved.waiting.is_none()
    })
}
