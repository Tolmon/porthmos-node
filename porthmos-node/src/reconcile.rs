//! Brings this server's routes to what each manifest repository says, one approval at a time.
//!
//! The repo module polls and reports this host's routes (`Polled`); it is not trusted, so all of it is checked
//! here. A difference from the `desired` entry `<project>/<environment>` is a plan. Nothing is applied until
//! someone on the server approves it by its id, which covers the commit and the exact entry before and after:
//! the plan is made again at approval, and any change in either gives another id.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_manifest::Tls as ProxyTls;
use porthmos_module_repo::{Polled, Repo, Route, Tls, project_name};
use porthmos_ops::Subject;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::{sync::broadcast::error::RecvError, time::interval};

use crate::{
    PROXY,
    bus::{Bus, Event},
    control::{self, Kind},
    handler,
};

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
    not_applied: Vec<String>,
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
    Sha256::digest(routes).iter().take(8).map(|byte| format!("{byte:02x}")).collect()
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
}

/// The plan to get from the desired entry to what was read, and the body that makes it so; `None` when there is
/// nothing to do or nothing usable was read. An error is why it cannot be applied.
fn plan(db: &Connection, project: &str, repo: &Repo, polled: &Polled) -> Result<Option<(Plan, String)>, String> {
    let (Some(environment), Some(host)) = (&repo.environment, &repo.host) else { return Ok(None) };
    // Read under an older entry.
    if (&polled.url, &polled.branch, &polled.environment, &polled.host) != (&repo.url, &repo.branch, environment, host)
    {
        return Ok(None);
    }
    let (Some(commit), Some(target)) = (&polled.commit, &polled.routes) else { return Ok(None) };
    let store = |_: rusqlite::Error| "node.store_failed".to_owned();
    let name = format!("{project}/{environment}");
    let mut query = db.prepare("SELECT name, body FROM item WHERE kind = 'desired' ORDER BY name").map_err(store)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(store)?;
    let (mut before, mut others) = (None, Vec::new());
    for row in rows {
        let (other, body) = row.map_err(store)?;
        if other == name {
            before = Some(body);
        } else {
            others.push(body);
        }
    }
    let mut body: Map<String, Value> = match &before {
        Some(text) => serde_json::from_str(text).map_err(|_| "reconcile.current_invalid")?,
        None => Map::new(),
    };
    let current = routes_of(&body).ok_or("reconcile.current_invalid")?;
    if current == *target {
        return Ok(None);
    }

    // What the proxy would refuse, or would refuse every project's routes for.
    let mut all = proxied(target);
    refused(&all)?;
    for other in others {
        let other: Map<String, Value> = serde_json::from_str(&other).map_err(|_| "reconcile.current_invalid")?;
        for (host, route) in proxied(&routes_of(&other).ok_or("proxy.route_invalid")?) {
            if all.insert(host.clone(), route).is_some() {
                return Err(format!("reconcile.host_taken {}", host.escape_default()));
            }
        }
    }
    refused(&all)?;

    if target.is_empty() {
        body.remove("routes");
    } else {
        body.insert("routes".into(), serde_json::to_value(target).map_err(|_| "reconcile.invalid")?);
    }
    let after = Value::Object(body).to_string();
    if after.len() > control::MAX_BODY_BYTES {
        return Err("reconcile.too_large".into());
    }
    // All that an approval stands for.
    let bound = json!([name, repo.url, repo.branch, host, commit, before, after, polled.not_applied]);
    let new = |(host, _): &(&String, &Route)| !current.contains_key(*host);
    let owned = |(host, route): (&String, &Route)| (host.clone(), route.clone());
    let plan = Plan {
        id: digest(bound.to_string().as_bytes()),
        commit: commit.clone(),
        added: target.iter().filter(new).map(owned).collect(),
        changed: target
            .iter()
            .filter(|(host, route)| current.get(*host).is_some_and(|old| old != *route))
            .map(owned)
            .collect(),
        removed: current.iter().filter(|(host, _)| !target.contains_key(*host)).map(owned).collect(),
        not_applied: polled.not_applied.clone(),
    };
    Ok(Some((plan, after)))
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
        change.execute("DELETE FROM reconcile WHERE project = ?1", [gone]).map_err(failed)?;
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
            match plan(&change, project, repo, polled) {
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

/// Applies the pending plan `id`, if it still says what it said: made again from what is here now. Returns the
/// revision of the desired state.
pub fn approve(db: &mut Connection, log: &AuditLog, by: &Subject, id: &str) -> Result<u64, Error> {
    let change = begin(db)?;
    let projects: Vec<String> = {
        let mut query = change.prepare("SELECT project FROM reconcile").map_err(failed)?;
        let rows = query.query_map([], |row| row.get(0)).map_err(failed)?;
        rows.collect::<Result<_, _>>().map_err(failed)?
    };
    let mut found = None;
    for project in projects {
        if let Some(state) = load(&change, &project)?
            && state.pending.as_ref().is_some_and(|plan| plan.id == id)
        {
            found = Some((project, state));
        }
    }
    let Some((project, mut state)) = found else {
        return Err(Error::new("node.reconcile_no_plan").cause("no plan of this id is pending: see `status`"));
    };
    let stale = |why: String| Error::new("node.reconcile_stale").cause(why);
    let repo = entries(&change)?.remove(&project).ok_or_else(|| stale("the repository entry is gone".into()))?;
    let polled = state.polled.as_ref().ok_or_else(|| stale("nothing was read".into()))?;
    let (plan, body) = plan(&change, &project, &repo, polled)
        .map_err(stale)?
        .filter(|(plan, _)| plan.id == id)
        .ok_or_else(|| stale("the repository or this server has changed since: see `status`".into()))?;
    let name = format!("{project}/{}", polled.environment);
    let routes = polled.routes.clone().unwrap_or_default();
    let revision = control::change_in(&change, log, by, Kind::Desired, &name, Some(&body))?;
    state.approved =
        Some(Approved { plan: plan.id, commit: plan.commit.clone(), routes, state: Stage::Applying, error: None });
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
        let drifted = match &state.approved {
            Some(approved) => {
                let query = "SELECT body FROM item WHERE kind = 'desired' AND name = ?1";
                let name = format!("{project}/{}", state.environment);
                let body: Option<String> = db.query_row(query, [name], |row| row.get(0)).optional().map_err(failed)?;
                let body = body.map(|body| serde_json::from_str(&body).map_err(failed)).transpose()?;
                routes_of(&body.unwrap_or_default()).as_ref() != Some(&approved.routes)
            }
            None => false,
        };
        let commit = state.polled.as_ref().and_then(|polled| polled.commit.as_deref());
        let one = json!({
            "environment": state.environment, "last_poll": state.polled_at, "commit": commit,
            "pending": state.pending, "approved": state.approved, "error": state.error, "drifted": drifted,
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
    use crate::store;

    struct Node {
        dir: tempfile::TempDir,
        db: Connection,
        log: AuditLog,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(0o700)).unwrap();
            let db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
            let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
            let mut node = Self { dir, db, log };
            node.watch("shop");
            node
        }

        fn set(&mut self, kind: Kind, name: &str, body: Option<&str>) {
            control::change(&mut self.db, &self.log, &Subject::user("root"), kind, name, body).unwrap();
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
}
