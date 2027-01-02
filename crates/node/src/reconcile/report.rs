//! What `apps` over the socket shows of the projects: the same state as `control status`, in pages, and of an
//! app's environment the names only.

use std::collections::BTreeMap;

use porthmos_api::apps::{self as wire, Change, Entry, Key, MAX_ENV, MAX_IMAGE_BYTES, MAX_PER_PAGE, MAX_PORTS};
use porthmos_error::Error;
use porthmos_module_repo::Port;
use rusqlite::Connection;

use super::{Approved, Plan, Shown, Stage, State, Step, apps::projects, failed, load};

/// The entries after `after`: at most a page, and as many as fit in `budget` bytes, but at least one. The key is
/// set when there are more.
pub fn page(db: &Connection, after: Option<&Key>, budget: usize) -> Result<(Vec<Entry>, Option<Key>), Error> {
    let after = after.map(|key| (key.project.as_str(), key.app.as_deref()));
    let (mut page, mut used, mut last) = (Vec::new(), 0, None);
    for project in projects(db)? {
        if after.is_some_and(|(done, _)| project.as_str() < done) {
            continue;
        }
        let Some(state) = load(db, &project)? else { continue };
        for entry in entries(&project, state) {
            let key = match &entry {
                Entry::Project(one) => Key { project: one.project.clone(), app: None },
                Entry::App(one) => Key { project: one.project.clone(), app: Some(one.name.clone()) },
            };
            if after.is_some_and(|after| (key.project.as_str(), key.app.as_deref()) <= after) {
                continue;
            }
            used += serde_json::to_vec(&entry).map_err(failed)?.len() + 1;
            if page.len() == MAX_PER_PAGE || (used > budget && !page.is_empty()) {
                return Ok((page, last));
            }
            page.push(entry);
            last = Some(key);
        }
    }
    Ok((page, None))
}

/// One project's own entry, then its apps by name.
fn entries(project: &str, state: State) -> Vec<Entry> {
    let pending = state.pending.as_ref();
    let approved = state.approved.as_ref();
    let own = wire::Project {
        project: project.into(),
        environment: text(&state.environment).unwrap_or_else(|| "?".into()),
        plan: pending.and_then(|plan| text(&plan.id)),
        error: state.error.as_deref().and_then(text),
        approved: approved.map(|approved| match approved.state {
            Stage::Applying => wire::Stage::Applying,
            Stage::Applied => wire::Stage::Applied,
            Stage::Failed => wire::Stage::Failed,
        }),
        approved_error: approved.and_then(|approved| approved.error.as_deref()).and_then(text),
        not_applied: pending
            .map(|plan| plan.not_applied.iter().take(wire::MAX_NOT_APPLIED).filter_map(|one| text(one)).collect())
            .unwrap_or_default(),
    };
    let mut apps = BTreeMap::new();
    if let Some(approved) = approved {
        add_approved(&mut apps, project, approved);
    }
    if let Some(plan) = pending {
        add_pending(&mut apps, project, plan);
    }
    [Entry::Project(own)].into_iter().chain(apps.into_values().map(Entry::App)).collect()
}

fn app<'a>(apps: &'a mut BTreeMap<String, wire::App>, project: &str, name: &str) -> &'a mut wire::App {
    let name = text(name).unwrap_or_else(|| "?".into());
    let new = || wire::App { project: project.into(), name: name.clone(), ..wire::App::default() };
    apps.entry(name.clone()).or_insert_with(new)
}

fn add_approved(apps: &mut BTreeMap<String, wire::App>, project: &str, approved: &Approved) {
    for (name, one) in approved.apps.iter().flatten() {
        let shown = app(apps, project, name);
        shown.state = Some(match one.state {
            Step::Pending => wire::State::Pending,
            // The protocol has no word of its own for a build.
            Step::Building | Step::Pulling => wire::State::Pulling,
            Step::Applied => wire::State::Applied,
            Step::Failed => wire::State::Failed,
        });
        shown.code = one.error.as_deref().and_then(text);
        shown.running = one.running.as_deref().and_then(text);
        shown.digest = one.digest.as_deref().and_then(|digest| cut(digest, MAX_IMAGE_BYTES));
        shown.spec = Some(spec(&Shown::from(&one.app)));
    }
    // Keyed by `<environment>/<name>`.
    for key in approved.remove.keys() {
        let name = key.split_once('/').map_or(key.as_str(), |(_, name)| name);
        app(apps, project, name).state.get_or_insert(wire::State::Removing);
    }
}

fn add_pending(apps: &mut BTreeMap<String, wire::App>, project: &str, plan: &Plan) {
    let added = plan.apps_added.iter().map(|(name, one)| (name, Change::Added, Some(one)));
    let changed = plan.apps_changed.iter().map(|(name, one)| (name, Change::Changed, Some(one)));
    let removed = plan.apps_removed.iter().map(|name| (name, Change::Removed, None));
    for (name, change, one) in added.chain(changed).chain(removed) {
        app(apps, project, name).pending = Some(wire::Pending { change, spec: one.map(spec) });
    }
}

fn spec(shown: &Shown) -> wire::Spec {
    let port = |port: &Port| wire::Port { host: port.host.get(), container: port.container.get() };
    wire::Spec {
        image: cut(&shown.image, MAX_IMAGE_BYTES).unwrap_or_else(|| "?".into()),
        ports: shown.ports.iter().take(MAX_PORTS).map(port).collect(),
        env: shown.env.iter().take(MAX_ENV).filter_map(|name| text(name)).collect(),
    }
}

/// A repository's text as a message may carry it: without control characters and cut to `max` bytes; `None` when
/// nothing is left.
fn cut(value: &str, max: usize) -> Option<String> {
    let mut kept = String::new();
    for one in value.chars().filter(|one| !one.is_control()) {
        if kept.len() + one.len_utf8() > max {
            break;
        }
        kept.push(one);
    }
    (!kept.is_empty()).then_some(kept)
}

fn text(value: &str) -> Option<String> {
    cut(value, porthmos_api::MAX_TEXT_BYTES)
}
