//! The control plane's store, single copy: the inventory and the desired state, in the Node's database.
//!
//! Every change gets the next revision and one entry in a change log, written together with what it changes,
//! so that replicas can later be fed the same entries. `reconcile` writes the routes of a manifest repository
//! into it once approved; the scheduler (see `tasks`) only reads it.
//!
//! A body is a JSON object the control plane does not read into. It must hold no secret value, only
//! `secret://` references: it is stored as it is.

use std::{env, ffi::OsString, io, io::Read, path::Path};

use nix::unistd::{Uid, User};
use porthmos_api::{
    checks::MAX_CHECKS,
    control::{Item, ItemKey, ItemKind, MAX_PER_PAGE},
};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_module_checks::{Check, Kind as CheckKind, MAX_LOG_CHECKS};
use porthmos_module_logs::{Listed, MAX_FILES};
use porthmos_module_notify::{Channel, MAX_CHANNELS};
use porthmos_module_repo::{MAX_REPOS, Repo};
use porthmos_ops::Subject;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde_json::{Map, Value, json};

use crate::{handler, reconcile, roles::Role, store, tasks};

/// The entries of the change log kept; the items hold the state, so nothing is lost with an older one.
const KEPT_CHANGES: i64 = 1000;
/// The longest name, as for text in an API message.
const MAX_NAME_BYTES: usize = 128;
/// The longest body, so that one still fits in an API message with its name.
pub const MAX_BODY_BYTES: usize = 32 * 1024;
/// The most `server` entries, and the most `desired` ones.
const MAX_ENTRIES: i64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The inventory: a server the control plane looks after, by its logical host name.
    Server,
    /// Something that should exist.
    Desired,
    /// Where notifications go (see `notify`). Only the `control` command writes it: whoever can, decides where
    /// the secrets it names are sent, so it is not the operator's to write over the socket.
    Channel,
    /// What the checks module tries (see `checks`). Whoever writes one can have the server probe private
    /// addresses, so over the socket it is the owner's.
    Check,
    /// A project's manifest repository (see `repo`), under the project's name. Only the `control` command writes
    /// it: whoever can, decides what gets deployed.
    Repo,
    /// A log file that may be searched (see `logs`). Only the `control` command writes it: it says what of
    /// `/var/log` operators get to read.
    Logs,
}

impl Kind {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Desired => "desired",
            Self::Channel => "channel",
            Self::Check => "check",
            Self::Repo => "repo",
            Self::Logs => "logs",
        }
    }
}

impl From<ItemKind> for Kind {
    fn from(kind: ItemKind) -> Self {
        match kind {
            ItemKind::Server => Self::Server,
            ItemKind::Desired => Self::Desired,
            ItemKind::Check => Self::Check,
        }
    }
}

/// Records `body` under `name`, or removes it when `body` is `None`, and returns the revision this made.
/// A body already recorded makes none: the current revision is returned. The change, its log entry and its
/// audit entry are on disk together before this returns, or it did not happen.
///
/// shortcut: only the newest `KEPT_CHANGES` log entries are kept; a replica needs a snapshot once there is one.
pub fn change(
    db: &mut Connection, log: &AuditLog, by: &Subject, kind: Kind, name: &str, body: Option<&str>,
) -> Result<u64, Error> {
    let entry = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)?;
    let revision = change_in(&entry, log, by, kind, name, body)?;
    entry.commit().map_err(failed)?;
    Ok(revision)
}

/// The furthest ahead a `silence_check` may reach.
const MAX_SILENCE: chrono::TimeDelta = chrono::TimeDelta::days(7);

/// Sets `silence_until` of the check `name` and nothing else of it, as part of the caller's transaction. It is
/// judged, recorded and audited as any change of the check is, so it too is the owner's.
pub(crate) fn silence_in(
    entry: &Transaction, log: &AuditLog, by: &Subject, name: &str, until: &str,
) -> Result<u64, Error> {
    let time = chrono::DateTime::parse_from_rfc3339(until).map_err(|_| invalid("until is not a time"))?;
    let ahead = time.signed_duration_since(chrono::Utc::now());
    if ahead <= chrono::TimeDelta::zero() || ahead > MAX_SILENCE {
        return Err(invalid("until is ahead by at most 7 days"));
    }
    let body: Option<String> = entry
        .query_row("SELECT body FROM item WHERE kind = 'check' AND name = ?1", [name], |row| row.get(0))
        .optional()
        .map_err(failed)?;
    let body = body.ok_or_else(|| Error::new("node.control_not_found"))?;
    let mut body: Map<String, Value> = serde_json::from_str(&body).map_err(failed)?;
    body.insert("silence_until".into(), until.into());
    change_in(entry, log, by, Kind::Check, name, Some(&Value::Object(body).to_string()))
}

/// `change` as part of the caller's transaction, which has to be committed.
pub(crate) fn change_in(
    entry: &Transaction, log: &AuditLog, by: &Subject, kind: Kind, name: &str, body: Option<&str>,
) -> Result<u64, Error> {
    if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(invalid("a name is 1 to 128 bytes without control characters"));
    }
    // Only the `control` command comes without a role: whoever can run it can write the database anyway.
    let below_owner = by.roles.first().is_some_and(|role| role != Role::Owner.word());
    if kind == Kind::Check && below_owner {
        return Err(Role::Owner.missing());
    }
    let body = body.map(object).transpose()?;
    if kind == Kind::Desired
        && let Some(body) = &body
    {
        whole_env(body)?;
    }
    if kind == Kind::Channel
        && let Some(body) = &body
    {
        channel(entry, name, body)?;
    }
    if kind == Kind::Check
        && let Some(body) = &body
    {
        check(entry, name, body)?;
    }
    if kind == Kind::Repo
        && let Some(body) = &body
    {
        repo(entry, name, body)?;
    }
    if kind == Kind::Logs
        && let Some(body) = &body
    {
        logs(entry, name, body)?;
    }
    if matches!(kind, Kind::Server | Kind::Desired) && body.is_some() {
        let others = "SELECT count(*) FROM item WHERE kind = ?1 AND name <> ?2";
        let others: i64 = entry.query_row(others, [kind.word(), name], |row| row.get(0)).map_err(failed)?;
        if others >= MAX_ENTRIES {
            return Err(invalid("a server has at most 1000 server entries and 1000 desired ones"));
        }
    }
    let kind = kind.word();
    let action = if body.is_some() { "node.control_set" } else { "node.control_remove" };
    let resource = format!("{kind}/{name}");

    let current: Option<String> = entry
        .query_row("SELECT body FROM item WHERE kind = ?1 AND name = ?2", [kind, name], |row| row.get(0))
        .optional()
        .map_err(failed)?;
    if current == body {
        return match body {
            Some(_) => {
                let made = revision(entry)?;
                let payload = json!({
                    "subject": by.label(), "role": by.roles.first(), "resource": resource,
                    "revision": made, "unchanged": true,
                });
                handler::append(log, by, action, Outcome::Ok, payload)?;
                Ok(made)
            }
            None => Err(Error::new("node.control_not_found")),
        };
    }
    // Publishing a port is the owner's to decide. A rename is a remove and a set, so both are judged.
    if kind == "desired" && below_owner && route_table(current.as_deref())? != route_table(body.as_deref())? {
        return Err(Role::Owner.missing());
    }
    let changed_by = serde_json::to_string(by).map_err(failed)?;
    entry
        .execute(
            "INSERT INTO change (at, changed_by, kind, name, body) VALUES (unixepoch(), ?1, ?2, ?3, ?4)",
            params![changed_by, kind, name, body],
        )
        .map_err(failed)?;
    let made = entry.last_insert_rowid();
    entry.execute("DELETE FROM change WHERE revision <= ?1", [made - KEPT_CHANGES]).map_err(failed)?;
    match &body {
        Some(body) => entry.execute(
            "INSERT OR REPLACE INTO item (kind, name, body, revision) VALUES (?1, ?2, ?3, ?4)",
            params![kind, name, body, made],
        ),
        None => entry.execute("DELETE FROM item WHERE kind = ?1 AND name = ?2", [kind, name]),
    }
    .map_err(failed)?;
    let payload = json!({ "subject": by.label(), "role": by.roles.first(), "resource": resource, "revision": made });
    handler::append(log, by, action, Outcome::Ok, payload)?;
    Ok(made as u64)
}

/// Leaves of an app's environment the names only: what `status` shows.
pub(crate) fn env_names(app: Option<&mut Value>) {
    let Some(env) = app.and_then(|app| app.get_mut("env")) else { return };
    let names = env.as_object().map(|env| env.keys().cloned().collect::<Vec<_>>());
    *env = json!(names);
}

/// `env_names` for every app of a desired body: what anyone who reads one is shown.
fn redacted(body: &mut Value) {
    let apps = body.get_mut("apps").and_then(Value::as_object_mut);
    apps.into_iter().flat_map(|apps| apps.values_mut()).for_each(|app| env_names(Some(app)));
}

/// Refuses a body whose environment is not a map, such as one that was read with its values left out: writing it
/// back would lose them.
fn whole_env(body: &str) -> Result<(), Error> {
    let body: Value = serde_json::from_str(body).map_err(failed)?;
    let apps = body.get("apps").and_then(Value::as_object);
    let mut envs = apps.into_iter().flat_map(|apps| apps.values()).filter_map(|app| app.get("env"));
    if envs.any(|env| !env.is_object()) {
        return Err(invalid("an app's env maps names to values; the names that reading shows cannot be written"));
    }
    Ok(())
}

/// The `routes` of a stored body, as `routes` below hands them to the proxy module.
fn route_table(body: Option<&str>) -> Result<Option<Value>, Error> {
    let Some(body) = body else { return Ok(None) };
    let mut body: Value = serde_json::from_str(body).map_err(failed)?;
    Ok(body.get_mut("routes").map(Value::take))
}

/// Refuses a channel that could not be used, or one more than the module takes.
fn channel(db: &Connection, name: &str, body: &str) -> Result<(), Error> {
    // Not serde's words, which can repeat the body.
    let channel: Channel = serde_json::from_str(body).map_err(|_| invalid("not a channel: see the README"))?;
    channel.check().map_err(invalid)?;
    let others = "SELECT count(*) FROM item WHERE kind = 'channel' AND name <> ?1";
    let others: i64 = db.query_row(others, [name], |row| row.get(0)).map_err(failed)?;
    if others >= MAX_CHANNELS as i64 {
        return Err(invalid("a server has at most 16 channels"));
    }
    Ok(())
}

/// As `channel`, for a check.
fn check(db: &Connection, name: &str, body: &str) -> Result<(), Error> {
    let check: Check = serde_json::from_str(body).map_err(|_| invalid("not a check: see the README"))?;
    check.check().map_err(invalid)?;
    let others = "SELECT count(*) FROM item WHERE kind = 'check' AND name <> ?1";
    let others: i64 = db.query_row(others, [name], |row| row.get(0)).map_err(failed)?;
    if others >= MAX_CHECKS as i64 {
        return Err(invalid("a server has at most 100 checks"));
    }
    if check.kind == CheckKind::Log {
        let others = "SELECT count(*) FROM item WHERE kind = 'check' AND name <> ?1 AND body ->> 'type' = 'log'";
        let others: i64 = db.query_row(others, [name], |row| row.get(0)).map_err(failed)?;
        if others >= MAX_LOG_CHECKS as i64 {
            return Err(invalid("a server has at most 16 log checks"));
        }
        // A misspelt name would never alert, and say nothing.
        if let Some(file) = check.file() {
            let listed = "SELECT count(*) FROM item WHERE kind = 'logs' AND name = ?1";
            let listed: i64 = db.query_row(listed, [file], |row| row.get(0)).map_err(failed)?;
            if listed == 0 {
                return Err(invalid("source names no listed log file"));
            }
        }
    }
    Ok(())
}

/// Refuses a repository that could not be used, or one more than the module takes.
fn repo(db: &Connection, name: &str, body: &str) -> Result<(), Error> {
    if !porthmos_module_repo::project_name(name) {
        return Err(invalid("a repository is recorded under its project's name: a-z, 0-9 and -, not `node`"));
    }
    let repo: Repo = serde_json::from_str(body).map_err(|_| invalid("not a repository: see the README"))?;
    repo.validate().map_err(invalid)?;
    let others = "SELECT count(*) FROM item WHERE kind = 'repo' AND name <> ?1";
    let others: i64 = db.query_row(others, [name], |row| row.get(0)).map_err(failed)?;
    if others >= MAX_REPOS as i64 {
        return Err(invalid("a server has at most 8 repositories"));
    }
    Ok(())
}

/// As `channel`, for a log file.
fn logs(db: &Connection, name: &str, body: &str) -> Result<(), Error> {
    let file: Listed = serde_json::from_str(body).map_err(|_| invalid("not a log file: see the README"))?;
    file.check().map_err(invalid)?;
    let others = "SELECT count(*) FROM item WHERE kind = 'logs' AND name <> ?1";
    let others: i64 = db.query_row(others, [name], |row| row.get(0)).map_err(failed)?;
    if others >= MAX_FILES as i64 {
        return Err(invalid("a server has at most 32 log files listed"));
    }
    Ok(())
}

/// The status report: the current revision, the inventory, the desired state, the channels, checks, repositories
/// and log files, read at one moment.
pub fn status(db: &mut Connection) -> Result<Value, Error> {
    let read = db.transaction().map_err(failed)?;
    let mut servers = Map::new();
    let mut desired = Map::new();
    let mut channels = Map::new();
    let mut checks = Map::new();
    let mut repos = Map::new();
    let mut logs = Map::new();
    let mut query = read.prepare("SELECT kind, name, body, revision FROM item").map_err(failed)?;
    let mut rows = query.query([]).map_err(failed)?;
    while let Some(row) = rows.next().map_err(failed)? {
        let kind: String = row.get(0).map_err(failed)?;
        let body: String = row.get(2).map_err(failed)?;
        let mut body: Value = serde_json::from_str(&body).map_err(failed)?;
        if kind == "desired" {
            redacted(&mut body);
        }
        let item = json!({ "revision": row.get::<_, i64>(3).map_err(failed)?, "body": body });
        let list = match kind.as_str() {
            "server" => &mut servers,
            "channel" => &mut channels,
            "check" => &mut checks,
            "repo" => &mut repos,
            "logs" => &mut logs,
            _ => &mut desired,
        };
        list.insert(row.get(1).map_err(failed)?, item);
    }
    let mut status = json!({ "revision": revision(&read)?, "servers": servers, "desired": desired });
    // Only where there are some, so that a server without notifications reads as before.
    if !channels.is_empty() {
        status["channels"] = Value::Object(channels);
    }
    if !checks.is_empty() {
        status["checks"] = Value::Object(checks);
    }
    if !repos.is_empty() {
        status["repos"] = Value::Object(repos);
    }
    if !logs.is_empty() {
        status["logs"] = Value::Object(logs);
    }
    let reconcile = reconcile::status(&read)?;
    if !reconcile.is_empty() {
        status["reconcile"] = Value::Object(reconcile);
    }
    Ok(status)
}

/// The `routes` of every desired body that has them, in the order of their names, as a JSON array for the proxy
/// module, which checks them.
pub(crate) fn routes(db: &Connection) -> Result<Vec<u8>, Error> {
    let mut query = db.prepare("SELECT body FROM item WHERE kind = 'desired' ORDER BY name").map_err(failed)?;
    let mut tables = Vec::new();
    for body in query.query_map([], |row| row.get::<_, String>(0)).map_err(failed)? {
        let mut body: Value = serde_json::from_str(&body.map_err(failed)?).map_err(failed)?;
        tables.extend(body.get_mut("routes").map(Value::take));
    }
    serde_json::to_vec(&tables).map_err(failed)
}

/// The newest revision, and the items after `after` in kind and name order: at most a page, and as many as
/// fit in `budget` bytes, but at least one. The last value is set when there are more.
pub fn page(
    db: &mut Connection, after: Option<&ItemKey>, budget: usize,
) -> Result<(u64, Vec<Item>, Option<ItemKey>), Error> {
    let word = |kind| Kind::from(kind).word();
    // No name is empty, so this is before the first.
    let (kind, name) = after.map_or(("", ""), |key| (word(key.kind), key.name.as_str()));
    let read = db.transaction().map_err(failed)?;
    let newest = revision(&read)?;
    let mut query = read
        .prepare(
            // A client knows only these two kinds.
            "SELECT kind, name, body, revision FROM item
             WHERE (kind, name) > (?1, ?2) AND kind IN ('server', 'desired')
             ORDER BY kind, name LIMIT ?3",
        )
        .map_err(failed)?;
    let mut rows = query.query(params![kind, name, MAX_PER_PAGE as i64 + 1]).map_err(failed)?;
    let (mut items, mut used) = (Vec::<Item>::new(), 0);
    while let Some(row) = rows.next().map_err(failed)? {
        let kind = match row.get::<_, String>(0).map_err(failed)?.as_str() {
            "server" => ItemKind::Server,
            _ => ItemKind::Desired,
        };
        let body: String = row.get(2).map_err(failed)?;
        let mut body: Value = serde_json::from_str(&body).map_err(failed)?;
        if kind == ItemKind::Desired {
            redacted(&mut body);
        }
        let item = Item {
            kind,
            name: row.get(1).map_err(failed)?,
            revision: row.get::<_, i64>(3).map_err(failed)? as u64,
            body: serde_json::from_value(body).map_err(failed)?,
        };
        used += serde_json::to_vec(&item).map_err(failed)?.len() + 1;
        if items.len() == MAX_PER_PAGE || (used > budget && !items.is_empty()) {
            let next = items.last().map(|last| ItemKey { kind: last.kind, name: last.name.clone() });
            return Ok((newest, items, next));
        }
        items.push(item);
    }
    Ok((newest, items, None))
}

/// The counts a `control.summary` task returns.
pub(crate) fn summary(db: &Connection) -> Result<Value, Error> {
    let count = |kind: Kind| {
        db.query_row("SELECT count(*) FROM item WHERE kind = ?1", [kind.word()], |row| row.get::<_, i64>(0))
            .map_err(failed)
    };
    Ok(json!({ "revision": revision(db)?, "servers": count(Kind::Server)?, "desired": count(Kind::Desired)? }))
}

/// `porthmos-node control <database> status | set <server|desired|channel|check|repo|logs> <name> | remove <server|desired|channel|check|repo|logs> <name>
/// | approve <plan> | build-log <project> <app> | queue <operation>`, run on the server as the Node's own user; `set` reads the body from stdin, which keeps it out of the
/// process list and shell history. Returns what to print.
pub fn command(args: Vec<OsString>) -> Result<String, Error> {
    let usage = || {
        invalid(
            "usage: control <database> status | set <server|desired|channel|check|repo|logs> <name> \
             | remove <server|desired|channel|check|repo|logs> <name> \
             | approve <plan> | build-log <project> <app> | queue <operation>",
        )
    };
    let mut args = args.into_iter();
    let database = args.next().ok_or_else(usage)?;
    let database = Path::new(&database);
    let words: Vec<String> = args.map(OsString::into_string).collect::<Result<_, _>>().map_err(|_| usage())?;
    let kind = |word: &str| match word {
        "server" => Ok(Kind::Server),
        "desired" => Ok(Kind::Desired),
        "channel" => Ok(Kind::Channel),
        "check" => Ok(Kind::Check),
        "repo" => Ok(Kind::Repo),
        "logs" => Ok(Kind::Logs),
        _ => Err(usage()),
    };
    let (kind, name, set) = match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["status"] => return Ok(status(&mut open(database)?)?.to_string()),
        // For `approve`, which shows it to root.
        ["statement", plan] => {
            let record = reconcile::statement(&mut open(database)?, plan)?;
            return serde_json::to_string(&record).map_err(failed);
        }
        ["approve", plan] => {
            let mut db = open(database)?;
            let revision = reconcile::approve(&mut db, &audit(database)?, &operator()?, plan)?;
            return Ok(json!({ "revision": revision }).to_string());
        }
        ["build-log", project, app] => {
            let log = reconcile::build_log(&database.with_file_name("builds"), project, app);
            return log.ok_or_else(|| invalid("no log of a build of that app is kept"));
        }
        ["queue", operation] => {
            let mut db = open(database)?;
            let id = tasks::queue(&mut db, &audit(database)?, &operator()?, operation)?;
            return Ok(json!({ "task": id }).to_string());
        }
        ["set", word, name] => (kind(word)?, name, true),
        ["remove", word, name] => (kind(word)?, name, false),
        _ => return Err(usage()),
    };
    let body = set.then(|| {
        let mut body = String::new();
        // One byte past the limit is enough to refuse it.
        let read = io::stdin().take(MAX_BODY_BYTES as u64 + 1).read_to_string(&mut body);
        read.map(|_| body).map_err(|_| invalid("the body cannot be read as text"))
    });
    let body = body.transpose()?;
    let mut db = open(database)?;
    let revision = change(&mut db, &audit(database)?, &operator()?, kind, name, body.as_deref())?;
    Ok(json!({ "revision": revision }).to_string())
}

pub(crate) fn audit(database: &Path) -> Result<AuditLog, Error> {
    AuditLog::open(&database.with_file_name("audit.jsonl"), chrono::Utc::now).map_err(failed)
}

/// Only an existing database: a mistyped path must not read as an empty control plane.
fn open(database: &Path) -> Result<Connection, Error> {
    if !database.is_file() {
        return Err(Error::new("node.control_no_database").cause("no Node database at this path"));
    }
    store::open(database, store::MIGRATIONS)
}

/// Who to record: the person behind `sudo`, else the user we run as.
pub(crate) fn operator() -> Result<Subject, Error> {
    let name = match env::var("SUDO_USER") {
        Ok(name) => name,
        Err(_) => User::from_uid(Uid::effective()).map_err(failed)?.ok_or_else(|| failed("unknown user"))?.name,
    };
    Ok(Subject::user(&name))
}

/// The body as it is stored: a JSON object, written one way so that the same one compares equal.
fn object(body: &str) -> Result<String, Error> {
    if body.len() > MAX_BODY_BYTES {
        return Err(invalid("the body is over 32 KiB"));
    }
    let value: Map<String, Value> = serde_json::from_str(body).map_err(|_| invalid("the body is not a JSON object"))?;
    let stored = Value::Object(value).to_string();
    // Numbers can grow when written back, and a reply nests the body a few levels deeper: both must still fit.
    if stored.len() > MAX_BODY_BYTES || serde_json::from_str::<Value>(&format!("[[[[{stored}]]]]")).is_err() {
        return Err(invalid("the body is too long or too deeply nested"));
    }
    Ok(stored)
}

/// The newest revision handed out; 0 before the first.
pub(crate) fn revision(db: &Connection) -> Result<u64, Error> {
    db.query_row("SELECT COALESCE(MAX(revision), 0) FROM change", [], |row| row.get::<_, i64>(0))
        .map(|revision| revision as u64)
        .map_err(failed)
}

fn invalid(why: &str) -> Error {
    Error::new("node.control_invalid").cause(why)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}

#[cfg(test)]
mod tests {
    use porthmos_ops::SubjectKind;

    use super::*;

    #[test]
    fn server_and_desired_entries_are_limited_in_number() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let by = Subject::new(SubjectKind::System, "test");
        for kind in [Kind::Server, Kind::Desired] {
            let fill = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
                        INSERT INTO item (kind, name, body, revision) SELECT ?1, i, '{}', 1 FROM n";
            db.execute(fill, params![kind.word(), MAX_ENTRIES]).unwrap();
            let mut set = |name, body| change(&mut db, &log, &by, kind, name, body);
            assert_eq!(set("one more", Some("{}")).unwrap_err().code, "node.control_invalid");
            set("1", Some(r#"{"a":1}"#)).unwrap();
            set("1", None).unwrap();
            set("one more", Some("{}")).unwrap();
        }
    }

    #[test]
    fn a_read_shows_env_names_only_and_cannot_be_written_back() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let by = Subject::new(SubjectKind::System, "test");
        let whole = r#"{"apps":{"web":{"env":{"TOKEN":"plain-value"},"image":"nginx"}}}"#;
        change(&mut db, &log, &by, Kind::Desired, "shop/prod", Some(whole)).unwrap();

        let (_, items, _) = page(&mut db, None, 1 << 20).unwrap();
        assert_eq!(items[0].body["apps"]["web"]["env"], json!(["TOKEN"]));
        assert_eq!(items[0].body["apps"]["web"]["image"], "nginx");

        let read = serde_json::to_string(&items[0].body).unwrap();
        for lossy in [&read, r#"{"apps":{"web":{"env":null}}}"#] {
            let refused = change(&mut db, &log, &by, Kind::Desired, "shop/prod", Some(lossy));
            assert_eq!(refused.unwrap_err().code, "node.control_invalid");
        }
        let kept: String = db.query_row("SELECT body FROM item", [], |row| row.get(0)).unwrap();
        assert!(kept.contains("plain-value"));
    }

    #[test]
    fn log_checks_are_limited_and_name_only_listed_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let by = Subject::new(SubjectKind::System, "test");
        let mut set = |kind, name: &str, body| change(&mut db, &log, &by, kind, name, Some(body));
        let in_file = r#"{"type":"log","target":"error","source":"file:app"}"#;
        assert_eq!(set(Kind::Check, "a", in_file).unwrap_err().code, "node.control_invalid");
        set(Kind::Logs, "app", r#"{"path":"/var/log/app.log"}"#).unwrap();
        set(Kind::Check, "0", in_file).unwrap();
        for n in 1..MAX_LOG_CHECKS {
            set(Kind::Check, &n.to_string(), r#"{"type":"log","target":"error"}"#).unwrap();
        }
        let one_more = set(Kind::Check, "one more", r#"{"type":"log","target":"error"}"#);
        assert_eq!(one_more.unwrap_err().code, "node.control_invalid");
        set(Kind::Check, "0", r#"{"type":"log","target":"panic"}"#).unwrap();
        set(Kind::Check, "one more", r#"{"type":"cpu"}"#).unwrap();
    }
}
