//! The scheduler: work queued in the Node's database, run one at a time by the running Node, with or without
//! a desktop. Each task goes through a `Handler`, so it is authorised, bounded and audited.
//!
//! A task runs at most once: one that was running when the Node stopped is marked failed, not run again.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use porthmos_api::control::{MAX_PER_PAGE, Task, TaskState};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_ops::{Grants, Operation, Policy, Risk, Subject};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};
use serde_json::{Value, json};
use tokio::time::sleep;

use crate::{
    control,
    handler::{self, Engine, Handler, Limits},
};

/// The only operation so far; modules bring their own.
pub const SUMMARY: &str = "control.summary";
/// How often an idle Node looks for work, which another process (`control queue`) may have added.
const POLL: Duration = Duration::from_secs(1);
/// Finished tasks kept; older ones are forgotten when another is queued.
const KEPT: i64 = 1000;
/// Tasks waiting at once; one more is refused.
const MAX_QUEUED: i64 = 100;
const LIMITS: Limits =
    Limits { time: Duration::from_secs(30), concurrent: 1, failures: 3, cooldown: Duration::from_secs(30) };

/// Queues `operation` for the Node to run and returns the task's id. On disk and audited before this
/// returns, or not queued.
pub fn queue(db: &mut Connection, log: &AuditLog, by: &Subject, operation: &str) -> Result<u64, Error> {
    let entry = db.transaction_with_behavior(TransactionBehavior::Immediate).map_err(failed)?;
    let id = queue_in(&entry, log, by, operation)?;
    entry.commit().map_err(failed)?;
    Ok(id)
}

/// `queue` as part of the caller's transaction, which has to be committed.
pub(crate) fn queue_in(entry: &Transaction, log: &AuditLog, by: &Subject, operation: &str) -> Result<u64, Error> {
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._".contains(&byte);
    if operation.is_empty() || operation.len() > 128 || !operation.bytes().all(plain) {
        return Err(Error::new("node.control_invalid").cause("an operation is lower case, digits, `.` and `_`"));
    }
    let queued_by = serde_json::to_string(by).map_err(failed)?;
    let waiting: i64 =
        entry.query_row("SELECT count(*) FROM task WHERE state = 'queued'", [], |row| row.get(0)).map_err(failed)?;
    if waiting >= MAX_QUEUED {
        return Err(Error::new("node.task_queue_full"));
    }
    entry
        .execute(
            "INSERT INTO task (queued_at, queued_by, operation, state)
             VALUES (CAST(unixepoch('subsec') * 1000 AS INTEGER), ?1, ?2, 'queued')",
            [queued_by.as_str(), operation],
        )
        .map_err(failed)?;
    let id = entry.last_insert_rowid();
    entry.execute("DELETE FROM task WHERE id <= ?1 AND state IN ('done', 'failed')", [id - KEPT]).map_err(failed)?;
    let payload = json!({
        "subject": by.label(), "role": by.roles.first(), "resource": format!("task/{id}"), "operation": operation,
    });
    handler::append(log, by, "node.task_queued", Outcome::Ok, payload)?;
    Ok(id as u64)
}

/// The tasks after id `after`, oldest first: at most a page, and as many as fit in `budget` bytes, but at
/// least one. The second value is set when there are more.
pub fn page(db: &Connection, after: u64, budget: usize) -> Result<(Vec<Task>, Option<u64>), Error> {
    let after = i64::try_from(after).unwrap_or(i64::MAX);
    let mut query = db
        .prepare(
            "SELECT id, operation, queued_by, queued_at, state, finished_at, code, result
             FROM task WHERE id > ?1 ORDER BY id LIMIT ?2",
        )
        .map_err(failed)?;
    let mut rows = query.query(params![after, MAX_PER_PAGE as i64 + 1]).map_err(failed)?;
    let (mut tasks, mut used) = (Vec::<Task>::new(), 0);
    while let Some(row) = rows.next().map_err(failed)? {
        let task = task(row)?;
        used += serde_json::to_vec(&task).map_err(failed)?.len() + 1;
        if tasks.len() == MAX_PER_PAGE || (used > budget && !tasks.is_empty()) {
            let next = tasks.last().map(|last| last.id);
            return Ok((tasks, next));
        }
        tasks.push(task);
    }
    Ok((tasks, None))
}

fn task(row: &Row) -> Result<Task, Error> {
    let queued_by: String = row.get(2).map_err(failed)?;
    let queued_by: Subject = serde_json::from_str(&queued_by).map_err(failed)?;
    let state = match row.get::<_, String>(4).map_err(failed)?.as_str() {
        "queued" => TaskState::Queued,
        "running" => TaskState::Running,
        "done" => TaskState::Done,
        _ => TaskState::Failed,
    };
    let result: Option<String> = row.get(7).map_err(failed)?;
    Ok(Task {
        id: row.get::<_, i64>(0).map_err(failed)? as u64,
        operation: row.get(1).map_err(failed)?,
        queued_by: queued_by.label(),
        queued_at: row.get::<_, i64>(3).map_err(failed)? as u64,
        state,
        finished_at: row.get::<_, Option<i64>>(5).map_err(failed)?.map(|at| at as u64),
        code: row.get(6).map_err(failed)?,
        result: result.map(|result| serde_json::from_str(&result)).transpose().map_err(failed)?,
    })
}

/// Runs queued tasks for ever.
pub async fn run(db: Arc<Mutex<Connection>>, log: AuditLog) {
    if let Err(error) = interrupted(&db.lock().expect("no holder of the lock panics")) {
        tracing::error!("scheduler: {error}");
    }
    let handler = handler(db.clone(), log);
    loop {
        match next(&db, &handler).await {
            Ok(true) => {}
            Ok(false) => sleep(POLL).await,
            Err(error) => {
                tracing::error!("scheduler: {}", error.code);
                sleep(POLL).await;
            }
        }
    }
}

/// No role is granted here: whoever queued, only operations that read are run.
fn handler(db: Arc<Mutex<Connection>>, log: AuditLog) -> Handler<ControlEngine> {
    Handler::new("control", ControlEngine(db), Grants::default(), Policy::default(), LIMITS, log)
}

/// What a stop left half done. Its effect is unknown, so it is not run again.
fn interrupted(db: &Connection) -> Result<(), Error> {
    db.execute(
        "UPDATE task SET state = 'failed', code = 'node.task_interrupted',
         finished_at = CAST(unixepoch('subsec') * 1000 AS INTEGER) WHERE state = 'running'",
        [],
    )
    .map_err(failed)?;
    Ok(())
}

/// Runs the oldest queued task, if there is one.
async fn next(db: &Mutex<Connection>, handler: &Handler<ControlEngine>) -> Result<bool, Error> {
    // Marked running before it runs, so that a crash cannot make it run twice.
    let claimed: Option<(i64, String, String)> = db
        .lock()
        .expect("no holder of the lock panics")
        .query_row(
            "UPDATE task SET state = 'running' WHERE id = (SELECT min(id) FROM task WHERE state = 'queued')
             RETURNING id, operation, queued_by",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(failed)?;
    let Some((id, name, queued_by)) = claimed else { return Ok(false) };
    let mut subject: Subject = serde_json::from_str(&queued_by).map_err(failed)?;
    // The role let them queue it; to the handler, which grants no role anything, it would mean "ask first".
    subject.roles.clear();
    let operation = Operation::new(subject, name, format!("task/{id}"), Risk::Read);
    let (state, result, code) = match handler.call(operation).await {
        Ok(result) => ("done", Some(result.to_string()), None),
        Err(error) => ("failed", None, Some(error.code)),
    };
    db.lock()
        .expect("no holder of the lock panics")
        .execute(
            "UPDATE task SET state = ?2, result = ?3, code = ?4,
             finished_at = CAST(unixepoch('subsec') * 1000 AS INTEGER) WHERE id = ?1",
            params![id, state, result, code.as_deref()],
        )
        .map_err(failed)?;
    Ok(true)
}

/// What the control plane itself can run.
struct ControlEngine(Arc<Mutex<Connection>>);

impl Engine for ControlEngine {
    fn risk(&self, operation: &str) -> Option<Risk> {
        (operation == SUMMARY).then_some(Risk::Read)
    }

    fn check(&self, _: &Operation) -> Result<(), Error> {
        Ok(())
    }

    async fn run(&self, _: &Operation) -> Result<Value, Error> {
        control::summary(&self.0.lock().expect("no holder of the lock panics"))
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::*;
    use crate::store;

    fn private_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[tokio::test]
    async fn a_task_runs_once_and_one_cut_off_is_not_run_again() {
        let dir = private_dir();
        let db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
        let db = Arc::new(Mutex::new(db));
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let ann = Subject::user("ann");
        {
            let mut db = db.lock().unwrap();
            for operation in [SUMMARY, "control.nope", SUMMARY] {
                queue(&mut db, &log, &ann, operation).unwrap();
            }
            db.execute("UPDATE task SET state = 'running' WHERE id = 1", []).unwrap();
            interrupted(&db).unwrap();
        }
        let handler = handler(db.clone(), log);
        while next(&db, &handler).await.unwrap() {}

        let (tasks, more) = page(&db.lock().unwrap(), 0, usize::MAX).unwrap();
        let ended: Vec<_> = tasks.iter().map(|task| (task.state, task.code.as_deref())).collect();
        assert_eq!(
            ended,
            [
                (TaskState::Failed, Some("node.task_interrupted")),
                (TaskState::Failed, Some("node.unknown_operation")),
                (TaskState::Done, None),
            ]
        );
        assert_eq!(tasks[2].result, Some(json!({ "revision": 0, "servers": 0, "desired": 0 })));
        assert_eq!(more, None);
        // A page always holds one, however small the budget.
        let (one, more) = page(&db.lock().unwrap(), 1, 0).unwrap();
        assert_eq!((one.len(), one[0].id, more), (1, 2, Some(2)));
    }

    #[test]
    fn the_queue_is_bounded() {
        let dir = private_dir();
        let mut db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        for _ in 0..MAX_QUEUED {
            queue(&mut db, &log, &Subject::user("ann"), SUMMARY).unwrap();
        }
        let full = queue(&mut db, &log, &Subject::user("ann"), SUMMARY).unwrap_err();
        assert_eq!(full.code, "node.task_queue_full");
    }
}
