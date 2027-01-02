//! What the Node does for the logs module: passes it the `logs` entries, and a client's question once it is
//! counted and audited. Neither the text searched for nor a line that was found is written anywhere.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use porthmos_api::logs::{Message, Source, decode, encode};
use porthmos_audit::Outcome;
use porthmos_error::Error;
use porthmos_module_checks::Kind;
use porthmos_module_logs::{Config, Named, Rule};
use porthmos_ops::Subject;
use rusqlite::Connection;
use serde_json::json;
use tokio::time::{Instant, sleep};

use crate::{LOGS, bus, bus::Bus, handler, roles::Gate};

/// How soon a change made by another process, such as the `control` command, is seen.
const LOOK: Duration = Duration::from_secs(2);

/// Where a question searches, as the audit log names it.
pub(crate) fn resource(source: &Source) -> String {
    match source {
        Source::Journal => "journal".into(),
        Source::File { name } => format!("file/{name}"),
        Source::Container { name } => format!("container/{name}"),
    }
}

/// The module's answer to a permitted question. It runs apart from us, so what it says is checked like a
/// peer's.
pub(crate) async fn search(
    bus: &Bus, gate: &Gate, by: &Subject, uid: u32, question: &Message, until: Instant,
) -> Result<Message, Error> {
    let Message::Logs { source, from, to, cursor, .. } = question else {
        return Err(Error::new("node.unexpected_message"));
    };
    let _turn = gate.searching.try_acquire().map_err(|_| Error::new("node.busy"))?;
    gate.take_search(uid)?;
    let payload = json!({
        "subject": by.label(), "role": by.roles.first(), "resource": resource(source),
        "from": from, "to": to, "next_page": cursor.is_some(),
    });
    // Written first: nothing is read that cannot be recorded.
    handler::append(&gate.log, by, "node.logs_search", Outcome::Ok, payload)?;
    let unavailable = || Error::new("node.logs_unavailable");
    let answer = bus.ask(LOGS, &encode(question)?, until).await.ok_or_else(unavailable)?;
    match decode(&answer) {
        Ok(page @ Message::LogsPage { .. }) => Ok(page),
        _ => Err(unavailable()),
    }
}

/// Tells the module its files and rules when it connects and whenever they change.
pub async fn run(db: Arc<Mutex<Connection>>, bus: Bus) {
    let mut told: Option<(u64, Vec<u8>)> = None;
    loop {
        sleep(LOOK).await;
        let Some(connection) = bus.connection(LOGS) else { continue };
        let config = config(&db.lock().expect("no holder of the lock panics"));
        let line = match config {
            Ok(line) => line,
            Err(error) => {
                tracing::warn!("cannot read the log files and rules: {}", error.code);
                continue;
            }
        };
        let now = (connection, line);
        if told.as_ref() != Some(&now) && bus.tell(LOGS, bus::CONFIG, &now.1) {
            told = Some(now);
        }
    }
}

fn config(db: &Connection) -> Result<Vec<u8>, Error> {
    let failed = |error: rusqlite::Error| Error::new("node.store_failed").cause(error);
    let mut query = db.prepare("SELECT name, body FROM item WHERE kind = 'logs' ORDER BY name").map_err(failed)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(failed)?;
    let mut files = Vec::new();
    for row in rows {
        let (name, body) = row.map_err(failed)?;
        match serde_json::from_str(&body) {
            Ok(file) => files.push(Named { name, file }),
            Err(_) => tracing::warn!("log file {name} cannot be used"),
        }
    }
    let rules = crate::checks::entries(db)?.into_iter().filter(|named| named.check.kind == Kind::Log);
    let rules = rules.map(|named| Rule {
        text: named.check.target.clone(),
        file: named.check.file().map(Into::into),
        above: named.check.above(),
        interval: named.check.interval(),
        name: named.name,
    });
    serde_json::to_vec(&Config { files, rules: rules.collect() })
        .map_err(|error| Error::new("node.store_failed").cause(error))
}
