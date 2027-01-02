//! What the Node does for the checks module: passes it the `check` entries and the server's figures.

use std::{sync::Arc, time::Duration};

use porthmos_api::discovery;
use porthmos_error::Error;
use porthmos_module_checks::{Check, Config, Counted, Figures, Named};
use rusqlite::Connection;
use tokio::time::sleep;

use crate::{CHECKS, bus, bus::Bus, secrets::Secrets};

/// How soon a change made by another process, such as the `control` command, is seen.
const LOOK: Duration = Duration::from_secs(2);

/// Tells the module its checks when it connects and whenever they change.
pub async fn run(secrets: Arc<Secrets>, bus: Bus) {
    let mut told: Option<(u64, Vec<u8>)> = None;
    loop {
        sleep(LOOK).await;
        let Some(connection) = bus.connection(CHECKS) else { continue };
        let db = secrets.database();
        let config = entries(&db.lock().expect("no holder of the lock panics"))
            .and_then(|checks| serde_json::to_vec(&Config { checks }).map_err(failed));
        let line = match config {
            Ok(line) => line,
            Err(error) => {
                tracing::warn!("cannot read the checks: {}", error.code);
                continue;
            }
        };
        let now = (connection, line);
        if told.as_ref() != Some(&now) && bus.tell(CHECKS, bus::CONFIG, &now.1) {
            told = Some(now);
        }
    }
}

/// Passes on what the checks judge of a discovery report, and nothing else of it: the module has the network.
pub(crate) fn figures(bus: &Bus, report: &[u8]) {
    if bus.connection(CHECKS).is_none() {
        return;
    }
    // One that cannot be read is logged where it is asked for.
    let Ok(report) = discovery::decode_report(report) else { return };
    let cpu_percent = report.cpu.and_then(|cpu| cpu.percent);
    let figures = Figures { cpu_percent, memory: report.memory, disks: report.disks };
    if let Ok(line) = serde_json::to_vec(&figures) {
        bus.tell(CHECKS, bus::REPORT, &line);
    }
}

/// Passes on a count of the logs module: a name and a number, and nothing else it may have said.
pub(crate) fn count(bus: &Bus, report: &[u8]) -> bool {
    let Ok(porthmos_module_logs::Count { name, count }) = serde_json::from_slice(report) else {
        tracing::warn!("module logs sent a count we cannot read");
        return false;
    };
    serde_json::to_vec(&Counted { name, count }).is_ok_and(|line| bus.tell(CHECKS, bus::REPORT, &line))
}

pub(crate) fn entries(db: &Connection) -> Result<Vec<Named>, Error> {
    let mut query = db.prepare("SELECT name, body FROM item WHERE kind = 'check' ORDER BY name").map_err(failed)?;
    let rows = query.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).map_err(failed)?;
    let mut checks = Vec::new();
    for row in rows {
        let (name, body) = row.map_err(failed)?;
        match serde_json::from_str::<Check>(&body).ok().filter(|check| check.check().is_ok()) {
            Some(check) => checks.push(Named { name, check }),
            None => tracing::warn!("check {name} cannot be used"),
        }
    }
    Ok(checks)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.store_failed").cause(error)
}
