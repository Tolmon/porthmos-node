//! Keeps the proxy module told which routes the desired state holds.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use rusqlite::Connection;
use tokio::time::interval;

use crate::{
    PROXY,
    bus::{self, Bus},
    control,
};

/// How soon a change is served. The `control` command writes from another process, so the database is read.
const EVERY: Duration = Duration::from_secs(2);

/// Tells the module all the routes, again and again: it does nothing with those it has already served, and
/// this way it tries again after a restart, its own or Caddy's.
pub async fn tell(database: Arc<Mutex<Connection>>, bus: Bus) {
    let mut ticks = interval(EVERY);
    loop {
        ticks.tick().await;
        let routes = control::routes(&database.lock().expect("no holder of the lock panics"));
        match routes {
            // Said again at the next tick, so one the module did not take is not lost.
            Ok(routes) => _ = bus.tell(PROXY, bus::ROUTES, &routes),
            // Not told, so what is served stays.
            Err(error) => tracing::warn!("cannot read the routes: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use porthmos_audit::AuditLog;
    use porthmos_ops::Subject;

    use super::*;
    use crate::{control::Kind, store};

    #[test]
    fn the_routes_are_those_of_every_desired_body_that_has_them() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        let mut db = store::open(&dir.path().join("node.db"), store::MIGRATIONS).unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let by = Subject::user("root");
        for (kind, name, body) in [
            (Kind::Desired, "shop/test", r#"{"routes":{"b.example.com":{"app":"web","port":81}}}"#),
            (Kind::Desired, "shop/prod", r#"{"routes":{"a.example.com":{"app":"web","port":80}}}"#),
            (Kind::Desired, "shop/prod/web", r#"{"replicas":2}"#),
            (Kind::Server, "web-1", r#"{"routes":{"c.example.com":{}}}"#),
        ] {
            control::change(&mut db, &log, &by, kind, name, Some(body)).unwrap();
        }
        assert_eq!(
            String::from_utf8(control::routes(&db).unwrap()).unwrap(),
            r#"[{"a.example.com":{"app":"web","port":80}},{"b.example.com":{"app":"web","port":81}}]"#
        );
    }
}
