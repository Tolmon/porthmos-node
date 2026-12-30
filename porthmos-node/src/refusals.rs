//! Writes refusals to the audit log, but only so many from one peer, so that a peer cannot rotate older
//! entries away. The ones held back are counted and the count is written when the window ends. Reads of a
//! secret are bounded the same way.

use std::{
    collections::HashMap,
    mem::{Discriminant, discriminant},
    sync::{Arc, Mutex},
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_ops::Subject;
use serde_json::{Value, json};
use tokio::time::{Instant, sleep_until};

use crate::handler;

/// How many refusals of one peer are written in full per `WINDOW`.
const BURST: u32 = 10;
const WINDOW: Duration = Duration::from_secs(60 * 60);
/// Allowances told apart at once, one per peer and outcome. Any beyond share one for each outcome.
const MAX_PEERS: usize = 256;

struct Window {
    since: Instant,
    written: u32,
    suppressed: u64,
}

impl Window {
    /// Whether it says nothing that a new one would not.
    fn over(&self) -> bool {
        self.suppressed == 0 && self.since.elapsed() >= WINDOW
    }
}

/// Keyed by outcome too, so that what is held back is counted as what it was.
type Peers = HashMap<(String, Discriminant<Outcome>), Window>;

/// An audit log's gate for refusals. Clones share the allowances.
///
/// shortcut: a count still held when the Node stops is lost; write it out once there is a clean shutdown.
#[derive(Clone)]
pub struct Refusals {
    log: AuditLog,
    peers: Arc<Mutex<Peers>>,
}

impl Refusals {
    pub fn new(log: AuditLog) -> Self {
        Self { log, peers: Arc::default() }
    }

    /// Writes the refusal, or counts it when `peer` has had its share. Must run inside a Tokio runtime.
    pub(crate) fn append(
        &self, peer: &str, subject: &Subject, action: &str, outcome: Outcome, payload: Value,
    ) -> Result<(), Error> {
        let key = {
            let mut peers = self.peers.lock().expect("no holder of the lock panics");
            if peers.len() >= MAX_PEERS {
                peers.retain(|_, window| !window.over());
            }
            let mut key = (peer.to_owned(), discriminant(&outcome));
            if peers.len() >= MAX_PEERS && !peers.contains_key(&key) {
                key.0 = "others".into();
            }
            let fresh = || Window { since: Instant::now(), written: 0, suppressed: 0 };
            let window = peers.entry(key.clone()).or_insert_with(fresh);
            if window.over() {
                *window = fresh();
            }
            if window.written >= BURST {
                window.suppressed += 1;
                if window.suppressed == 1 {
                    self.report_at(window.since + WINDOW, key, subject.clone(), outcome);
                }
                return Ok(());
            }
            window.written += 1;
            key
        };
        let written = handler::append(&self.log, subject, action, outcome, payload);
        // What was not written does not use up the share: a broken log must keep answering with an error.
        if written.is_err()
            && let Some(window) = self.peers.lock().expect("no holder of the lock panics").get_mut(&key)
        {
            window.written = window.written.saturating_sub(1);
        }
        written
    }

    /// Writes how many of `peer`'s refusals were held back, and gives it a new allowance.
    fn report_at(&self, when: Instant, key: (String, Discriminant<Outcome>), subject: Subject, held: Outcome) {
        let this = self.clone();
        tokio::spawn(async move {
            sleep_until(when).await;
            let window = this.peers.lock().expect("no holder of the lock panics").remove(&key);
            let Some(window) = window else { return };
            let payload = json!({ "peer": key.0, "suppressed": window.suppressed, "seconds": WINDOW.as_secs() });
            let action = match held {
                Outcome::Ok => "node.reads_suppressed",
                _ => "node.refusals_suppressed",
            };
            if let Err(error) = handler::append(&this.log, &subject, action, held, payload) {
                tracing::error!("audit of suppressed refusals failed: {}", error.code);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use porthmos_ops::SubjectKind;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn past_the_peers_told_apart_a_refusal_is_never_counted_as_a_success() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let refusals = Refusals::new(AuditLog::open(&path, chrono::Utc::now).unwrap());
        let subject = Subject::new(SubjectKind::System, "deploy");
        let append = |peer: &str, outcome| refusals.append(peer, &subject, "read", outcome, json!({})).unwrap();
        for n in 0..MAX_PEERS {
            append(&n.to_string(), Outcome::Ok);
        }
        for (outcome, count) in [(Outcome::Ok, 44), (Outcome::Denied, 30), (Outcome::Failed, 20)] {
            (0..count).for_each(|n| append(&format!("late-{n}"), outcome));
        }
        tokio::time::sleep(WINDOW + Duration::from_secs(1)).await;

        let records = porthmos_audit::read(&path, 1000).unwrap().0;
        let counted: Vec<_> = records.iter().filter(|r| r.action.ends_with("_suppressed")).collect();
        assert_eq!(counted.len(), 3);
        for (action, outcome, held) in [
            ("node.reads_suppressed", Outcome::Ok, 34),
            ("node.refusals_suppressed", Outcome::Denied, 20),
            ("node.refusals_suppressed", Outcome::Failed, 10),
        ] {
            let found = |r: &&&porthmos_audit::Record| r.action == action && r.outcome == outcome;
            assert_eq!(counted.iter().find(found).unwrap().payload["suppressed"], held, "{action} {outcome:?}");
        }
    }
}
