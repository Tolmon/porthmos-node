//! Writes refusals to the audit log, but only so many from one peer, so that a peer cannot rotate older
//! entries away. The ones held back are counted and the count is written when the window ends. Reads of a
//! secret are bounded the same way.

use std::{
    collections::HashMap,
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
/// Peers told apart at once. Any beyond share one allowance.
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

/// An audit log's gate for refusals. Clones share the allowances.
///
/// shortcut: a count still held when the Node stops is lost; write it out once there is a clean shutdown.
#[derive(Clone)]
pub struct Refusals {
    log: AuditLog,
    peers: Arc<Mutex<HashMap<String, Window>>>,
}

impl Refusals {
    pub fn new(log: AuditLog) -> Self {
        Self { log, peers: Arc::default() }
    }

    /// Writes the refusal, or counts it when `peer` has had its share. Must run inside a Tokio runtime.
    pub(crate) fn append(
        &self, peer: &str, subject: &Subject, action: &str, outcome: Outcome, payload: Value,
    ) -> Result<(), Error> {
        let peer = {
            let mut peers = self.peers.lock().expect("no holder of the lock panics");
            if peers.len() >= MAX_PEERS {
                peers.retain(|_, window| !window.over());
            }
            let peer = if peers.len() < MAX_PEERS || peers.contains_key(peer) { peer } else { "others" };
            let fresh = || Window { since: Instant::now(), written: 0, suppressed: 0 };
            let window = peers.entry(peer.to_owned()).or_insert_with(fresh);
            if window.over() {
                *window = fresh();
            }
            if window.written >= BURST {
                window.suppressed += 1;
                if window.suppressed == 1 {
                    self.report_at(window.since + WINDOW, peer.to_owned(), subject.clone(), outcome);
                }
                return Ok(());
            }
            window.written += 1;
            peer.to_owned()
        };
        let written = handler::append(&self.log, subject, action, outcome, payload);
        // What was not written does not use up the share: a broken log must keep answering with an error.
        if written.is_err()
            && let Some(window) = self.peers.lock().expect("no holder of the lock panics").get_mut(&peer)
        {
            window.written = window.written.saturating_sub(1);
        }
        written
    }

    /// Writes how many of `peer`'s refusals were held back, and gives it a new allowance.
    fn report_at(&self, when: Instant, peer: String, subject: Subject, held: Outcome) {
        let this = self.clone();
        tokio::spawn(async move {
            sleep_until(when).await;
            let window = this.peers.lock().expect("no holder of the lock panics").remove(&peer);
            let Some(window) = window else { return };
            let payload = json!({ "peer": peer, "suppressed": window.suppressed, "seconds": WINDOW.as_secs() });
            let (action, outcome) = match held {
                Outcome::Ok => ("node.reads_suppressed", Outcome::Ok),
                _ => ("node.refusals_suppressed", Outcome::Denied),
            };
            if let Err(error) = handler::append(&this.log, &subject, action, outcome, payload) {
                eprintln!("audit of suppressed refusals failed: {}", error.code);
            }
        });
    }
}
