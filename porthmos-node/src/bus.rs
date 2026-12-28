//! Facts that modules announce, such as that a service stopped, so that none of them has to call another.
//!
//! A module writes an event as one JSON line on its stdout and reads the others' on its stdin. The supervisor
//! stamps who sent it and passes it to every other module; the Node's own parts subscribe to the `Bus`.
//! Nothing is kept: a subscriber that falls more than `CAPACITY` events behind loses the oldest.

use std::io::{self, BufRead, Write};

use porthmos_api::MAX_TEXT_BYTES;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};

/// The longest line of an event, either way. Holds the longest `kind` and `about` with every byte escaped.
pub(crate) const MAX_EVENT_BYTES: usize = 1024;
/// The most events waiting for one subscriber.
const CAPACITY: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// The module it happened in. Whatever a module writes here is replaced by its name.
    #[serde(default)]
    pub source: String,
    /// Such as `service.stopped`: lower case, digits, `.` and `_`.
    pub kind: String,
    /// What it happened to, such as `nginx`; may be empty.
    pub about: String,
}

/// shortcut: one queue for all, so a module that floods it pushes out the others' events; limit each source
/// once there is a module that can.
pub type Bus = broadcast::Sender<Event>;

pub fn new() -> Bus {
    broadcast::Sender::new(CAPACITY)
}

/// The event in a module's line, or `None` if it is not one or breaks the bounds.
pub(crate) fn parse(line: &[u8], source: &str) -> Option<Event> {
    let mut event: Event = serde_json::from_slice(line).ok()?;
    let kind = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._".contains(&byte);
    let valid = !event.kind.is_empty()
        && event.kind.len() <= MAX_TEXT_BYTES
        && event.kind.bytes().all(kind)
        && event.about.len() <= MAX_TEXT_BYTES
        // They would let a module forge lines in a log.
        && !event.about.chars().any(char::is_control);
    valid.then(|| {
        event.source = source.to_owned();
        event
    })
}

pub(crate) fn line(event: &Event) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(event)?;
    line.push(b'\n');
    Ok(line)
}

/// The module's side: announces a fact. The supervisor ignores one that breaks the bounds of `Event`.
pub fn publish(kind: &str, about: &str) -> io::Result<()> {
    let line = line(&Event { source: String::new(), kind: kind.into(), about: about.into() })?;
    let mut out = io::stdout().lock();
    out.write_all(&line)?;
    out.flush()
}

/// The module's side: what the others announce, until the supervisor is gone. Call it once.
pub fn events() -> mpsc::Receiver<Event> {
    let (sender, receiver) = mpsc::channel(CAPACITY);
    // A thread of its own: a blocking read must not stop the beats, nor hold up the runtime's shutdown.
    std::thread::spawn(move || {
        for line in io::stdin().lock().split(b'\n') {
            let Ok(line) = line else { return };
            if let Ok(event) = serde_json::from_slice(&line)
                && sender.blocking_send(event).is_err()
            {
                return;
            }
        }
    });
    receiver
}
