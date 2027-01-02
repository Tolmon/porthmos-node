//! Facts that modules announce, such as that a service stopped, so that none of them has to call another.
//!
//! A module writes an event as one JSON line on its stdout and reads the others' on its stdin, both its
//! connection to the Node. The supervisor stamps who sent it and passes it to every other module; the Node's
//! own parts subscribe to the `Bus`.
//! A subscriber that falls more than `CAPACITY` events behind loses the oldest. For clients, the `Bus` also
//! keeps the newest events in memory, numbered; a restart forgets them.
//!
//! On the same connection the Node can also tell one module something: a report for it to record, the routes to serve, or a
//! question it answers (`Bus::ask`, `told` and `answer`).

use std::{
    collections::{HashMap, VecDeque},
    io::{self, BufRead, Write},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use porthmos_api::{MAX_EVENTS_PER_BATCH, MAX_MESSAGE_BYTES, MAX_TEXT_BYTES, Message, encode, processes};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Semaphore, broadcast, mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};

/// The longest line of an event, either way. Holds the longest `kind` and `about` with every byte escaped.
pub(crate) const MAX_EVENT_BYTES: usize = 1024;
/// The most events waiting for one subscriber.
const CAPACITY: usize = 256;
/// The most events kept for clients, and the most of them from one source.
const KEPT: usize = 512;
const KEPT_PER_SOURCE: usize = 128;
/// The longest a client's read waits for an event.
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(7);
/// The most polls of the repo module waiting to be taken in.
const MAX_POLLED: usize = 32;
/// The most reads waiting at once, so that they cannot take every connection.
const MAX_WAITING: usize = 32;
/// The most lines waiting to be told to one module, so also its most unanswered questions.
const MAX_UNTOLD: usize = 64;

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

/// Where events are published. Clones share everything.
#[derive(Clone)]
pub struct Bus(Arc<Shared>);

struct Shared {
    live: broadcast::Sender<Event>,
    /// New at each start, so that a cursor from before it is recognised.
    boot: String,
    ring: Mutex<Ring>,
    /// The newest `seq`, to wake the reads that wait.
    newest: watch::Sender<u64>,
    waiting: Semaphore,
    /// Each module's latest report, for as long as it is connected.
    reports: Mutex<HashMap<String, Vec<u8>>>,
    /// The discovery module's last whole process list, a page each.
    processes: Mutex<Arc<Vec<processes::Message>>>,
    /// The repo module's polls not yet taken in.
    polled: Mutex<VecDeque<Vec<u8>>>,
    /// The modules connected, to tell and ask them things.
    links: Mutex<HashMap<String, Link>>,
    /// The connections made so far.
    linked: AtomicU64,
}

struct Link {
    /// Which connection this is.
    number: u64,
    to: mpsc::Sender<Vec<u8>>,
    /// The number of the last question.
    asked: u64,
    waiting: HashMap<u64, oneshot::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Ring {
    events: VecDeque<porthmos_api::Event>,
    last: u64,
    /// The newest `seq` no longer kept; a cursor below it has missed something.
    dropped: u64,
}

pub fn new() -> Bus {
    let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    Bus(Arc::new(Shared {
        live: broadcast::Sender::new(CAPACITY),
        boot: format!("{:x}", started.as_nanos()),
        ring: Mutex::default(),
        newest: watch::Sender::new(0),
        waiting: Semaphore::new(MAX_WAITING),
        reports: Mutex::default(),
        processes: Mutex::default(),
        polled: Mutex::default(),
        links: Mutex::default(),
        linked: AtomicU64::new(0),
    }))
}

impl Bus {
    /// Keeps `report` as the latest from `source`, or forgets it. Unlike an event it is state, and is asked for.
    pub(crate) fn set_report(&self, source: &str, report: Option<Vec<u8>>) {
        let mut reports = self.0.reports.lock().expect("no holder of the lock panics");
        match report {
            Some(report) => reports.insert(source.into(), report),
            None => reports.remove(source),
        };
    }

    /// The latest report of `source`, as it sent it: whoever reads it checks it.
    pub fn report(&self, source: &str) -> Option<Vec<u8>> {
        self.0.reports.lock().expect("no holder of the lock panics").get(source).cloned()
    }

    pub(crate) fn set_processes(&self, pages: Vec<processes::Message>) {
        *self.0.processes.lock().expect("no holder of the lock panics") = Arc::new(pages);
    }

    /// Empty while there is no list.
    pub(crate) fn processes(&self) -> Arc<Vec<processes::Message>> {
        self.0.processes.lock().expect("no holder of the lock panics").clone()
    }

    /// Unlike a report, one for each repository is kept until `take_polled`; the oldest go past `MAX_POLLED`.
    pub(crate) fn polled(&self, report: Vec<u8>) {
        let mut polled = self.0.polled.lock().expect("no holder of the lock panics");
        if polled.len() == MAX_POLLED {
            polled.pop_front();
        }
        polled.push_back(report);
    }

    pub(crate) fn take_polled(&self) -> Vec<Vec<u8>> {
        self.0.polled.lock().expect("no holder of the lock panics").drain(..).collect()
    }

    fn links(&self) -> MutexGuard<'_, HashMap<String, Link>> {
        self.0.links.lock().expect("no holder of the lock panics")
    }

    /// The lines to write to module `name`, now that it is connected.
    pub(crate) fn link(&self, name: &str) -> mpsc::Receiver<Vec<u8>> {
        let (to, lines) = mpsc::channel(MAX_UNTOLD);
        let number = self.0.linked.fetch_add(1, Ordering::Relaxed);
        self.links().insert(name.into(), Link { number, to, asked: 0, waiting: HashMap::new() });
        lines
    }

    /// The module is gone: whoever waits for its answer gets none.
    pub(crate) fn unlink(&self, name: &str) {
        self.links().remove(name);
    }

    /// Passes a report to module `name`, unless it is not connected or is not keeping up. `word` says whose:
    /// `REPORT` for discovery's, `SCRAPED` for scrape's.
    pub(crate) fn tell(&self, name: &str, word: &[u8], report: &[u8]) -> bool {
        let links = self.links();
        links.get(name).is_some_and(|link| link.to.try_send([word, report, b"\n"].concat()).is_ok())
    }

    /// A number that is new each time module `name` connects, or `None` while it is not.
    pub(crate) fn connection(&self, name: &str) -> Option<u64> {
        self.links().get(name).map(|link| link.number)
    }

    /// Asks module `name` and waits until `until` for its answer. `question` has no line breaks.
    pub(crate) async fn ask(&self, name: &str, question: &[u8], until: Instant) -> Option<Vec<u8>> {
        let answer = {
            let mut links = self.links();
            let link = links.get_mut(name)?;
            // Those nobody waits for any more.
            link.waiting.retain(|_, waiting| !waiting.is_closed());
            link.asked += 1;
            let line = [ASK, format!("{} ", link.asked).as_bytes(), question, b"\n"].concat();
            link.to.try_send(line).ok()?;
            let (answered, answer) = oneshot::channel();
            link.waiting.insert(link.asked, answered);
            answer
        };
        timeout_at(until, answer).await.ok()?.ok()
    }

    /// Takes what module `name` wrote after `ANSWER`.
    pub(crate) fn answered(&self, name: &str, line: &[u8]) {
        let Some(space) = line.iter().position(|byte| *byte == b' ') else { return };
        let Some(id) = std::str::from_utf8(&line[..space]).ok().and_then(|id| id.parse().ok()) else { return };
        let waiting = self.links().get_mut(name).and_then(|link| link.waiting.remove(&id));
        if let Some(waiting) = waiting {
            // Whoever asked may have given up.
            let _ = waiting.send(line[space + 1..].to_vec());
        }
    }

    /// Keeps the event and passes it on. The error means nobody is subscribed; it is kept all the same.
    pub fn send(&self, event: Event) -> Result<usize, broadcast::error::SendError<Event>> {
        self.keep(&event);
        self.0.live.send(event)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.0.live.subscribe()
    }

    fn ring(&self) -> MutexGuard<'_, Ring> {
        self.0.ring.lock().expect("no holder of the lock panics")
    }

    fn keep(&self, event: &Event) {
        let mut ring = self.ring();
        let Event { source, kind, about } = event.clone();
        let at = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default();
        let kept = porthmos_api::Event { seq: ring.last + 1, at, source, kind, about };
        // One that no message can hold would make every read fail for as long as it is kept.
        let (boot, events) = (self.0.boot.clone(), vec![kept.clone()]);
        if encode(&Message::EventBatch { boot, next: kept.seq, lost: false, events }).is_err() {
            tracing::warn!("an event breaks the bounds of a message and is not kept");
            return;
        }
        let mut of_source = ring.events.iter().enumerate().filter(|(_, old)| old.source == kept.source);
        let oldest = of_source.next().map(|(index, _)| index);
        let dropped = match oldest {
            Some(index) if of_source.count() + 1 >= KEPT_PER_SOURCE => ring.events.remove(index),
            _ if ring.events.len() >= KEPT => ring.events.pop_front(),
            _ => None,
        };
        if let Some(dropped) = dropped {
            ring.dropped = ring.dropped.max(dropped.seq);
        }
        ring.last = kept.seq;
        ring.events.push_back(kept);
        self.0.newest.send_replace(ring.last);
    }

    /// The `event_batch` that answers a cursor, at once.
    fn since(&self, boot: Option<&str>, after: Option<u64>) -> Message {
        let ring = self.ring();
        let (after, lost) = match (boot, after) {
            (Some(boot), Some(after)) if boot == self.0.boot && after <= ring.last => (after, after < ring.dropped),
            (None, None) => (0, false),
            _ => (0, true),
        };
        let newer = ring.events.iter().filter(|event| event.seq > after);
        let events: Vec<_> = newer.take(MAX_EVENTS_PER_BATCH).cloned().collect();
        let next = events.last().map_or(ring.last, |event| event.seq);
        Message::EventBatch { boot: self.0.boot.clone(), next, lost, events }
    }

    /// As `since`, but with nothing to tell it waits until `until` for an event, if not too many already do.
    pub(crate) async fn read(&self, boot: Option<&str>, after: Option<u64>, until: Instant) -> Message {
        // Subscribed first, so an event between the look and the wait still wakes us.
        let mut newest = self.0.newest.subscribe();
        let batch = self.since(boot, after);
        if !matches!(&batch, Message::EventBatch { lost: false, events, .. } if events.is_empty()) {
            return batch;
        }
        let Ok(_waiting) = self.0.waiting.try_acquire() else { return batch };
        let _ = timeout_at(until, newest.changed()).await;
        self.since(boot, after)
    }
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

/// What a module writes before a report: one line, the rest of which is the report.
pub(crate) const REPORT: &[u8] = b"report ";

/// Hands the Node the latest state the module has read, from inside the module. `report` has no line breaks.
pub fn report(report: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[REPORT, report, b"\n"].concat())?;
    out.flush()
}

/// What the discovery module writes before a page of its process list, which is kept apart from its report.
pub(crate) const PROCESSES: &[u8] = b"processes ";

/// Hands the Node one page of the process list, from inside the module. `page` has no line breaks.
pub fn processes(page: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[PROCESSES, page, b"\n"].concat())?;
    out.flush()
}

/// What the Node writes before a question and a module before its answer: one line, the word, the question's
/// number and the rest.
const ASK: &[u8] = b"ask ";
pub(crate) const SCRAPED: &[u8] = b"scraped ";
pub(crate) const ROUTES: &[u8] = b"routes ";
pub(crate) const CONFIG: &[u8] = b"config ";
pub(crate) const ANSWER: &[u8] = b"answer ";
/// The longest line of an answer: the word, the number and a message.
pub(crate) const MAX_ANSWER_BYTES: usize = ANSWER.len() + 21 + MAX_MESSAGE_BYTES;

/// What the Node tells one module, apart from events.
#[derive(Debug, PartialEq, Eq)]
pub enum Told {
    /// A report to record, unchecked.
    Report(Vec<u8>),
    /// A reading of the Prometheus endpoints to record, unchecked.
    Scraped(Vec<u8>),
    /// The routes the desired state holds, unchecked.
    Routes(Vec<u8>),
    /// Notify's channels or repo's entries, with their secrets.
    Config(Vec<u8>),
    /// What another module announced.
    Event(Event),
    /// A question to give `answer` with the same number.
    Asked(u64, Vec<u8>),
}

fn parse_told(line: &[u8]) -> Option<Told> {
    if let Some(report) = line.strip_prefix(REPORT) {
        return Some(Told::Report(report.to_vec()));
    }
    if let Some(scrape) = line.strip_prefix(SCRAPED) {
        return Some(Told::Scraped(scrape.to_vec()));
    }
    if let Some(routes) = line.strip_prefix(ROUTES) {
        return Some(Told::Routes(routes.to_vec()));
    }
    if let Some(config) = line.strip_prefix(CONFIG) {
        return Some(Told::Config(config.to_vec()));
    }
    if line.first() == Some(&b'{') {
        return serde_json::from_slice(line).ok().map(Told::Event);
    }
    let line = line.strip_prefix(ASK)?;
    let space = line.iter().position(|byte| *byte == b' ')?;
    let id = std::str::from_utf8(&line[..space]).ok()?.parse().ok()?;
    Some(Told::Asked(id, line[space + 1..].to_vec()))
}

/// The module's side: what the Node tells it, until the Node is gone. Call it once, and not beside `events`.
pub fn told() -> mpsc::Receiver<Told> {
    let (sender, receiver) = mpsc::channel(MAX_UNTOLD);
    // A thread of its own, as in `events`.
    std::thread::spawn(move || {
        for line in io::stdin().lock().split(b'\n') {
            let Ok(line) = line else { return };
            if let Some(told) = parse_told(&line)
                && sender.blocking_send(told).is_err()
            {
                return;
            }
        }
    });
    receiver
}

/// The module's side: answers a question. `answer` has no line breaks.
pub fn answer(id: u64, answer: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&[ANSWER, format!("{id} ").as_bytes(), answer, b"\n"].concat())?;
    out.flush()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_module_reads_only_what_it_is_told() {
        assert_eq!(parse_told(b"report {}"), Some(Told::Report(b"{}".to_vec())));
        assert_eq!(parse_told(b"ask 7 {\"a\": 1}"), Some(Told::Asked(7, b"{\"a\": 1}".to_vec())));
        assert_eq!(parse_told(b"scraped {}"), Some(Told::Scraped(b"{}".to_vec())));
        assert_eq!(parse_told(b"routes []"), Some(Told::Routes(b"[]".to_vec())));
        assert_eq!(parse_told(b"config {}"), Some(Told::Config(b"{}".to_vec())));
        let event = Event { source: String::new(), kind: "a".into(), about: String::new() };
        assert_eq!(parse_told(b"{\"kind\":\"a\",\"about\":\"\"}"), Some(Told::Event(event)));
        for other in [&b"ask x {}"[..], b"ask 7", b"{}", b""] {
            assert_eq!(parse_told(other), None);
        }
    }

    #[tokio::test]
    async fn a_question_gets_its_own_answer_or_none() {
        let bus = new();
        let soon = || Instant::now() + Duration::from_secs(5);
        assert_eq!(bus.ask("metrics", b"q", soon()).await, None, "not connected");
        let mut lines = bus.link("metrics");
        let asked = tokio::spawn({
            let bus = bus.clone();
            async move { bus.ask("metrics", b"q", soon()).await }
        });
        assert_eq!(lines.recv().await.unwrap(), b"ask 1 q\n");
        bus.answered("metrics", b"2 not ours");
        bus.answered("metrics", b"1 yes it is");
        assert_eq!(asked.await.unwrap(), Some(b"yes it is".to_vec()));

        let asked = tokio::spawn({
            let bus = bus.clone();
            async move { bus.ask("metrics", b"q", soon()).await }
        });
        lines.recv().await.unwrap();
        bus.unlink("metrics");
        assert_eq!(asked.await.unwrap(), None);
    }
}
