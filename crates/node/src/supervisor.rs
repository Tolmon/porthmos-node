//! Listens to the modules, which systemd runs (see `module`), and reports the ones that stop.
//!
//! A module shares nothing with the Node or with another module: not a user, memory or a file. Its only tie is
//! the Node's connection to its socket, on which it says it is alive and publishes events (see `bus`) and is
//! told the others'; what it has to log goes to the journal.

use std::{convert::Infallible, future::Future, path::PathBuf, time::Duration};

use porthmos_api::{MAX_MESSAGE_BYTES, discovery::MAX_REPORT_BYTES, processes};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{
        UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{
        broadcast::{Receiver, error::RecvError},
        mpsc,
    },
    time::{Instant, sleep, timeout},
};

use crate::{
    DISCOVERY, LOGS, METRICS, REPO, SCRAPE,
    bus::{self, Bus, Event, MAX_ANSWER_BYTES, MAX_EVENT_BYTES},
};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// A module this long without a beat is taken for hung. Must be well above a second, the beat.
    pub silence: Duration,
    /// The pause before connecting again, doubled each time up to `max_delay`.
    pub first_delay: Duration,
    /// Also how long a connection must last for the pause to start again at `first_delay`.
    pub max_delay: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            silence: Duration::from_secs(10),
            first_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
        }
    }
}

/// Stays connected to the module at `socket`, for ever. Connecting starts it if it is not running; restarting
/// one that exits or hangs is systemd's job.
///
/// The module is subscribed to `bus` from this call on, so what is published while it restarts waits for it.
/// Its own events go out under `name`, and so does `module.stopped` each time one that was alive is lost.
pub fn supervise(name: &str, socket: PathBuf, limits: Limits, bus: Bus) -> impl Future<Output = Infallible> {
    let mut events = bus.subscribe();
    async move {
        let mut delay = limits.first_delay;
        loop {
            let started = Instant::now();
            match UnixStream::connect(&socket).await {
                Ok(stream) => {
                    let (from, to) = stream.into_split();
                    let mut alive = false;
                    let lines = bus.link(name);
                    let why = tokio::select! {
                        why = listen(from, name, limits.silence, &bus, &mut alive) => why,
                        never = feed(to, name, &mut events, lines) => match never {},
                    };
                    tracing::warn!("module {name} {why}");
                    bus.unlink(name);
                    // Whatever it last read is not current any more.
                    bus.set_report(name, None);
                    if name == DISCOVERY {
                        bus.set_processes(Vec::new());
                    }
                    if alive {
                        // Nobody listening is not a failure.
                        let _ =
                            bus.send(Event { source: name.into(), kind: "module.stopped".into(), about: why.into() });
                    }
                }
                Err(error) => tracing::warn!("module {name} cannot be reached: {error}"),
            }
            if started.elapsed() >= limits.max_delay {
                delay = limits.first_delay;
            }
            sleep(delay).await;
            delay = (delay * 2).min(limits.max_delay);
        }
    }
}

/// Reads the module's beats (empty lines), reports, answers and events until it goes wrong, and says how. `alive` is set once
/// it has said something.
async fn listen(from: OwnedReadHalf, name: &str, silence: Duration, bus: &Bus, alive: &mut bool) -> &'static str {
    let mut from = BufReader::new(from);
    let mut line = Vec::new();
    // The pages of the process list so far.
    let mut pages = Vec::new();
    loop {
        line.clear();
        // As long as an event first; only a report or an answer may go on.
        let mut most = MAX_EVENT_BYTES;
        loop {
            let mut capped = (&mut from).take((most + 1 - line.len()) as u64);
            match timeout(silence, capped.read_until(b'\n', &mut line)).await {
                Err(_) => return "went silent",
                Ok(Ok(0) | Err(_)) => return "closed its connection",
                Ok(Ok(_)) => *alive = true,
            }
            if line.len() <= most {
                if line.ends_with(b"\n") {
                    break;
                }
            } else if most == MAX_EVENT_BYTES && line.starts_with(bus::REPORT) {
                most = bus::REPORT.len() + MAX_REPORT_BYTES + 1;
            } else if most == MAX_EVENT_BYTES && line.starts_with(bus::PROCESSES) {
                most = bus::PROCESSES.len() + MAX_MESSAGE_BYTES + 1;
            } else if most == MAX_EVENT_BYTES && line.starts_with(bus::ANSWER) {
                most = MAX_ANSWER_BYTES;
            } else {
                return "sent too long a line";
            }
        }
        if line == b"\n" {
            continue;
        }
        if let Some(report) = line.strip_prefix(bus::REPORT) {
            let report = report.trim_ascii_end();
            // Metrics records what the others read, and reads nothing itself.
            let _ = match name {
                DISCOVERY => {
                    crate::checks::figures(bus, report);
                    bus.tell(METRICS, bus::REPORT, report)
                }
                SCRAPE => bus.tell(METRICS, bus::SCRAPED, report),
                LOGS => crate::checks::count(bus, report),
                _ => false,
            };
            // One for each repository, so that one does not take another's place.
            if name == REPO {
                bus.polled(report.to_vec());
            } else {
                bus.set_report(name, Some(report.to_vec()));
            }
            continue;
        }
        if let Some(page) = line.strip_prefix(bus::PROCESSES) {
            if name == DISCOVERY {
                take_page(bus, &mut pages, page.trim_ascii_end());
            }
            continue;
        }
        if let Some(answer) = line.strip_prefix(bus::ANSWER) {
            bus.answered(name, answer.strip_suffix(b"\n").unwrap_or(answer));
            continue;
        }
        match bus::parse(&line, name) {
            // Nobody listening is not a failure.
            Some(event) => drop(bus.send(event)),
            // Not the line itself: it could forge lines in our log.
            None => tracing::warn!("module {name}: ignored a line that is not an event"),
        }
    }
}

/// The most pages of one process list: twice what the longest command lines need.
const MAX_PROCESS_PAGES: usize = 64;

/// Checked like a peer's. The list is kept once its last page is here.
fn take_page(bus: &Bus, pages: &mut Vec<processes::Message>, page: &[u8]) {
    let more = match processes::decode(page) {
        Ok(page @ processes::Message::ProcessesPage { more, .. }) if pages.len() < MAX_PROCESS_PAGES => {
            pages.push(page);
            more
        }
        _ => {
            tracing::warn!("module {DISCOVERY} sent a process list we cannot read");
            pages.clear();
            return;
        }
    };
    if !more {
        bus.set_processes(std::mem::take(pages));
    }
}

/// Passes the others' events and the Node's own `lines` to the module, for as long as it is connected. A module that does not read them
/// holds up only itself: the bus drops the oldest.
async fn feed(
    mut to: OwnedWriteHalf, name: &str, events: &mut Receiver<Event>, mut lines: mpsc::Receiver<Vec<u8>>,
) -> Infallible {
    loop {
        let line = tokio::select! {
            line = lines.recv() => match line {
                Some(line) => line,
                None => break,
            },
            event = events.recv() => match event {
                Ok(event) if event.source == name => continue,
                Ok(event) => match bus::line(&event) {
                    Ok(line) => line,
                    Err(_) => continue,
                },
                Err(RecvError::Lagged(lost)) => {
                    tracing::warn!("module {name} missed {lost} events");
                    continue;
                }
                Err(RecvError::Closed) => break,
            },
        };
        if to.write_all(&line).await.is_err() {
            break;
        }
    }
    // The module is gone or going; `listen` reports that.
    std::future::pending().await
}
