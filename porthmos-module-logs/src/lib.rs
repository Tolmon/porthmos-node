//! Searches a server's logs on demand: the journal through `journalctl`, the files its owner listed and,
//! through whoever holds Docker, its containers. Nothing is stored or indexed.
//!
//! A log line is written by whoever can write to that log, so it is hostile data. Every read is bounded in
//! size and time, a line is stripped of what could drive a terminal and of the secrets the patterns see, and
//! the text searched for is looked for only in what is left, so that a search cannot be used to guess at what
//! was removed.
//!
//! It counts the lines its rules look for (`watch_rules`); only the counts leave.
//!
//! It also follows Caddy's journal for the certificates Caddy could not get or renew (`watch_certificates`).

mod certificates;
mod file;
mod journal;
mod line;
mod rules;

use std::{path::PathBuf, time::Duration};

use porthmos_api::logs::{Line, Message, Source};
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::line::Page;

pub use certificates::watch as watch_certificates;
pub use file::{Listed, MAX_FILES, ROOT};
pub use rules::{Count, MAX_RULES, Rule, watch as watch_rules};

/// How long one question is worked on. Well within the Node's connection.
const TIME: Duration = Duration::from_secs(5);
/// The most lines asked of Docker at once.
pub const CONTAINER_LINES: u16 = 500;
/// The most bytes of one line that come from Docker; the rest is cut before it gets here.
pub const CONTAINER_LINE_BYTES: usize = 2048;

/// Where `journalctl` and the log files are.
#[derive(Clone, Debug)]
pub struct Places {
    pub journalctl: PathBuf,
    /// Every listed file is under it.
    pub root: PathBuf,
}

impl Default for Places {
    fn default() -> Self {
        Self { journalctl: "/usr/bin/journalctl".into(), root: ROOT.into() }
    }
}

/// The files the owner listed and the rules to count, as the Node passes them on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub files: Vec<Named>,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub file: Listed,
}

/// Docker's logs, which only someone with more rights can read.
pub trait Containers {
    /// The newest `lines` lines of the container named `name` between the two times, oldest first, each
    /// starting with the time Docker gave it. The error is a problem code.
    fn logs(
        &mut self, name: &str, since_ns: u64, until_ns: u64, lines: u16,
    ) -> impl Future<Output = Result<Vec<String>, &'static str>>;
}

/// The answer to one `logs` question; `None` if it is not one.
pub async fn answer(
    question: &Message, config: &Config, places: &Places, containers: &mut impl Containers,
) -> Option<Message> {
    let Message::Logs { source, from, to, contains, cursor, .. } = question else { return None };
    let mut page = Page::new(*from, *to, contains);
    let until = Instant::now() + TIME;
    let cursor = cursor.as_deref();
    let done = match source {
        Source::Journal => journal::search(&mut page, &places.journalctl, cursor, until).await,
        Source::File { name } => match config.files.iter().find(|listed| listed.name == *name) {
            Some(listed) => file::search(&mut page, &places.root, &listed.file, cursor, until).await,
            None => Err("logs.unknown_source"),
        },
        Source::Container { name } => container(&mut page, containers, name, cursor).await,
    };
    let (lines, next, problem): (Vec<Line>, _, _) = match done {
        Ok(next) => (page.lines, next, None),
        Err(code) => (Vec::new(), None, Some(code.to_owned())),
    };
    Some(Message::LogsPage { lines, next, problem })
}

/// Its cursor is the newest time, in nanoseconds, that is still to be read.
/// shortcut: two lines with the same nanosecond on a page's edge lose one; Docker gives nothing finer.
async fn container(
    page: &mut Page, containers: &mut impl Containers, name: &str, cursor: Option<&str>,
) -> Result<Option<String>, &'static str> {
    let since = page.from.saturating_mul(1_000_000);
    let newest = page.to.saturating_mul(1_000_000).saturating_add(999_999);
    // A cursor is the client's word: it does not reach past the time asked about, which is what is audited.
    let until = match cursor {
        Some(cursor) => cursor.parse::<u64>().map_err(|_| "logs.bad_cursor")?.min(newest),
        None => newest,
    };
    if until < since {
        return Ok(None);
    }
    let lines = containers.logs(name, since, until, CONTAINER_LINES).await?;
    let more = lines.len() >= usize::from(CONTAINER_LINES);
    let mut oldest = None;
    for line in lines.iter().rev() {
        // A line that was cut may end in a piece of a token, too short for the patterns to know it: that
        // goes. The cut can fall a little short of the bound, between two characters.
        let line = if line.len() + 4 > CONTAINER_LINE_BYTES {
            line.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || "+/=_-.\u{fffd}".contains(c))
        } else {
            line.as_str()
        };
        let (at, text) = match line::timed(line) {
            Some((at, rest)) => (Some(at), rest),
            None => (None, line),
        };
        if at.is_some_and(|at| at > until || at < since) {
            continue;
        }
        if !page.add(at.map(|at| at / 1_000_000), "", text) {
            // Full: this one and what is older are for the next page.
            return Ok(Some(at.or(oldest).unwrap_or(until).to_string()));
        }
        oldest = at.map(|at| at.saturating_sub(1)).or(oldest);
    }
    Ok(oldest.filter(|at| more && *at >= since && *at < until).map(|at| at.to_string()))
}

#[cfg(test)]
mod tests;
