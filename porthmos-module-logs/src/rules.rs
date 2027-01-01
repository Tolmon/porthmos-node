//! Counts, at each rule's interval, the lines added to the journal or a listed file that hold a fixed text. Only
//! a rule's name and a number are told: no line leaves. A line is counted as a search would find it, so a rule
//! cannot be used to guess at a secret that was removed.

use std::{
    collections::HashMap,
    os::unix::fs::{FileExt, MetadataExt},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tokio::{
    sync::watch,
    task::yield_now,
    time::{Instant, sleep},
};

use crate::{Config, Places, file, journal, line, line::Page};

/// The most rules counted on one server.
pub const MAX_RULES: usize = 16;
/// How long one rule is counted for, so that all of them take no more than half a minute.
const TIME: Duration = Duration::from_secs(2);
/// The most of a file read for one count; what was added before it is passed over.
const MAX_NEW: u64 = 4 << 20;
/// An entry reaches the journal a moment after it was made: the newest is left for the next count.
const LAG: u64 = 1000;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub text: String,
    /// The name of a listed file; the journal without one.
    pub file: Option<String>,
    /// Needed here only to know whether a count of a part of what was added says enough.
    pub above: u8,
    /// In seconds.
    pub interval: u64,
}

/// All that leaves the module.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Count {
    pub name: String,
    /// `None` when the source could not be read, or only a part of it that holds no more than `above`.
    pub count: Option<u32>,
}

/// Where the next count starts.
/// shortcut: kept in memory, so what is written while the module is down is not counted.
enum Mark {
    /// The time counted up to, in milliseconds.
    Journal(u64),
    /// The file and the end of the last whole line counted; `None` before the first look.
    File(Option<(u64, u64)>),
}

impl Mark {
    fn new(rule: &Rule, now: u64) -> Self {
        match rule.file {
            Some(_) => Self::File(None),
            None => Self::Journal(now),
        }
    }
}

/// How many lines were added that hold the rule's text. `None` when there is nothing to tell yet, `Some(None)` when
/// it could not be counted.
async fn count(rule: &Rule, mark: &mut Mark, config: &Config, places: &Places, now: u64) -> Option<Option<u32>> {
    let until = Instant::now() + TIME;
    let mut page = Page::counting(&rule.text);
    let all = match mark {
        Mark::Journal(after) => {
            let to = now.saturating_sub(LAG);
            if to <= *after {
                // Also after the clock was set back, which must not stop the rule for as long.
                *after = to;
                return None;
            }
            (page.from, page.to) = (*after + 1, to);
            // A search that fails is made again for the same time. A cursor back: it ran out of time.
            journal::search(&mut page, &places.journalctl, None, until).await.ok().map(|cursor| {
                *after = to;
                cursor.is_none()
            })
        }
        Mark::File(mark) => match config.files.iter().find(|listed| Some(&listed.name) == rule.file.as_ref()) {
            Some(listed) => match added(&mut page, mark, places, &listed.file, until).await {
                Some(None) => return None,
                read => read.flatten(),
            },
            None => None,
        },
    };
    Some(all.filter(|all| *all || page.counted > u32::from(rule.above)).map(|_| page.counted))
}

/// Counts the whole lines written since `mark`. `false` when only a part of them was looked at, `None` inside
/// when this was the first look, `None` when the file could not be read.
/// shortcut: what was added to a file between the last look and its rotation is not counted.
async fn added(
    page: &mut Page, mark: &mut Option<(u64, u64)>, places: &Places, listed: &file::Listed, until: Instant,
) -> Option<Option<bool>> {
    let (file, about) = file::open(&places.root, &listed.path)
        .map_err(|error| tracing::warn!("cannot open a listed file: {error}"))
        .ok()?;
    let (inode, len) = (about.ino(), about.len());
    let Some((was, at)) = *mark else {
        *mark = Some((inode, len));
        return Some(None);
    };
    // Another file, or one cut short, is read from its start.
    let at = if was == inode && at <= len { at } else { 0 };
    let start = at.max(len.saturating_sub(MAX_NEW));
    let mut new = vec![0; usize::try_from(len - start).ok()?];
    file.read_exact_at(&mut new, start).ok()?;
    // Starting inside a line: a piece of it is not counted, as the patterns may not know it for a secret.
    let mut torn = false;
    if start > 0 {
        let mut before = [0];
        file.read_exact_at(&mut before, start - 1).ok()?;
        torn = before != *b"\n";
    }
    let whole = new.iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1);
    // One line longer than all that is read is passed over, or it would hold the rest back for ever.
    let end = if whole == 0 && new.len() as u64 == MAX_NEW { len } else { start + whole as u64 };
    *mark = Some((inode, end));
    for (number, line) in new[..whole].split_inclusive(|byte| *byte == b'\n').enumerate() {
        if number % 1000 == 999 {
            if Instant::now() >= until {
                return Some(Some(false));
            }
            yield_now().await;
        }
        if number > 0 || !torn {
            let line = &line[..line.len().min(line::MAX_RAW_BYTES)];
            page.add(None, "", &String::from_utf8_lossy(line));
        }
    }
    // A line longer than all that is read was passed over unseen.
    Some(Some(start == at && (whole > 0 || end != len || new.is_empty())))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_millis() as u64)
}

/// Counts the rules of the newest `Config`, one at a time, until it can change no more.
pub async fn watch(places: &Places, mut configs: watch::Receiver<Config>, report: impl Fn(Count)) {
    let mut kept = HashMap::<String, (Rule, Mark, Instant)>::new();
    loop {
        let config = configs.borrow_and_update().clone();
        let mut old = std::mem::take(&mut kept);
        for rule in config.rules.iter().take(MAX_RULES) {
            let same = old.remove(&rule.name).filter(|(was, ..)| was == rule);
            let (_, mut mark, mut due) = same.unwrap_or_else(|| (rule.clone(), Mark::new(rule, now()), Instant::now()));
            if Instant::now() >= due {
                if let Some(count) = count(rule, &mut mark, &config, places, now()).await {
                    report(Count { name: rule.name.clone(), count });
                }
                due = Instant::now() + Duration::from_secs(rule.interval.max(1));
            }
            kept.insert(rule.name.clone(), (rule.clone(), mark, due));
        }
        if configs.has_changed().is_err() {
            return;
        }
        sleep(Duration::from_millis(200)).await;
    }
}

#[cfg(test)]
mod tests;
