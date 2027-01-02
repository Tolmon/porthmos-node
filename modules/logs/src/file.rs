//! A listed log file, read backwards from its end. Only the file itself: not what was rotated away.

use std::{
    fs, io,
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path},
    time::UNIX_EPOCH,
};

use nix::libc;
use serde::{Deserialize, Serialize};
use tokio::{task::yield_now, time::Instant};

use crate::line::{self, MAX_RAW_BYTES, Page};

/// Every listed file is under this folder, which is what the module's sandbox lets it read.
pub const ROOT: &str = "/var/log";
/// The most files listed on one server.
pub const MAX_FILES: usize = 32;
const CHUNK: usize = 64 * 1024;
/// The most read for one question, so that a huge file costs no more than that.
const MAX_READ: u64 = 32 << 20;

/// A `logs` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listed {
    pub path: String,
}

impl Listed {
    /// Why it cannot be used.
    pub fn check(&self) -> Result<(), &'static str> {
        let path = Path::new(&self.path);
        let plain = path.components().all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
        if self.path.len() > 512 || self.path.chars().any(char::is_control) || !plain {
            return Err("a path is at most 512 bytes, without `..` or control characters");
        }
        if !path.starts_with(ROOT) || path == Path::new(ROOT) {
            return Err("a log file is under /var/log");
        }
        Ok(())
    }
}

/// Opens the file if, links followed, it is a plain file under `root`. It does not wait on a pipe.
pub(crate) fn open(root: &Path, path: &str) -> io::Result<(fs::File, fs::Metadata)> {
    let real = fs::canonicalize(path)?;
    if !real.starts_with(fs::canonicalize(root)?) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW).open(real)?;
    let about = file.metadata()?;
    if !about.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((file, about))
}

/// Returns the cursor to go on from, if there may be more: the file and where in it the rest ends.
pub(crate) async fn search(
    page: &mut Page, root: &Path, listed: &Listed, cursor: Option<&str>, until: Instant,
) -> Result<Option<String>, &'static str> {
    let (file, about) = open(root, &listed.path).map_err(|error| {
        tracing::warn!("cannot open a listed file: {error}");
        "logs.unavailable"
    })?;
    let mut end = about.len();
    if let Some(cursor) = cursor {
        let (inode, at) = cursor.split_once(':').ok_or("logs.bad_cursor")?;
        let at: u64 = at.parse().map_err(|_| "logs.bad_cursor")?;
        // Rotated or cut short since: the place means nothing now.
        if inode.parse() != Ok(about.ino()) || at > end {
            return Err("logs.stale_cursor");
        }
        end = at;
    }
    // Lines without a time of their own are no newer than the last write.
    let written = about.modified().ok().and_then(|at| at.duration_since(UNIX_EPOCH).ok());
    let written = written.map_or(u64::MAX, |age| age.as_millis() as u64);
    if written < page.from {
        return Ok(None);
    }
    // A cursor is the client's word. One that points into a line must not show a piece of it, which the
    // patterns may not know for the secret it is a piece of: what is left of that line is passed over.
    let mut torn = false;
    if end > 0 && end < about.len() {
        let mut before = [0];
        file.read_exact_at(&mut before, end - 1).map_err(|_| "logs.unavailable")?;
        torn = before != *b"\n";
    }
    let cursor = |at: u64| Some(format!("{}:{at}", about.ino()));

    let mut chunk = vec![0; CHUNK];
    // The start of the line being put together, which reading backwards meets last.
    let mut line: Vec<u8> = Vec::new();
    // `at`: what is still to read. `done`: where the oldest line dealt with starts.
    let (mut at, mut done, mut read) = (end, end, 0);
    while at > 0 {
        let size = CHUNK.min(usize::try_from(at).unwrap_or(CHUNK));
        at -= size as u64;
        read += size as u64;
        file.read_exact_at(&mut chunk[..size], at).map_err(|_| "logs.unavailable")?;
        let mut upto = size;
        loop {
            let newline = chunk[..upto].iter().rposition(|byte| *byte == b'\n');
            let start = newline.map_or(0, |found| found + 1);
            // Only the head of a long line is kept.
            line.splice(0..0, chunk[start..upto].iter().copied());
            line.truncate(MAX_RAW_BYTES);
            if newline.is_none() && at > 0 {
                break;
            }
            if std::mem::take(&mut torn) {
                line.clear();
            }
            if !line.is_empty() {
                let text = String::from_utf8_lossy(&line);
                let time = line::timed(&text).map(|(ns, _)| ns / 1_000_000);
                // Times only fall from here on.
                if time.is_some_and(|time| time < page.from) {
                    return Ok(None);
                }
                if time.is_none_or(|time| time <= page.to) && !page.add(time, "", &text) {
                    return Ok(cursor(done));
                }
                line.clear();
            }
            done = at + start as u64;
            match newline {
                Some(found) => upto = found,
                None => break,
            }
        }
        if at > 0 && (read >= MAX_READ || Instant::now() >= until) {
            // A line longer than all that was read is passed over, or it would be read for ever.
            return Ok(cursor(if done < end { done } else { at }));
        }
        yield_now().await;
    }
    Ok(None)
}
