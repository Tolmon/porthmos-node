//! The journal, read by `journalctl` newest first. It is given no part of the text searched for.

use std::{path::Path, process::Stdio};

use serde_json::Value;
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, BufReader},
    process::Command,
    time::{Instant, timeout_at},
};

use crate::line::Page;

/// The longest entry read; `journalctl` sends `null` for a long field, so none is near this.
const MAX_ENTRY_BYTES: usize = 64 * 1024;

/// A cursor as `journalctl` writes one: `s=<hex>;i=<hex>;…`. It goes back to it as an argument.
fn cursor_like(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= 256 && cursor.bytes().all(|b| b.is_ascii_alphanumeric() || b"=;".contains(&b))
}

/// The next line, or its first `MAX_ENTRY_BYTES` with the rest thrown away; `None` at the end.
pub(crate) async fn entry(from: &mut (impl AsyncBufRead + Unpin), into: &mut Vec<u8>) -> std::io::Result<Option<()>> {
    into.clear();
    loop {
        let read = from.fill_buf().await?;
        if read.is_empty() {
            return Ok((!into.is_empty()).then_some(()));
        }
        let end = read.iter().position(|byte| *byte == b'\n');
        let part = &read[..end.unwrap_or(read.len())];
        into.extend_from_slice(&part[..part.len().min(MAX_ENTRY_BYTES - into.len())]);
        let used = part.len() + usize::from(end.is_some());
        from.consume(used);
        if end.is_some() {
            return Ok(Some(()));
        }
    }
}

/// A field as text: a string, or bytes when it is not UTF-8.
fn text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes.iter().filter_map(|byte| u8::try_from(byte.as_u64()?).ok()).collect();
            Some(String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => None,
    }
}

/// Returns the cursor to go on from, if there may be more.
pub(crate) async fn search(
    page: &mut Page, journalctl: &Path, cursor: Option<&str>, until: Instant,
) -> Result<Option<String>, &'static str> {
    let mut command = Command::new(journalctl);
    command.args(["--reverse", "--quiet", "--no-pager", "--output=json"]);
    command.arg("--output-fields=MESSAGE,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER");
    match cursor {
        // Not with `--since`, which `journalctl` does not take beside a cursor: we stop there ourselves.
        Some(cursor) if cursor_like(cursor) => command.arg(format!("--after-cursor={cursor}")),
        Some(_) => return Err("logs.bad_cursor"),
        None => command.arg(format!("--since=@{}", page.from / 1000)).arg(format!("--until=@{}", page.to / 1000 + 1)),
    };
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
    let mut child = command.spawn().map_err(|error| {
        tracing::warn!("cannot start journalctl: {error}");
        "logs.unavailable"
    })?;
    let mut out = BufReader::new(child.stdout.take().ok_or("logs.unavailable")?);
    let mut line = Vec::new();
    // The last entry dealt with.
    let mut seen: Option<String> = None;
    loop {
        // Out of time: the rest is for the next question. Checked here too, as entries already read come at
        // once, whatever the time.
        let read = match timeout_at(until, entry(&mut out, &mut line)).await {
            Ok(read) if Instant::now() < until => read.map_err(|_| "logs.unavailable")?,
            _ => return seen.or_else(|| cursor.map(Into::into)).map(Some).ok_or("logs.too_slow"),
        };
        if read.is_none() {
            break;
        }
        let Ok(found) = serde_json::from_slice::<Value>(&line) else { continue };
        let Some(here) = found["__CURSOR"].as_str().filter(|cursor| cursor_like(cursor)) else { continue };
        let at = found["__REALTIME_TIMESTAMP"].as_str().and_then(|at| at.parse::<u64>().ok()).map(|us| us / 1000);
        let Some(at) = at else { continue };
        if at < page.from {
            return Ok(None);
        }
        if at <= page.to
            && let Some(message) = text(&found["MESSAGE"])
        {
            let origin = text(&found["_SYSTEMD_UNIT"]).or_else(|| text(&found["SYSLOG_IDENTIFIER"]));
            if !page.add(Some(at), origin.as_deref().unwrap_or_default(), &message) {
                return Ok(seen);
            }
        }
        seen = Some(here.into());
    }
    // It ended by itself: a failure is not "nothing found".
    match timeout_at(until, child.wait()).await {
        Ok(Ok(status)) if !status.success() && seen.is_none() => {
            tracing::warn!("journalctl ended with {status}");
            Err("logs.unavailable")
        }
        _ => Ok(None),
    }
}
