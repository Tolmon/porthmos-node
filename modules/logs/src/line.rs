//! What a line goes through before it may leave the module, and the page it is put on.

use std::sync::LazyLock;

use porthmos_api::logs::{Line, MAX_LINE_BYTES, MAX_LINES, MAX_PAGE_BYTES};
use porthmos_redact::Redactor;

/// The most of one line that is looked at.
pub(crate) const MAX_RAW_BYTES: usize = 8 * 1024;
/// Room in a page for what is not lines: the cursor, escaped at worst, and the names of the fields.
const FRAME_BYTES: usize = 8 * 1024;

/// The lines of a private key come one by one here, without the header that would tell them apart, so a line
/// that is nothing but a long run of base64 goes too.
static REDACTOR: LazyLock<Redactor> = LazyLock::new(|| {
    // Each line of a message of several, and after the time a line of a file starts with.
    let base64 = r"(?m)^(?:\d{4}-\d\d-\d\dT\S+[ \t])?\s*[A-Za-z0-9+/]{64,}={0,2}\s*$";
    Redactor::new().with_pattern("base64_line", base64).expect("the pattern is valid")
});

/// Without terminal escape sequences, so that they cannot hide a secret from the patterns or reach a terminal.
fn strip_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // Parameters, then one byte that ends it.
            Some('[') => drop(chars.find(|c| ('@'..='~').contains(c))),
            // A title or a link: up to a bell or the end of the next escape.
            Some(']') => {
                if chars.find(|c| *c == '\u{7}' || *c == '\u{1b}') == Some('\u{1b}') {
                    chars.next();
                }
            }
            _ => {}
        }
    }
    out
}

/// At most `max` bytes of `text`, cut between characters.
pub(crate) fn cut(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The text as it may be sent: redacted, on one line, with no control character but the tab.
pub(crate) fn clean(raw: &str) -> String {
    let mut raw = strip_escapes(cut(raw, MAX_RAW_BYTES));
    // Before the line breaks go: a block of several lines is told by them.
    raw = REDACTOR.text(raw.trim_end_matches(['\n', '\r'])).text;
    let plain = |c: char| match c {
        '\n' | '\r' => ' ',
        '\t' => c,
        // Not controls to Rust, but they reorder or break what a terminal shows.
        '\u{2028}' | '\u{2029}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '\u{fffd}',
        c if c.is_control() => '\u{fffd}',
        c => c,
    };
    let text: String = raw.chars().map(plain).collect();
    cut(&text, MAX_LINE_BYTES).into()
}

/// The time a line starts with, written as RFC 3339, in nanoseconds since the epoch, and the rest of it.
pub(crate) fn timed(line: &str) -> Option<(u64, &str)> {
    let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
    let at = chrono::DateTime::parse_from_rfc3339(word).ok()?.timestamp_nanos_opt()?;
    Some((u64::try_from(at).ok()?, rest))
}

/// The lines found so far, newest first.
pub(crate) struct Page {
    pub(crate) from: u64,
    pub(crate) to: u64,
    contains: String,
    bytes: usize,
    pub(crate) lines: Vec<Line>,
    /// Matching lines are only counted, and none is kept.
    counting: bool,
    pub(crate) counted: u32,
}

impl Page {
    pub(crate) fn new(from: u64, to: u64, contains: &str) -> Self {
        Self { from, to, contains: contains.into(), bytes: 0, lines: Vec::new(), counting: false, counted: 0 }
    }

    /// One that counts the matching lines of any time, and is never full.
    pub(crate) fn counting(contains: &str) -> Self {
        Self { counting: true, ..Self::new(0, u64::MAX, contains) }
    }

    /// Takes the line if it matches. `false` when it matches and there is no room for it: ask for it again.
    pub(crate) fn add(&mut self, at: Option<u64>, origin: &str, raw: &str) -> bool {
        // Cheap first: the patterns only run over lines that could match. So a placeholder itself is not found.
        if !strip_escapes(raw).contains(&self.contains) && !raw.contains('\n') {
            return true;
        }
        let text = clean(raw);
        if !text.contains(&self.contains) {
            return true;
        }
        if self.counting {
            self.counted = self.counted.saturating_add(1);
            return true;
        }
        let origin = cut(&clean(origin), porthmos_api::MAX_TEXT_BYTES).to_owned();
        let line = Line { at, origin, text };
        let size = serde_json::to_vec(&line).map_or(MAX_PAGE_BYTES, |bytes| bytes.len() + 1);
        if self.lines.len() >= MAX_LINES || self.bytes + size > MAX_PAGE_BYTES - FRAME_BYTES {
            return false;
        }
        self.bytes += size;
        self.lines.push(line);
        true
    }
}
