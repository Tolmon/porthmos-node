//! What a `check` entry of the control plane holds, and what the Node passes this module.

use chrono::DateTime;
use porthmos_api::discovery::{Disk, Memory};
use porthmos_net::{Url, host_port};
use serde::{Deserialize, Serialize};

/// The longest group, as for an entry's name.
const MAX_GROUP_BYTES: usize = 128;
/// The shortest and the longest pause between tries, in seconds.
const INTERVAL: std::ops::RangeInclusive<u64> = 10..=86_400;
const MAX_TIMEOUT: u64 = 60;
/// The most `log` checks on one server, and the longest text one looks for.
pub const MAX_LOG_CHECKS: usize = 16;
pub const MAX_LOG_TEXT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Http,
    Tcp,
    Certificate,
    /// The server's own figures, as discovery read them.
    Cpu,
    Memory,
    Disk,
    /// How many lines holding a text the logs module counted.
    Log,
}

impl Kind {
    /// Judged by the server's figures rather than by connecting anywhere.
    pub(crate) fn metric(self) -> bool {
        matches!(self, Self::Cpu | Self::Memory | Self::Disk)
    }
}

/// One `check` entry.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    #[serde(rename = "type")]
    pub kind: Kind,
    /// The address an `http` check asks, `host:port`, the mount point of a `disk` check (all without one), or the
    /// text a `log` check counts.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    /// The percentage a `cpu`, `memory` or `disk` check misses above, 90 without it; the matching lines in one
    /// interval a `log` check misses above, 0 without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub above: Option<u8>,
    /// Where a `log` check looks: `file:<name>` of a listed log file, or the journal without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The status an `http` check wants; any 2xx without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Checks of one group are told of as one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Seconds between tries, 60 without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    /// Seconds one try may take, 10 without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Such as `2026-12-31T06:00:00Z`: it runs and tells nothing until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub silence_until: Option<String>,
}

impl Check {
    /// What is wrong with it, without repeating any of it.
    pub fn check(&self) -> Result<(), &'static str> {
        match self.kind {
            Kind::Http => drop(Url::parse(&self.target)?),
            Kind::Tcp | Kind::Certificate => drop(host_port(&self.target).ok_or("target is host:port")?),
            Kind::Cpu | Kind::Memory if !self.target.is_empty() => return Err("a cpu or memory check has no target"),
            Kind::Disk if !self.target.is_empty() && !self.target.starts_with('/') => {
                return Err("the target of a disk check is its mount point");
            }
            Kind::Log
                if self.target.is_empty()
                    || self.target.len() > MAX_LOG_TEXT_BYTES
                    || self.target.chars().any(char::is_control) =>
            {
                return Err("the target of a log check is 1 to 256 bytes of text without control characters");
            }
            Kind::Cpu | Kind::Memory | Kind::Disk | Kind::Log => {}
        }
        let metric_above = |above: u8| self.kind.metric() && (1..100).contains(&above);
        if self.kind != Kind::Log && self.above.is_some_and(|above| !metric_above(above)) {
            return Err("above is 1 to 99, of a cpu, memory or disk check");
        }
        if (self.kind.metric() || self.kind == Kind::Log) && self.timeout.is_some() {
            return Err("a cpu, memory, disk or log check has no timeout");
        }
        if self.source.is_some() && (self.kind != Kind::Log || self.file().is_none()) {
            return Err("source is file:<name>, of a log check");
        }
        if self.status.is_some_and(|status| self.kind != Kind::Http || !(100..600).contains(&status)) {
            return Err("status is an HTTP status, of an http check");
        }
        if self.group.as_ref().is_some_and(|group| {
            group.is_empty() || group.len() > MAX_GROUP_BYTES || group.chars().any(char::is_control)
        }) {
            return Err("a group is 1 to 128 bytes without control characters");
        }
        if !INTERVAL.contains(&self.interval()) {
            return Err("interval is 10 to 86400 seconds");
        }
        if self.timeout.is_some_and(|timeout| timeout == 0 || timeout > MAX_TIMEOUT) {
            return Err("timeout is 1 to 60 seconds");
        }
        if self.silence_until.is_some() && self.silenced_until().is_none() {
            return Err("silence_until is a time such as 2026-12-31T06:00:00Z");
        }
        Ok(())
    }

    pub fn interval(&self) -> u64 {
        self.interval.unwrap_or(60)
    }

    pub fn above(&self) -> u8 {
        self.above.unwrap_or(if self.kind == Kind::Log { 0 } else { 90 })
    }

    /// The name of the listed file a `log` check reads.
    pub fn file(&self) -> Option<&str> {
        self.source.as_deref()?.strip_prefix("file:").filter(|name| !name.is_empty())
    }

    pub(crate) fn timeout(&self) -> u64 {
        self.timeout.unwrap_or(10)
    }

    /// In milliseconds since the Unix epoch.
    pub(crate) fn silenced_until(&self) -> Option<u64> {
        let until = DateTime::parse_from_rfc3339(self.silence_until.as_deref()?).ok()?;
        u64::try_from(until.timestamp_millis()).ok()
    }
}

/// The figures the Node passes on from each discovery report: all of the server this module is told.
#[derive(Default, Serialize, Deserialize)]
pub struct Figures {
    pub cpu_percent: Option<f32>,
    pub memory: Option<Memory>,
    pub disks: Vec<Disk>,
}

impl Figures {
    /// Whether `check`, of a metric kind, is within its limit. `None` when the figure was not read.
    pub(crate) fn judge(&self, check: &Check) -> Option<Result<(), String>> {
        let above = check.above();
        let percent = |used: u64, total: u64| (total > 0).then_some(used as f64 * 100.0 / total as f64);
        let (what, now) = match check.kind {
            Kind::Cpu => ("CPU".to_owned(), f64::from(self.cpu_percent?)),
            Kind::Memory => {
                let memory = self.memory?;
                ("memory".to_owned(), percent(memory.total.saturating_sub(memory.available), memory.total)?)
            }
            Kind::Disk => {
                // A report without any disk says they could not be read.
                if self.disks.is_empty() {
                    return None;
                }
                // Loop devices, such as snaps, are full by design: only one that is named is judged.
                let wanted = |disk: &&Disk| match check.target.as_str() {
                    "" => !disk.device.starts_with("/dev/loop"),
                    mount => disk.mount == mount,
                };
                let fullest = self.disks.iter().filter(wanted);
                let fullest = fullest.filter_map(|disk| Some((disk, percent(disk.used, disk.total)?)));
                match fullest.max_by(|a, b| a.1.total_cmp(&b.1)) {
                    Some((disk, full)) => (format!("disk {}", disk.mount), full),
                    None => return Some(Err("no disk is mounted there".into())),
                }
            }
            Kind::Http | Kind::Tcp | Kind::Certificate | Kind::Log => return None,
        };
        Some(if now > f64::from(above) { Err(format!("{what} at {now:.0}%, above {above}%")) } else { Ok(()) })
    }
}

/// The lines a `log` check's text was found in during one interval, as the Node passes it on.
#[derive(Serialize, Deserialize)]
pub struct Counted {
    pub name: String,
    /// `None` when it could not be counted.
    pub count: Option<u32>,
}

/// What the Node tells the module.
#[derive(Serialize, Deserialize)]
pub struct Config {
    pub checks: Vec<Named>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub check: Check,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_figure_over_its_limit_is_a_miss_and_one_not_read_is_neither() {
        let check = |body: &str| serde_json::from_str::<Check>(body).unwrap();
        let disk =
            |mount: &str, device: &str, used| Disk { mount: mount.into(), device: device.into(), total: 100, used };
        let figures = Figures {
            cpu_percent: Some(90.0),
            memory: Some(Memory { total: 200, available: 10, swap_total: 0, swap_free: 0 }),
            disks: vec![disk("/", "/dev/vda1", 40), disk("/var", "/dev/vdb", 91), disk("/snap/a", "/dev/loop0", 100)],
        };
        let judged = |body: &str| figures.judge(&check(body));
        let miss = |why: &str| Some(Err(why.to_owned()));
        assert_eq!(judged(r#"{"type":"cpu"}"#), Some(Ok(())), "at the limit is not above it");
        assert_eq!(judged(r#"{"type":"memory"}"#), miss("memory at 95%, above 90%"));
        assert_eq!(judged(r#"{"type":"disk"}"#), miss("disk /var at 91%, above 90%"), "not the snap");
        assert_eq!(judged(r#"{"type":"disk","target":"/"}"#), Some(Ok(())));
        assert_eq!(judged(r#"{"type":"disk","target":"/data"}"#), miss("no disk is mounted there"));
        for body in [r#"{"type":"cpu"}"#, r#"{"type":"memory"}"#, r#"{"type":"disk","target":"/"}"#] {
            assert_eq!(Figures::default().judge(&check(body)), None, "{body}");
        }
    }

    #[test]
    fn a_check_that_could_not_run_is_refused() {
        let checked = |body: &str| serde_json::from_str::<Check>(body).map_err(|_| "shape")?.check();
        for good in [
            r#"{"type":"http","target":"http://10.0.0.5:8080/health","status":204,"group":"shop","interval":10,"timeout":5}"#,
            r#"{"type":"tcp","target":"[::1]:5432","silence_until":"2026-12-31T06:00:00+02:00"}"#,
            r#"{"type":"certificate","target":"example.com:443"}"#,
            r#"{"type":"cpu"}"#,
            r#"{"type":"memory","above":80,"group":"load","interval":300}"#,
            r#"{"type":"disk","target":"/var","above":99}"#,
            r#"{"type":"log","target":"out of memory"}"#,
            r#"{"type":"log","target":"error","source":"file:nginx","above":200,"group":"shop","interval":300}"#,
        ] {
            assert_eq!(checked(good), Ok(()), "{good}");
        }
        for bad in [
            r#"{"type":"ping","target":"example.com:1"}"#,
            r#"{"type":"http","target":"example.com"}"#,
            r#"{"type":"tcp","target":"example.com"}"#,
            r#"{"type":"tcp","target":"example.com:22","status":200}"#,
            r#"{"type":"tcp","target":"example.com:22","interval":9}"#,
            r#"{"type":"tcp","target":"example.com:22","timeout":0}"#,
            r#"{"type":"tcp","target":"example.com:22","group":""}"#,
            r#"{"type":"tcp","target":"example.com:22","silence_until":"tomorrow"}"#,
            r#"{"type":"tcp","target":"example.com:22","extra":1}"#,
            r#"{"type":"tcp","target":"example.com:22","above":50}"#,
            r#"{"type":"tcp"}"#,
            r#"{"type":"cpu","target":"0"}"#,
            r#"{"type":"cpu","above":0}"#,
            r#"{"type":"memory","above":100}"#,
            r#"{"type":"memory","timeout":5}"#,
            r#"{"type":"disk","target":"var"}"#,
            r#"{"type":"log"}"#,
            r#"{"type":"log","target":"a\nb"}"#,
            r#"{"type":"log","target":"a","timeout":5}"#,
            r#"{"type":"log","target":"a","status":200}"#,
            r#"{"type":"log","target":"a","source":"container:web"}"#,
            r#"{"type":"log","target":"a","source":"file:"}"#,
            r#"{"type":"cpu","source":"file:a"}"#,
        ] {
            assert!(checked(bad).is_err(), "{bad}");
        }
        let long = |bytes| format!(r#"{{"type":"log","target":"{}"}}"#, "x".repeat(bytes));
        assert_eq!(checked(&long(MAX_LOG_TEXT_BYTES)), Ok(()));
        assert!(checked(&long(MAX_LOG_TEXT_BYTES + 1)).is_err());
    }
}
