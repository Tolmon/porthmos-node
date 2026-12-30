//! What a `check` entry of the control plane holds, and what the Node passes this module.

use chrono::DateTime;
use porthmos_net::{Url, host_port};
use serde::{Deserialize, Serialize};

/// The longest group, as for an entry's name.
const MAX_GROUP_BYTES: usize = 128;
/// The shortest and the longest pause between tries, in seconds.
const INTERVAL: std::ops::RangeInclusive<u64> = 10..=86_400;
const MAX_TIMEOUT: u64 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Http,
    Tcp,
    Certificate,
}

/// One `check` entry.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    #[serde(rename = "type")]
    pub kind: Kind,
    /// The address an `http` check asks, or `host:port`.
    pub target: String,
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

    pub(crate) fn interval(&self) -> u64 {
        self.interval.unwrap_or(60)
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
    fn a_check_that_could_not_run_is_refused() {
        let checked = |body: &str| serde_json::from_str::<Check>(body).map_err(|_| "shape")?.check();
        for good in [
            r#"{"type":"http","target":"http://10.0.0.5:8080/health","status":204,"group":"shop","interval":10,"timeout":5}"#,
            r#"{"type":"tcp","target":"[::1]:5432","silence_until":"2026-12-31T06:00:00+02:00"}"#,
            r#"{"type":"certificate","target":"example.com:443"}"#,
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
        ] {
            assert!(checked(bad).is_err(), "{bad}");
        }
    }
}
