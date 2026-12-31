//! Tells of the certificates Caddy could not get or renew, from what it writes to the journal. Caddy does ACME
//! itself and tries again by itself; its journal is the only place it says why it failed.

use std::{collections::HashMap, path::Path, process::Stdio, time::Duration};

use porthmos_api::MAX_TEXT_BYTES;
use serde_json::Value;
use tokio::{
    io::BufReader,
    process::Command,
    time::{Instant, sleep},
};

use crate::{
    journal::entry,
    line::{clean, cut},
};

/// How long a host that has been told of is not again: Caddy retries at first every minute, and each issuer
/// fails for itself.
const QUIET: Duration = Duration::from_secs(3600);
/// The most hosts remembered at once.
const HOSTS: usize = 1024;
/// The pause before `journalctl` is run again, should it end.
const AGAIN: Duration = Duration::from_secs(30);
/// The most of the `about` that goes to the host, so that there is room for the cause.
const HOST_BYTES: usize = 60;

/// What to say of a line of Caddy's: the host, and the event's `about`. `None` if it is not a failure.
fn failure(message: &str) -> Option<(String, String)> {
    let said: Value = serde_json::from_str(message).ok()?;
    let obtaining = matches!(said["logger"].as_str(), Some("tls.obtain" | "tls.renew"));
    if !obtaining || said["msg"] != "could not get certificate from issuer" {
        return None;
    }
    let name = said["identifier"].as_str()?;
    let mut cause = said["error"].as_str()?;
    // What only repeats the host, the protocol or the CA's address.
    cause = cause.strip_prefix(&format!("[{name}] ")).unwrap_or(cause);
    if let Some((status, problem)) = cause.split_once("urn:ietf:params:acme:error:")
        && status.starts_with("HTTP ")
    {
        cause = problem;
    }
    cause = cause.rsplit_once(" (ca=").map_or(cause, |(cause, _)| cause);
    // The CA's words are a stranger's: as any log line that leaves this module.
    let host = cut(&clean(name), HOST_BYTES).to_owned();
    let cause = shortened(&clean(cause), MAX_TEXT_BYTES - host.len() - 2);
    Some((name.into(), format!("{host}: {cause}")))
}

/// At most `max` bytes of `text`, from both its ends: what was tried is at the start, why it failed at the end.
fn shortened(text: &str, max: usize) -> String {
    const GAP: &str = "…";
    if text.len() <= max {
        return text.into();
    }
    let head = cut(text, max / 3);
    let mut tail = text.len() - (max - head.len() - GAP.len());
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!("{head}{GAP}{}", &text[tail..])
}

/// Follows Caddy's journal and calls `failed` with each failure, one a host in `QUIET`. Never returns.
///
/// shortcut: what Caddy says while this is not running is not told; it tries again, and says it again.
pub async fn watch(journalctl: &Path, mut failed: impl FnMut(&str)) {
    let mut told = HashMap::new();
    loop {
        if let Err(error) = follow(journalctl, &mut told, &mut failed).await {
            tracing::warn!("cannot follow Caddy's journal: {error}");
        }
        sleep(AGAIN).await;
    }
}

async fn follow(
    journalctl: &Path, told: &mut HashMap<String, Instant>, failed: &mut impl FnMut(&str),
) -> std::io::Result<()> {
    let mut child = Command::new(journalctl)
        .args(["--follow", "--lines=0", "--quiet", "--output=cat", "--unit=caddy.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut out = BufReader::new(child.stdout.take().ok_or(std::io::ErrorKind::BrokenPipe)?);
    let mut line = Vec::new();
    while entry(&mut out, &mut line).await?.is_some() {
        let Some((host, about)) = failure(&String::from_utf8_lossy(&line)) else { continue };
        told.retain(|_, at| at.elapsed() < QUIET);
        if told.len() < HOSTS && !told.contains_key(&host) {
            told.insert(host, Instant::now());
            failed(&about);
        }
    }
    Err(std::io::Error::other(format!("journalctl ended with {}", child.wait().await?)))
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, sync::mpsc};

    use super::*;

    // As Caddy 2.6.2 writes them, against Pebble.
    const RENEW: &str = r#"{"level":"error","ts":1798728398.4,"logger":"tls.renew","msg":"could not get certificate from issuer","identifier":"shop.example.test","issuer":"localhost:14000-dir","error":"[shop.example.test] creating new order: fetching new nonce from server: performing request: Head \"https://localhost:14000/nonce-plz\": dial tcp [::1]:14000: connect: connection refused (ca=https://localhost:14000/dir)"}"#;

    fn line(logger: &str, host: &str, error: &str) -> String {
        serde_json::json!({"logger": logger, "msg": "could not get certificate from issuer",
            "identifier": host, "error": error})
        .to_string()
    }

    #[test]
    fn a_failure_names_the_host_and_the_cause_with_both_its_ends() {
        let (host, about) = failure(RENEW).unwrap();
        assert_eq!(host, "shop.example.test");
        assert!(about.starts_with("shop.example.test: creating new order: "), "{about}");
        assert!(about.ends_with("dial tcp [::1]:14000: connect: connection refused"), "{about}");
        assert!(about.len() <= MAX_TEXT_BYTES, "{}", about.len());

        let refused = "HTTP 400 urn:ietf:params:acme:error:dns - NXDOMAIN looking up A for a.com";
        let about = failure(&line("tls.obtain", "a.com", refused)).unwrap().1;
        assert_eq!(about, "a.com: dns - NXDOMAIN looking up A for a.com");
    }

    #[test]
    fn a_causes_control_characters_and_a_long_host_stay_in_bounds() {
        let long = format!("{}.com", "é".repeat(100));
        let about = failure(&line("tls.renew", &long, &"\u{1b}[31mno\n\u{7}é".repeat(100))).unwrap().1;
        assert!(about.len() <= MAX_TEXT_BYTES && !about.chars().any(char::is_control), "{about:?}");
    }

    #[test]
    fn only_a_certificate_failure_is_one() {
        for message in [
            "Started caddy.service - Caddy.",
            "{}",
            r#"{"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"a.com"}"#,
            r#"{"logger":"http.log.error","msg":"could not get certificate from issuer","identifier":"a.com","error":"x"}"#,
            // Said once already, by the line before it.
            r#"{"logger":"tls.renew","msg":"will retry","error":"[a.com] Renew: x"}"#,
        ] {
            assert_eq!(failure(message), None, "{message}");
        }
    }

    #[tokio::test]
    async fn caddys_journal_is_followed_and_a_host_is_told_of_once() {
        let dir = tempfile::tempdir().unwrap();
        let journalctl = dir.path().join("journalctl");
        let other = line("tls.obtain", "b.com", "refused");
        let script = format!(
            "#!/bin/sh\necho \"$@\" >{0}/args\ncat <<'END'\n{RENEW}\nnot JSON\n{RENEW}\n{other}\nEND\nexec sleep 60\n",
            dir.path().display()
        );
        fs::write(&journalctl, script).unwrap();
        fs::set_permissions(&journalctl, fs::Permissions::from_mode(0o755)).unwrap();
        let (told, events) = mpsc::channel();
        let watching = watch(&journalctl, move |about| told.send(about.to_owned()).unwrap());
        assert!(tokio::time::timeout(Duration::from_secs(1), watching).await.is_err(), "it goes on");
        let events: Vec<String> = events.try_iter().collect();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[1], "b.com: refused");
        let args = fs::read_to_string(dir.path().join("args")).unwrap();
        assert_eq!(args.trim(), "--follow --lines=0 --quiet --output=cat --unit=caddy.service");
    }
}
