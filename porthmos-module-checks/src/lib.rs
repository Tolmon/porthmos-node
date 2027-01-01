//! Runs the HTTP, TCP, certificate, CPU, memory, disk and log checks the server's owner configured.
//!
//! The Node passes it the `check` entries (`Config`), the server's figures (`Figures`) and how many lines the
//! logs module found for a `log` check (`Counted`), never a line. It connects only to
//! what the entries name, announces
//! `check.failed` and `check.recovered` of a group (see `state`) until notify says it has kept each, and hands the
//! Node how each check stands.
//! A server cannot tell of its own death: a second one checking it can.

mod check;
mod probe;
mod state;

use std::{collections::HashMap, fs, path::PathBuf, sync::Arc, time::Duration};

use porthmos_api::checks::{MAX_CHECKS, MAX_REPORT_BYTES};
use tokio::{
    sync::{Semaphore, mpsc, watch},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

pub use check::{Check, Config, Counted, Figures, Kind, MAX_LOG_CHECKS, MAX_LOG_TEXT_BYTES, Named};
use state::State;

/// The most tries at once. A name is looked up on a thread of its own, and the unit allows 32 tasks.
const AT_ONCE: usize = 16;
/// How often a silence is seen to have ended.
const LOOK: Duration = Duration::from_secs(1);

/// Older figures say nothing about the server now. Discovery reads every few seconds.
const STALE: Duration = Duration::from_secs(60);

/// The newest figures and when they came.
pub type Readings = watch::Receiver<Option<(Instant, Figures)>>;

/// What the module says to the Node.
pub trait Node {
    /// Announces an event.
    fn publish(&self, kind: &str, about: &str);
    /// Hands over how the checks stand, as `porthmos_api::checks::Report` in JSON.
    fn report(&self, report: &[u8]);
}

/// Runs the checks of the newest `Config` for as long as `configs` is open. `folder` is the module's own.
pub async fn run(
    mut configs: mpsc::Receiver<Config>, mut kept_by_notify: mpsc::Receiver<(String, String)>, readings: Readings,
    mut counts: mpsc::Receiver<Counted>, folder: PathBuf, authorities: PathBuf, node: impl Node,
) {
    let kept = folder.join("state.json");
    let mut state: State = fs::read(&kept).ok().and_then(|kept| serde_json::from_slice(&kept).ok()).unwrap_or_default();
    let (tried, mut outcomes) = mpsc::channel(MAX_CHECKS);
    let slots = Arc::new(Semaphore::new(AT_ONCE));
    let mut checks = Vec::<Named>::new();
    let mut running = HashMap::<String, (Check, JoinHandle<()>)>::new();
    let (mut written, mut reported) = (Vec::new(), Vec::new());
    // Nothing is known before the first `Config`, and nothing kept may be dropped for it.
    let mut configured = false;
    loop {
        tokio::select! {
            config = configs.recv() => {
                let Some(config) = config else { break };
                checks = config.checks;
                checks.truncate(MAX_CHECKS);
                state.configure(&checks);
                configured = true;
                let mut old = std::mem::take(&mut running);
                // A `log` check is tried when its count arrives.
                for Named { name, check } in checks.iter().filter(|named| named.check.kind != Kind::Log) {
                    let task = match old.remove(name) {
                        // A silence alone leaves it running as it was.
                        Some((was, task)) if was == (Check { silence_until: was.silence_until.clone(), ..check.clone() }) => task,
                        other => {
                            if let Some((_, task)) = other {
                                task.abort();
                            }
                            let (name, check) = (name.clone(), check.clone());
                            let (readings, tried) = (readings.clone(), tried.clone());
                            tokio::spawn(every(name, check, readings, authorities.clone(), slots.clone(), tried))
                        }
                    };
                    running.insert(name.clone(), (check.clone(), task));
                }
                old.into_values().for_each(|(_, task)| task.abort());
            }
            Some((name, check, outcome)) = outcomes.recv() => {
                // One of a target that has just been changed says nothing about the new one.
                let tries = |of: &Check| (of.kind, of.target.clone(), of.status, of.above);
                if running.get(&name).is_some_and(|(was, _)| tries(was) == tries(&check)) {
                    if let Err(why) = &outcome {
                        tracing::info!("check {name}: {why}");
                    }
                    // A figure near its limit crosses it back and forth: it recovers as slowly as it fails.
                    let again = if check.kind.metric() { state::MISSES } else { 1 };
                    state.tried(&name, state::MISSES, again, outcome, now());
                }
            }
            Some(Counted { name, count }) = counts.recv() => {
                if let Some(Named { check, .. }) = checks.iter().find(|of| of.name == name && of.check.kind == Kind::Log) {
                    match count {
                        None => state.unread(&name, now()),
                        Some(count) => {
                            let above = check.above();
                            let outcome = if count > u32::from(above) {
                                Err(format!("{count} matching lines, above {above}"))
                            } else {
                                Ok(())
                            };
                            // One interval over the limit is enough, as what was counted does not come again.
                            state.tried(&name, 1, state::MISSES, outcome, now());
                        }
                    }
                }
            }
            Some((kind, group)) = kept_by_notify.recv() => state.kept(&kind, &group),
            () = sleep(LOOK) => {}
        }
        if !configured {
            continue;
        }
        let now = now();
        state.tell(&checks, now);
        // Written before it is told, so that a crash between the two does not tell it twice.
        let bytes = serde_json::to_vec(&state).unwrap_or_default();
        if bytes != written {
            let new = folder.join("state.new");
            match fs::write(&new, &bytes).and_then(|()| fs::rename(&new, &kept)) {
                Ok(()) => written = bytes,
                Err(error) => tracing::warn!("cannot keep the state: {}", error.kind()),
            }
        }
        for (kind, group) in state.due(now) {
            node.publish(kind, &group);
        }
        let mut report = state.report(&checks);
        let mut bytes = serde_json::to_vec(&report).unwrap_or_default();
        while bytes.len() > MAX_REPORT_BYTES {
            report.checks.truncate(report.checks.len() * 9 / 10);
            report.truncated = true;
            bytes = serde_json::to_vec(&report).unwrap_or_default();
        }
        if bytes != reported {
            node.report(&bytes);
            reported = bytes;
        }
    }
    running.into_values().for_each(|(_, task)| task.abort());
}

/// Tries `check` for ever.
async fn every(
    name: String, check: Check, readings: Readings, authorities: PathBuf, slots: Arc<Semaphore>,
    tried: mpsc::Sender<(String, Check, Result<(), String>)>,
) {
    loop {
        let outcome = if check.kind.metric() {
            let judged = readings
                .borrow()
                .as_ref()
                .filter(|(at, _)| at.elapsed() < STALE)
                .and_then(|(_, figures)| figures.judge(&check));
            // Without a figure there is nothing to tell: look again soon rather than an interval later.
            let Some(outcome) = judged else {
                sleep(LOOK).await;
                continue;
            };
            outcome
        } else {
            let _slot = slots.acquire().await;
            let limit = Duration::from_secs(check.timeout());
            timeout(limit, probe::probe(&check, &authorities)).await.unwrap_or_else(|_| Err("took too long".into()))
        };
        if tried.send((name.clone(), check.clone(), outcome)).await.is_err() {
            return;
        }
        sleep(Duration::from_secs(check.interval())).await;
    }
}

fn now() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    struct Heard(mpsc::UnboundedSender<String>);

    impl Node for Heard {
        fn publish(&self, kind: &str, about: &str) {
            let _ = self.0.send(format!("{kind} {about}"));
        }

        fn report(&self, report: &[u8]) {
            let _ = self.0.send(String::from_utf8_lossy(report).into_owned());
        }
    }

    async fn until(heard: &mut mpsc::UnboundedReceiver<String>, part: &str) {
        let found = async { while !heard.recv().await.expect("the module runs").contains(part) {} };
        timeout(Duration::from_secs(10), found).await.unwrap_or_else(|_| panic!("never: {part}"));
    }

    /// A figure not yet read, or too old, is neither a miss nor a success.
    #[tokio::test(start_paused = true)]
    async fn a_figure_is_judged_only_while_it_is_fresh() {
        let dir = tempfile::tempdir().unwrap();
        let (config, configs) = mpsc::channel(1);
        let (figures, readings) = watch::channel(None);
        let (said, mut heard) = mpsc::unbounded_channel();
        let (_kept, kept) = mpsc::channel(1);
        let module = run(
            configs,
            kept,
            readings,
            mpsc::channel(1).1,
            dir.path().into(),
            porthmos_net::AUTHORITIES.into(),
            Heard(said),
        );
        let test = async {
            let check = serde_json::from_str(r#"{"type":"cpu","interval":10}"#).unwrap();
            config.send(Config { checks: vec![Named { name: "busy".into(), check }] }).await.ok().unwrap();
            sleep(Duration::from_secs(60)).await;
            let busy = || Some((Instant::now(), Figures { cpu_percent: Some(99.0), ..Figures::default() }));
            figures.send(busy()).unwrap();
            sleep(Duration::from_secs(5)).await;
            // Discovery goes quiet: the one reading is used while fresh, and then no more.
            sleep(Duration::from_secs(300)).await;
            drop(config);
        };
        tokio::join!(module, test);
        let mut all = Vec::new();
        while let Ok(said) = heard.try_recv() {
            all.push(said);
        }
        assert_eq!(all.iter().filter(|said| *said == "check.failed busy").count(), 1, "{all:?}");
        assert!(all.iter().any(|said| said.contains("CPU at 99%, above 90%")), "{all:?}");
    }

    /// A count over the limit fails at once, one of a group tells once, and three within it recover. A count of
    /// a rule that is silenced tells nothing, and one of no rule is nothing.
    #[tokio::test(start_paused = true)]
    async fn counted_log_lines_raise_and_end_alerts() {
        let dir = tempfile::tempdir().unwrap();
        let (config, configs) = mpsc::channel(1);
        let (_figures, readings) = watch::channel(None);
        let (counted, counts) = mpsc::channel(1);
        let (said, mut heard) = mpsc::unbounded_channel();
        let (keep, kept) = mpsc::channel(1);
        let authorities = porthmos_net::AUTHORITIES.into();
        let module = run(configs, kept, readings, counts, dir.path().into(), authorities, Heard(said));
        let test = async {
            let named =
                |name: &str, body: &str| Named { name: name.into(), check: serde_json::from_str(body).unwrap() };
            let rule = r#"{"type":"log","target":"panic","above":2,"group":"shop"}"#;
            let quiet = r#"{"type":"log","target":"panic","silence_until":"2100-01-01T00:00:00Z"}"#;
            let checks = vec![named("web", rule), named("db", rule), named("hush", quiet)];
            config.send(Config { checks }).await.ok().unwrap();
            let count = async |name: &str, count| {
                counted.send(Counted { name: name.into(), count: Some(count) }).await.ok().unwrap();
                sleep(Duration::from_secs(2)).await;
            };
            count("web", 2).await;
            count("db", 0).await;
            count("hush", 9).await;
            count("nothing", 9).await;
            count("web", 3).await;
            count("db", 7).await;
            keep.send(("check.failed".into(), "shop".into())).await.ok().unwrap();
            for _ in 0..2 {
                count("web", 0).await;
                count("db", 0).await;
            }
            count("web", 0).await;
            count("db", 0).await;
            drop(config);
        };
        tokio::join!(module, test);
        let mut all = Vec::new();
        while let Ok(said) = heard.try_recv() {
            all.push(said);
        }
        let told: Vec<_> = all.iter().filter(|said| said.starts_with("check.")).collect();
        assert_eq!(told, ["check.failed shop", "check.recovered shop"], "{all:?}");
        assert!(all.iter().any(|said| said.contains("3 matching lines, above 2")), "{all:?}");
    }

    /// A log that could not be read is not one without errors.
    #[tokio::test(start_paused = true)]
    async fn a_log_that_cannot_be_counted_is_unknown_and_then_failing() {
        let dir = tempfile::tempdir().unwrap();
        let (config, configs) = mpsc::channel(1);
        let (_figures, readings) = watch::channel(None);
        let (counted, counts) = mpsc::channel(1);
        let (said, mut heard) = mpsc::unbounded_channel();
        let (_keep, kept) = mpsc::channel(1);
        let authorities = porthmos_net::AUTHORITIES.into();
        let module = run(configs, kept, readings, counts, dir.path().into(), authorities, Heard(said));
        let test = async {
            let check = serde_json::from_str(r#"{"type":"log","target":"panic"}"#).unwrap();
            config.send(Config { checks: vec![Named { name: "web".into(), check }] }).await.ok().unwrap();
            // A count that overtook the checks would be of no rule.
            until(&mut heard, r#""state":"unknown""#).await;
            let count = async |line: &str| {
                counted.send(serde_json::from_str(line).unwrap()).await.ok().unwrap();
                sleep(Duration::from_secs(2)).await;
            };
            let unread = r#"{"name":"web","count":null}"#;
            count(r#"{"name":"web","count":0}"#).await;
            until(&mut heard, r#""state":"passing""#).await;
            count(unread).await;
            until(&mut heard, r#""state":"unknown","why":"could not be counted""#).await;
            count(unread).await;
            count(unread).await;
            until(&mut heard, "check.failed web").await;
            drop(config);
        };
        tokio::join!(module, test);
    }

    /// The whole module against a server on loopback. A redirect to a 200 is a status like any other.
    #[tokio::test]
    async fn a_check_runs_and_its_report_names_the_status_it_got() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0; 1024];
                let read = stream.read(&mut request).await.unwrap_or(0);
                let status = if request[..read].starts_with(b"GET /up ") { "200 OK" } else { "302 Found" };
                let _ = stream.write_all(format!("HTTP/1.1 {status}\r\nLocation: /up\r\n\r\n").as_bytes()).await;
            }
        });
        let named = |name: &str, path: &str| {
            let body = serde_json::json!({ "type": "http", "target": format!("http://{address}/{path}") });
            Named { name: name.into(), check: serde_json::from_value(body).unwrap() }
        };
        let dir = tempfile::tempdir().unwrap();
        let (config, configs) = mpsc::channel(1);
        let (said, mut heard) = mpsc::unbounded_channel();
        let (_figures, readings) = watch::channel(None);
        let (_kept, kept) = mpsc::channel(1);
        let module = run(
            configs,
            kept,
            readings,
            mpsc::channel(1).1,
            dir.path().into(),
            porthmos_net::AUTHORITIES.into(),
            Heard(said),
        );
        let test = async {
            config.send(Config { checks: vec![named("moved", "old"), named("up", "up")] }).await.ok().unwrap();
            until(&mut heard, r#""why":"HTTP status 302""#).await;
            drop(config);
        };
        tokio::join!(module, test);
        let kept = fs::read_to_string(dir.path().join("state.json")).unwrap();
        assert!(kept.contains("HTTP status 302") && !kept.contains("127.0.0.1"), "{kept}");
    }
}
