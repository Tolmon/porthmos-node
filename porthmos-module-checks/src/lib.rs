//! Runs the HTTP, TCP and certificate checks the server's owner configured.
//!
//! The Node passes it the `check` entries (`Config`). It connects only to what they name, announces
//! `check.failed` and `check.recovered` of a group (see `state`), and hands the Node how each check stands.
//! A server cannot tell of its own death: a second one checking it can.

mod check;
mod probe;
mod state;

use std::{collections::HashMap, fs, path::PathBuf, sync::Arc, time::Duration};

use porthmos_api::checks::{MAX_CHECKS, MAX_REPORT_BYTES};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinHandle,
    time::{sleep, timeout},
};

pub use check::{Check, Config, Kind, Named};
use state::State;

/// The most tries at once. A name is looked up on a thread of its own, and the unit allows 32 tasks.
const AT_ONCE: usize = 16;
/// How often a silence is seen to have ended.
const LOOK: Duration = Duration::from_secs(1);

/// What the module says to the Node.
pub trait Node {
    /// Announces an event.
    fn publish(&self, kind: &str, about: &str);
    /// Hands over how the checks stand, as `porthmos_api::checks::Report` in JSON.
    fn report(&self, report: &[u8]);
}

/// Runs the checks of the newest `Config` for as long as `configs` is open. `folder` is the module's own.
pub async fn run(mut configs: mpsc::Receiver<Config>, folder: PathBuf, authorities: PathBuf, node: impl Node) {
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
                for Named { name, check } in &checks {
                    let task = match old.remove(name) {
                        // A silence alone leaves it running as it was.
                        Some((was, task)) if was == (Check { silence_until: was.silence_until.clone(), ..check.clone() }) => task,
                        other => {
                            if let Some((_, task)) = other {
                                task.abort();
                            }
                            let (name, check) = (name.clone(), check.clone());
                            tokio::spawn(every(name, check, authorities.clone(), slots.clone(), tried.clone()))
                        }
                    };
                    running.insert(name.clone(), (check.clone(), task));
                }
                old.into_values().for_each(|(_, task)| task.abort());
            }
            Some((name, check, outcome)) = outcomes.recv() => {
                // One of a target that has just been changed says nothing about the new one.
                let same = |was: &Check| (was.kind, &was.target, was.status) == (check.kind, &check.target, check.status);
                if running.get(&name).is_some_and(|(was, _)| same(was)) {
                    if let Err(why) = &outcome {
                        tracing::info!("check {name}: {why}");
                    }
                    state.tried(&name, outcome, now());
                }
            }
            () = sleep(LOOK) => {}
        }
        if !configured {
            continue;
        }
        let news = state.tell(&checks, now());
        // Written before it is told, so that a crash between the two does not tell it twice.
        let bytes = serde_json::to_vec(&state).unwrap_or_default();
        if bytes != written {
            let new = folder.join("state.new");
            match fs::write(&new, &bytes).and_then(|()| fs::rename(&new, &kept)) {
                Ok(()) => written = bytes,
                Err(error) => tracing::warn!("cannot keep the state: {}", error.kind()),
            }
        }
        for (kind, group) in news {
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
    name: String, check: Check, authorities: PathBuf, slots: Arc<Semaphore>,
    tried: mpsc::Sender<(String, Check, Result<(), String>)>,
) {
    loop {
        let outcome = {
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
        let module = run(configs, dir.path().into(), porthmos_net::AUTHORITIES.into(), Heard(said));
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
