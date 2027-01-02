//! The logs module, as its unit starts it.

use std::{process::ExitCode, time::Duration};

use porthmos_api::logs::{decode, encode};
use porthmos_module_logs::{Config, Containers, Places, answer, watch_certificates, watch_rules};
use porthmos_node::{
    bus::{self, Told},
    helper, module,
};
use tokio::{sync::watch, time::timeout};

/// Longer than the helper gives Docker, and well within the Node's connection with what it takes to get here.
const ANSWER: Duration = Duration::from_secs(6);

fn main() -> ExitCode {
    porthmos_log::init("info");
    // Its permissions are the journal and /var/log (`Access::Logs`); a container's log comes from the helper.
    let done = module::run_logs(|client| async {
        let mut containers = Helper { client, lost: false };
        let (places, mut config) = (Places::default(), Config::default());
        let mut told = bus::told();
        // Here because this module already reads the journal; it needs no permission more for it.
        let certificates = watch_certificates(&places.journalctl, |about| {
            if let Err(error) = bus::publish("certificate.failed", about) {
                tracing::warn!("cannot publish: {error}");
            }
        });
        tokio::pin!(certificates);
        let (configured, newest) = watch::channel(Config::default());
        // Beside the questions, so that counting does not hold up a search.
        let rules = watch_rules(&places, newest, |count| {
            if let Err(error) = serde_json::to_vec(&count).map_err(Into::into).and_then(|count| bus::report(&count)) {
                tracing::warn!("cannot report: {}", error.kind());
            }
        });
        tokio::pin!(rules);
        loop {
            let told = tokio::select! {
                told = told.recv() => told,
                // As after a restart of the helper: start again now, not at the next search.
                () = containers.closed() => return Err("the helper is lost"),
                () = &mut certificates => continue,
                () = &mut rules => continue,
            };
            let Some(told) = told else { break };
            match told {
                Told::Config(bytes) => match serde_json::from_slice(&bytes) {
                    Ok(read) => {
                        config = read;
                        configured.send_replace(config.clone());
                    }
                    Err(_) => tracing::warn!("the log files and rules cannot be read"),
                },
                Told::Asked(id, question) => {
                    let page = match decode(&question) {
                        Ok(question) => answer(&question, &config, &places, &mut containers).await,
                        Err(_) => None,
                    };
                    // An empty answer tells the Node there is none, without making it wait.
                    let page = page.and_then(|page| encode(&page).ok()).unwrap_or_default();
                    if let Err(error) = bus::answer(id, &page) {
                        tracing::warn!("cannot answer: {}", error.kind());
                    }
                    if containers.lost {
                        // No new connection can be made from in here: systemd starts us again.
                        return Err("the helper is lost");
                    }
                }
                _ => {}
            }
        }
        Ok(())
    });
    match done.map_err(|error| error.to_string()).and_then(|done| done.map_err(Into::into)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("porthmos-module-logs: {error}");
            ExitCode::FAILURE
        }
    }
}

struct Helper {
    client: Option<helper::Client>,
    lost: bool,
}

impl Helper {
    /// Never returns where there was no connection to begin with.
    async fn closed(&self) {
        match &self.client {
            Some(client) => client.closed().await,
            None => std::future::pending().await,
        }
    }
}

impl Containers for Helper {
    async fn logs(
        &mut self, name: &str, since_ns: u64, until_ns: u64, lines: u16,
    ) -> Result<Vec<String>, &'static str> {
        const UNAVAILABLE: &str = "logs.unavailable";
        let client = self.client.as_mut().ok_or(UNAVAILABLE)?;
        match timeout(ANSWER, client.logs(name, since_ns, until_ns, lines)).await {
            Ok(Ok(lines)) => Ok(lines),
            Ok(Err(error)) if error.code == "helper.no_container" => Err("logs.unknown_source"),
            Ok(Err(error)) if error.code == "helper.logs_unavailable" => Err(UNAVAILABLE),
            // A narrower time range may do.
            Ok(Err(error)) if error.code == "helper.logs_too_slow" => Err("logs.too_slow"),
            Ok(Err(_)) | Err(_) => {
                self.lost = true;
                Err(UNAVAILABLE)
            }
        }
    }
}
