//! The checks module, as its unit starts it.

use std::process::ExitCode;

use porthmos_api::checks::MAX_CHECKS;
use porthmos_module_checks::{Counted, Node};
use porthmos_net::AUTHORITIES;
use porthmos_node::{
    bus::{self, Told},
    module::{self, Access},
};
use tokio::{
    sync::{mpsc, watch},
    time::Instant,
};

struct Stdout;

impl Node for Stdout {
    fn publish(&self, kind: &str, about: &str) {
        if let Err(error) = bus::publish(kind, about) {
            tracing::warn!("cannot announce {kind}: {}", error.kind());
        }
    }

    fn report(&self, report: &[u8]) {
        if let Err(error) = bus::report(report) {
            tracing::warn!("cannot report: {}", error.kind());
        }
    }
}

fn main() -> ExitCode {
    porthmos_log::init("info");
    let done = module::run(Access::Outbound, async {
        let (config, configs) = mpsc::channel(1);
        let (figures, readings) = watch::channel(None);
        let (counted, counts) = mpsc::channel(MAX_CHECKS);
        let (kept, kept_by_notify) = mpsc::channel(MAX_CHECKS);
        let mut told = bus::told();
        let listen = async move {
            while let Some(told) = told.recv().await {
                match told {
                    Told::Config(bytes) => match serde_json::from_slice(&bytes) {
                        Ok(read) => drop(config.send(read).await),
                        // Not serde's words, which can repeat an address.
                        Err(_) => tracing::warn!("the checks cannot be read"),
                    },
                    // A count has a name and a number, the figures have neither.
                    Told::Report(bytes) => match serde_json::from_slice::<Counted>(&bytes) {
                        Ok(count) => drop(counted.send(count).await),
                        Err(_) => match serde_json::from_slice(&bytes) {
                            Ok(read) => drop(figures.send_replace(Some((Instant::now(), read)))),
                            Err(_) => tracing::warn!("the server's figures cannot be read"),
                        },
                    },
                    // The supervisor stamps the source: no other module can say this for notify.
                    Told::Event(event) if event.source == "notify" => {
                        if let Some(kind) = event.kind.strip_prefix(porthmos_module_notify::KEPT) {
                            drop(kept.send((kind.to_owned(), event.about)).await);
                        }
                    }
                    _ => {}
                }
            }
            // The Node is gone; the next beat ends the process.
            std::future::pending::<()>().await
        };
        // Its folder, where `run` has put us.
        let checks = porthmos_module_checks::run(
            configs,
            kept_by_notify,
            readings,
            counts,
            ".".into(),
            AUTHORITIES.into(),
            Stdout,
        );
        tokio::join!(listen, checks);
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("porthmos-module-checks: {error}");
            ExitCode::FAILURE
        }
    }
}
