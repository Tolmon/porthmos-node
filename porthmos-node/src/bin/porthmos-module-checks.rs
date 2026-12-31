//! The checks module, as its unit starts it.

use std::{path::PathBuf, process::ExitCode};

use porthmos_module_checks::Node;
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
        let mut told = bus::told();
        let listen = async move {
            while let Some(told) = told.recv().await {
                match told {
                    Told::Config(bytes) => match serde_json::from_slice(&bytes) {
                        Ok(read) => drop(config.send(read).await),
                        // Not serde's words, which can repeat an address.
                        Err(_) => tracing::warn!("the checks cannot be read"),
                    },
                    Told::Report(bytes) => match serde_json::from_slice(&bytes) {
                        Ok(read) => drop(figures.send_replace(Some((Instant::now(), read)))),
                        Err(_) => tracing::warn!("the server's figures cannot be read"),
                    },
                    _ => {}
                }
            }
            // The Node is gone; the next beat ends the process.
            std::future::pending::<()>().await
        };
        // Its folder, where `run` has put us.
        let checks =
            porthmos_module_checks::run(configs, readings, PathBuf::from("."), PathBuf::from(AUTHORITIES), Stdout);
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
