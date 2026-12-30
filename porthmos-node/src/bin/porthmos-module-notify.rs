//! The notify module, as its unit starts it.

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use porthmos_module_notify::{AUTHORITIES, Notifier};
use porthmos_node::{
    bus::{self, Told},
    module::{self, Access},
};

fn main() -> ExitCode {
    porthmos_log::init("info");
    let done = module::run(Access::Outbound, async {
        let publish = Arc::new(|kind: &str, about: &str| {
            if let Err(error) = bus::publish(kind, about) {
                tracing::warn!("cannot announce {kind}: {}", error.kind());
            }
        });
        // Its folder, where `run` has put us.
        let mut notifier = Notifier::new(PathBuf::from("."), PathBuf::from(AUTHORITIES), publish);
        let mut told = bus::told();
        while let Some(told) = told.recv().await {
            match told {
                Told::Config(config) => match serde_json::from_slice(&config) {
                    Ok(config) => notifier.configure(config),
                    // Not serde's words, which can repeat a secret.
                    Err(_) => tracing::warn!("the channels cannot be read"),
                },
                Told::Event(event) => notifier.event(&event.kind, &event.source, &event.about),
                Told::Report(_) | Told::Scraped(_) | Told::Routes(_) | Told::Asked(..) => {}
            }
        }
        // The Node is gone; the next beat ends the process.
        std::future::pending::<()>().await
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("porthmos-module-notify: {error}");
            ExitCode::FAILURE
        }
    }
}
