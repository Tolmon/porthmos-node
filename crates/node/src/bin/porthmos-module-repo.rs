//! The repo module, as its unit starts it.

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use nix::sys::signal::{SigHandler, Signal, signal};
use porthmos_module_repo::{Config, Fetcher, LIMITS, Polled, Users};
use porthmos_node::{
    bus::{self, Told},
    module::{self, Access},
};
use tokio::sync::watch;
use zeroize::Zeroizing;

fn main() -> ExitCode {
    porthmos_log::init("info");
    // Inherited by `git`: a file over the unit's `LimitFSIZE` is then an error it names, not a silent death.
    // SAFETY: no handler is installed, and no thread has started.
    if let Err(error) = unsafe { signal(Signal::SIGXFSZ, SigHandler::SigIgn) } {
        tracing::error!("porthmos-module-repo: {error}");
        return ExitCode::FAILURE;
    }
    // Looked at before the sandbox takes hold of the file.
    let users = Users::new(PathBuf::from("/etc/passwd"));
    let done = module::run(Access::Fetch, async {
        let publish = Arc::new(|kind: &str, about: &str| {
            if let Err(error) = bus::publish(kind, about) {
                tracing::warn!("cannot announce {kind}: {}", error.kind());
            }
        });
        let report = Arc::new(|polled: &Polled| {
            let sent = serde_json::to_vec(polled).map_err(std::io::Error::other).and_then(|line| bus::report(&line));
            if let Err(error) = sent {
                tracing::warn!("cannot report a poll: {}", error.kind());
            }
        });
        // Its folder, where `run` has put us, by its whole path: `git` is run elsewhere. `run` has checked that
        // there is the other.
        let fetcher = Fetcher {
            folder: std::env::current_dir().unwrap_or_default(),
            runtime: module::runtime_folder().unwrap_or_default(),
            ssh: PathBuf::from("/usr/bin/ssh"),
            limits: LIMITS,
            users,
        };
        let (newest, configs) = watch::channel(None);
        // Apart, so that what the Node tells is read while a fetch takes its time.
        tokio::spawn(async {
            porthmos_module_repo::run(fetcher, configs, publish, report).await;
            // The socket starts it again when the Node reconnects.
            std::process::exit(0);
        });
        let mut told = bus::told();
        while let Some(told) = told.recv().await {
            // The others' events are of no interest.
            let Told::Config(config) = told else { continue };
            let config = Zeroizing::new(config);
            match serde_json::from_slice::<Config>(&config) {
                Ok(config) => drop(newest.send(Some(Arc::new(config)))),
                // Not serde's words, which can repeat a key.
                Err(_) => tracing::warn!("the repositories cannot be read"),
            }
        }
        // The Node is gone; the next beat ends the process.
        std::future::pending::<()>().await
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("porthmos-module-repo: {error}");
            ExitCode::FAILURE
        }
    }
}
