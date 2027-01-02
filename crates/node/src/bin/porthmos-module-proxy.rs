//! The proxy module, as its unit starts it.

use std::{fs, io, os::unix::fs::MetadataExt, path::Path, process::ExitCode};

use porthmos_module_proxy::{ADMIN, CADDYFILE, Caddy, ROUTES};
use porthmos_node::{
    bus::{self, Told},
    module, reconcile,
};

/// Which folder holds the routes, if there is one.
fn folder() -> Option<(u64, u64)> {
    fs::metadata(Path::new(ROUTES).parent()?).ok().map(|folder| (folder.dev(), folder.ino()))
}

fn main() -> ExitCode {
    porthmos_log::init("info");
    // As the unit and the sandbox see it: what is made later is not opened to us.
    let at_start = folder();
    let done = module::run_proxy(async {
        let mut caddy = Caddy::new(CADDYFILE.into(), ROUTES.into(), ADMIN.into());
        let mut told = bus::told();
        let mut wrong = None;
        // What was last said of which routes, for the reconciler.
        let mut outcome = None;
        while let Some(told) = told.recv().await {
            let Told::Routes(routes) = told else { continue };
            let now = folder();
            if now != at_start {
                return Err(io::Error::other("the caddy blueprint has changed the routes' folder; starting again"));
            }
            // Without the blueprint there is no Caddy of ours to tell.
            if now.is_none() {
                continue;
            }
            let applied = caddy.apply(&routes).await;
            let now = (reconcile::digest(&routes), applied.as_ref().err().map(|error| error.code.clone()));
            if outcome.as_ref() != Some(&now) {
                match &now {
                    (digest, None) => publish(reconcile::SERVED, digest),
                    (digest, Some(code)) => publish(reconcile::UNSERVED, &format!("{digest} {code}")),
                }
                outcome = Some(now);
            }
            match applied {
                Ok(changed) => {
                    wrong = None;
                    if changed {
                        tracing::info!("the routes are served");
                        publish("proxy.applied", "");
                    }
                }
                // Said once, not every time it is tried again.
                Err(error) if wrong.as_ref() != Some(&(error.code.clone(), error.affects.clone())) => {
                    tracing::warn!("the routes are not changed: {error}");
                    publish("proxy.refused", &format!("{} {}", error.code, error.affects));
                    wrong = Some((error.code.clone(), error.affects.clone()));
                }
                Err(_) => {}
            }
        }
        Ok(())
    });
    match done.and_then(|done| done) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("porthmos-module-proxy: {error}");
            ExitCode::FAILURE
        }
    }
}

fn publish(kind: &str, about: &str) {
    if let Err(error) = bus::publish(kind, about.trim_end()) {
        tracing::warn!("cannot publish: {error}");
    }
}
