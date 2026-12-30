//! The scrape module, as its unit starts it.

use std::{path::Path, process::ExitCode};

use porthmos_module_scrape::{CONFIG, load, work};
use porthmos_node::{bus, module};

fn main() -> ExitCode {
    porthmos_log::init("info");
    // Its permission is loopback (`Access::Loopback`), and of that only the ports listed. The list is read
    // before it shuts itself in; a change takes a restart.
    let listed = || {
        let endpoints = load(Path::new(CONFIG), 0).unwrap_or_else(|error| {
            tracing::error!("{CONFIG}: {error}");
            Vec::new()
        });
        let ports = endpoints.iter().map(|endpoint| endpoint.address.port()).collect();
        Ok((endpoints, ports))
    };
    match module::run_scrape(listed, |endpoints| work(endpoints, bus::report)) {
        Ok(never) => match never {},
        Err(error) => {
            tracing::error!("porthmos-module-scrape: {error}");
            ExitCode::FAILURE
        }
    }
}
