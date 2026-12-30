//! The metrics module, as its unit starts it.

use std::{path::PathBuf, process::ExitCode};

use porthmos_api::{
    discovery::decode_report,
    metrics::{Message, decode, decode_scrape, encode},
};
use porthmos_module_metrics::Recorder;
use porthmos_node::{
    bus::{self, Told},
    module::{self, Access},
};

fn main() -> ExitCode {
    porthmos_log::init("info");
    // It reads nothing of the host: the Node passes it what discovery read.
    let done = module::run(Access::Nothing, async {
        // Its folder, where `run` has put us.
        let mut recorder = Recorder::new(PathBuf::from("."));
        let mut told = bus::told();
        while let Some(told) = told.recv().await {
            match told {
                Told::Report(report) => {
                    let now = u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default();
                    match decode_report(&report) {
                        Ok(report) => {
                            if let Err(error) = recorder.record(now, &report) {
                                tracing::warn!("cannot record: {error}");
                            }
                        }
                        Err(error) => tracing::warn!("a report cannot be read: {}", error.code),
                    }
                }
                Told::Scraped(scrape) => match decode_scrape(&scrape) {
                    Ok(scrape) => recorder.scraped(scrape),
                    Err(error) => tracing::warn!("a scrape cannot be read: {}", error.code),
                },
                // The others' events, and notify's channels, which it is never told.
                Told::Config(_) | Told::Event(_) => {}
                Told::Asked(id, question) => {
                    // An empty answer tells the Node there is none, without making it wait.
                    let answer = answer(&recorder, &question).unwrap_or_else(|why| {
                        tracing::warn!("cannot answer: {why}");
                        Vec::new()
                    });
                    if let Err(error) = bus::answer(id, &answer) {
                        tracing::warn!("cannot answer: {error}");
                    }
                }
            }
        }
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("porthmos-module-metrics: {error}");
            ExitCode::FAILURE
        }
    }
}

fn answer(recorder: &Recorder, question: &[u8]) -> Result<Vec<u8>, String> {
    let Message::Metrics { from, to, step, .. } = decode(question).map_err(|error| error.code.to_string())? else {
        return Err("not a question".into());
    };
    let page = recorder.page(from, to, step).map_err(|error| error.to_string())?;
    encode(&page).map_err(|error| error.code.to_string())
}
