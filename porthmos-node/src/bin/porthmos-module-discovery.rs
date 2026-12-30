//! The discovery module, as its unit starts it.

use std::{io, process::ExitCode, time::Duration};

use porthmos_api::discovery::{Container, Port};
use porthmos_node::{bus, helper, module};
use tokio::time::timeout;

/// Longer than the helper gives Docker, after waiting its turn.
const ANSWER: Duration = Duration::from_secs(15);

fn main() -> ExitCode {
    porthmos_log::init("info");
    // Its one permission is to read the host (`Access::ReadHost`); the containers come from the helper.
    let done = module::run_discovery(|mut helper| async move {
        porthmos_module_discovery::work(async move || containers(&mut helper).await, bus::report).await
    });
    match done.and_then(|done| done) {
        Ok(never) => match never {},
        Err(error) => {
            tracing::error!("porthmos-module-discovery: {error}");
            ExitCode::FAILURE
        }
    }
}

/// `None` while Docker cannot be asked. An error means the helper is lost: systemd starts us again.
async fn containers(helper: &mut helper::Client) -> io::Result<Option<Vec<Container>>> {
    match timeout(ANSWER, helper.containers()).await {
        Ok(Ok(listed)) => Ok(Some(listed.into_iter().map(wire).collect())),
        Ok(Err(error)) if error.code == "helper.docker_unavailable" => Ok(None),
        Ok(Err(error)) => Err(io::Error::other(error.code.to_string())),
        Err(_) => Err(io::Error::other("the helper does not answer")),
    }
}

fn wire(container: helper::Container) -> Container {
    let helper::Container { id, name, image, state, status, ports } = container;
    let port = |helper::Port { ip, private, public, protocol }| Port { ip, private, public, protocol };
    Container { id, name, image, state, status, ports: ports.into_iter().map(port).collect() }
}
