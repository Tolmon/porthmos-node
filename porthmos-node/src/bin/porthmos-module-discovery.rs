//! The discovery module, as its unit starts it.

use std::{io, process::ExitCode, time::Duration};

use porthmos_api::discovery::{Container, Port};
use porthmos_error::Error;
use porthmos_module_discovery::{Root, Units, Usage};
use porthmos_node::{bus, helper, module};
use tokio::time::timeout;

/// Longer than the helper gives Docker, after waiting its turn.
const ANSWER: Duration = Duration::from_secs(15);

fn main() -> ExitCode {
    porthmos_log::init("info");
    // Its one permission is to read the host (`Access::ReadHost`); what needs root comes from the helper.
    let done =
        module::run_discovery(|helper| porthmos_module_discovery::work(Helper(helper), bus::report, bus::processes));
    match done.and_then(|done| done) {
        Ok(never) => match never {},
        Err(error) => {
            tracing::error!("porthmos-module-discovery: {error}");
            ExitCode::FAILURE
        }
    }
}

struct Helper(helper::Client);

impl Root for Helper {
    async fn containers(&mut self) -> io::Result<Option<Vec<Container>>> {
        let listed = answer(self.0.containers(), "helper.docker_unavailable").await?;
        Ok(listed.map(|all| all.into_iter().map(wire).collect()))
    }

    async fn usage(&mut self) -> io::Result<Option<Vec<Usage>>> {
        let listed = answer(self.0.usage(), "helper.usage_unavailable").await?;
        let used = |helper::Usage { id, cpu_ns, system_ns, cpus, memory_bytes, rx_bytes, tx_bytes }| Usage {
            id,
            cpu_ns,
            system_ns,
            cpus,
            memory_bytes,
            rx_bytes,
            tx_bytes,
        };
        Ok(listed.map(|all| all.into_iter().map(used).collect()))
    }

    async fn services(&mut self) -> io::Result<Option<Units>> {
        let listed = answer(self.0.services(), "helper.services_unavailable").await?;
        Ok(listed.map(|helper::Services { units, files }| Units {
            units: units.into_iter().map(|u| [u.name, u.load, u.active, u.sub, u.description]).collect(),
            files: files.into_iter().map(|file| [file.name, file.state]).collect(),
        }))
    }

    async fn addresses(&mut self) -> io::Result<Option<Vec<(u32, String)>>> {
        let listed = answer(self.0.addresses(), "helper.interfaces_unavailable").await?;
        let text = |helper::Address { index, address, prefix }| match prefix {
            Some(prefix) => (index, format!("{address}/{prefix}")),
            None => (index, address),
        };
        Ok(listed.map(|all| all.into_iter().map(text).collect()))
    }
}

/// `None` for what cannot be had now. An error means the helper is lost: systemd starts us again.
async fn answer<T>(asked: impl Future<Output = Result<T, Error>>, unavailable: &str) -> io::Result<Option<T>> {
    match timeout(ANSWER, asked).await {
        Ok(Ok(listed)) => Ok(Some(listed)),
        Ok(Err(error)) if error.code == unavailable => Ok(None),
        Ok(Err(error)) => Err(io::Error::other(error.code.to_string())),
        Err(_) => Err(io::Error::other("the helper does not answer")),
    }
}

fn wire(container: helper::Container) -> Container {
    let helper::Container { id, name, image, state, status, ports } = container;
    let port = |helper::Port { ip, private, public, protocol }| Port { ip, private, public, protocol };
    let ports = ports.into_iter().map(port).collect();
    Container { id, name, image, state, status, ports, ..Container::default() }
}
