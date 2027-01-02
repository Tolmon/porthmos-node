//! A test module in the discovery module's place: asks the helper for the containers and writes what it got to
//! `containers` in its folder. `discovery_probe units <program>` prints its unit files instead.

use std::{env, fs, io, os::unix::net::UnixStream, process::ExitCode};

use porthmos_node::{helper, module};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["units", program] => module::units("discovery", program, module::Access::ReadHost).and_then(|units| {
            fs::write("porthmos-module-discovery.service", units.service)?;
            fs::write("porthmos-module-discovery.socket", units.socket)
        }),
        [] => module::run_discovery(|mut helper| async move {
            let got = format!("{:?}\n", helper.containers().await);
            // Once shut in, the connection it has is the only one it will ever have.
            let again = UnixStream::connect(helper::SOCKET).is_ok();
            let report = format!("{got}{:?}\nanother connection: {again}\n", helper.containers().await);
            fs::write("containers.part", report)?;
            fs::rename("containers.part", "containers")?;
            std::future::pending::<io::Result<()>>().await
        })
        .and_then(|done| done),
        _ => Err(io::Error::other("usage: discovery_probe [units <program>]")),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("discovery_probe: {error}");
            ExitCode::FAILURE
        }
    }
}
