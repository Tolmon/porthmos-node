use std::{path::PathBuf, process::ExitCode, time::Duration};

use porthmos_audit::AuditLog;
use porthmos_node::secrets::Secrets;

/// The longest a connection may stay open.
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // The updater runs a download with --version and rejects any other answer.
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("porthmos-node {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let mut args = std::env::args_os().skip(1);
    let (Some(path), Some(database), None) =
        (args.next().map(PathBuf::from), args.next().map(PathBuf::from), args.next())
    else {
        eprintln!("usage: porthmos-node <socket path> <database path>");
        return ExitCode::from(2);
    };
    if let Err(error) = porthmos_node::check_kernel() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    // Bound first: a second Node is refused before it can touch the database of the running one.
    let listener = match porthmos_node::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("cannot listen on {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    // Held for as long as we run; no module reads a secret yet. Makes the Node key at the first start.
    let secrets = match Secrets::open(&database) {
        Ok(secrets) => secrets,
        Err(error) => {
            eprintln!("cannot open {}: {error}", database.display());
            return ExitCode::FAILURE;
        }
    };
    // Beside the database, in the directory `Secrets::open` found closed to others.
    let audit = database.with_file_name("audit.jsonl");
    let log = match AuditLog::open(&audit, chrono::Utc::now) {
        Ok(log) => log,
        Err(error) => {
            eprintln!("cannot open {}: {error}", audit.display());
            return ExitCode::FAILURE;
        }
    };
    porthmos_node::serve(listener, CONNECTION_LIMIT, secrets.database(), log).await
}
