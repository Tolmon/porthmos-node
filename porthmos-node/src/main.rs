use std::{path::PathBuf, process::ExitCode, time::Duration};

/// The longest a connection may stay open.
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(path), None) = (args.next().map(PathBuf::from), args.next()) else {
        eprintln!("usage: porthmos-node <socket path>");
        return ExitCode::from(2);
    };
    match porthmos_node::bind(&path) {
        Ok(listener) => porthmos_node::serve(listener, CONNECTION_LIMIT).await,
        Err(error) => {
            eprintln!("cannot listen on {}: {error}", path.display());
            ExitCode::FAILURE
        }
    }
}
