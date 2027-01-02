use std::{
    alloc::{GlobalAlloc, Layout, System},
    mem::MaybeUninit,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use porthmos_audit::AuditLog;
use porthmos_node::{
    CONNECTION_LIMIT, approval, blueprints, bridge, build, bus, checks, control, deploy, helper, logs, notify, owners,
    reconcile, repo,
    roles::{Gate, Groups},
    routes,
    secrets::Secrets,
    supervisor::{Limits, supervise},
    tasks,
};
use zeroize::Zeroize;

/// Wipes memory as it is freed: a secret sent over the socket passes through buffers of the JSON parser and
/// the reader that we cannot reach. `realloc` is left to the default, which frees the old block through here.
struct Wiping;

// SAFETY: both calls go to the system allocator with the layout given; the block is ours until it is freed.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe {
            std::slice::from_raw_parts_mut(block.cast::<MaybeUninit<u8>>(), layout.size()).zeroize();
            System.dealloc(block, layout);
        }
    }
}

#[global_allocator]
static MEMORY: Wiping = Wiping;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // The updater runs a download with --version and rejects any other answer.
    if std::env::args_os().skip(1).eq(["--version"]) {
        println!("porthmos-node {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    porthmos_log::init("info");
    let mut args = std::env::args_os().skip(1).peekable();
    if args.next_if(|arg| arg == "bridge").is_some() {
        let path = args.next().map_or_else(|| PathBuf::from(bridge::SOCKET), PathBuf::from);
        if args.next().is_some() {
            eprintln!("usage: porthmos-node bridge [socket path]");
            return ExitCode::from(2);
        }
        return match bridge::run(&path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("cannot reach the Node at {}: {error}", path.display());
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "control").is_some() {
        return match control::command(args.collect()) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "approve").is_some() {
        return match approval::approve(args.collect()) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "recover-owner").is_some() {
        return match owners::recover(args.collect()) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "recovery-record").is_some() {
        return match owners::record(args.collect()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "secret").is_some() {
        return match notify::set_secret(args.collect()) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "helper").is_some() {
        let (Some(audit), None) = (args.next().map(PathBuf::from), args.next()) else {
            eprintln!("usage: porthmos-node helper <audit log path>");
            return ExitCode::from(2);
        };
        let Err(error) = helper::run(&audit).await;
        tracing::error!("the helper cannot serve: {error}");
        return ExitCode::FAILURE;
    }
    if args.next_if(|arg| arg == "deploy").is_some() {
        let (Some(audit), None) = (args.next().map(PathBuf::from), args.next()) else {
            eprintln!("usage: porthmos-node deploy <audit log path>");
            return ExitCode::from(2);
        };
        let Err(error) = deploy::run(&audit).await;
        tracing::error!("porthmos-deploy cannot serve: {error}");
        return ExitCode::FAILURE;
    }
    if args.next_if(|arg| arg == "blueprints").is_some() {
        let (Some(audit), None) = (args.next().map(PathBuf::from), args.next()) else {
            eprintln!("usage: porthmos-node blueprints <audit log path>");
            return ExitCode::from(2);
        };
        let Err(error) = blueprints::run(&audit).await;
        tracing::error!("porthmos-blueprints cannot serve: {error}");
        return ExitCode::FAILURE;
    }
    if args.next_if(|arg| arg == "build").is_some() {
        let (Some(state), None) = (args.next().map(PathBuf::from), args.next()) else {
            eprintln!("usage: porthmos-node build <state folder>");
            return ExitCode::from(2);
        };
        return match build::run(&state).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                tracing::error!("porthmos-build cannot serve: {error}");
                ExitCode::FAILURE
            }
        };
    }
    if args.next_if(|arg| arg == "build-clean").is_some() {
        let (Some(state), None) = (args.next().map(PathBuf::from), args.next()) else {
            eprintln!("usage: porthmos-node build-clean <state folder>");
            return ExitCode::from(2);
        };
        return match build::clean(&state) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                tracing::error!("cannot keep the build folder to its size: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let (Some(path), Some(database), None) =
        (args.next().map(PathBuf::from), args.next().map(PathBuf::from), args.next())
    else {
        eprintln!(
            "usage: porthmos-node <socket path> <database path> | bridge [socket path] | control <database path> ... | secret set <database path> <reference> | helper <audit log path> | deploy <audit log path> | blueprints <audit log path> | build <state folder> | build-clean <state folder> | recover-owner <account>"
        );
        return ExitCode::from(2);
    };
    if let Err(error) = porthmos_node::check_kernel() {
        tracing::error!("{error}");
        return ExitCode::FAILURE;
    }
    // Bound first: a second Node is refused before it can touch the database of the running one.
    let listener = match porthmos_node::bind(&path) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!("cannot listen on {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    // Beside the database. Nothing is written to it before `Secrets::open` has found the directory closed.
    let audit = database.with_file_name("audit.jsonl");
    let log = match AuditLog::open(&audit, chrono::Utc::now) {
        Ok(log) => log,
        Err(error) => {
            tracing::error!("cannot open {}: {error}", audit.display());
            return ExitCode::FAILURE;
        }
    };
    // Owners change secrets over the socket; only notify and repo are sent any. Makes the Node key at the first start.
    let secrets = match Secrets::open(&database, log.clone()) {
        Ok(secrets) => Arc::new(secrets),
        Err(error) => {
            tracing::error!("cannot open {}: {error}", database.display());
            return ExitCode::FAILURE;
        }
    };
    tokio::spawn(tasks::run(secrets.database(), log.clone()));
    let bus = bus::new();
    tokio::spawn(notify::run(secrets.clone(), bus.clone()));
    tokio::spawn(checks::run(secrets.clone(), bus.clone()));
    tokio::spawn(repo::run(secrets.clone(), bus.clone()));
    tokio::spawn(reconcile::run(secrets.database(), bus.clone()));
    let sockets = reconcile::Sockets { deploy: deploy::SOCKET.into(), blueprints: blueprints::SOCKET.into() };
    tokio::spawn(reconcile::run_apps(secrets.clone(), log.clone(), bus.clone(), sockets));
    let builds = database.with_file_name("builds");
    tokio::spawn(reconcile::run_builds(secrets.database(), bus.clone(), deploy::SOCKET.into(), builds));
    tokio::spawn(logs::run(secrets.database(), bus.clone()));
    for name in porthmos_node::MODULES {
        let socket = PathBuf::from(format!("/run/porthmos-modules/{name}.sock"));
        tokio::spawn(supervise(name, socket, Limits::default(), bus.clone()));
    }
    tokio::spawn(routes::tell(secrets.database(), bus.clone()));
    let gate = Gate::new(log, Groups::default()).with_secrets(secrets.clone());
    // After the modules have subscribed, so that what it finds at start reaches notify.
    let directory = database.parent().unwrap_or(&database).to_owned();
    tokio::spawn(owners::run(gate.clone(), Groups::default(), directory, bus.clone()));
    porthmos_node::serve(listener, CONNECTION_LIMIT, secrets.database(), gate, bus).await
}
