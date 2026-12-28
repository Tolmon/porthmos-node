//! Runs each module as its own process and restarts it when it exits or stops answering.
//!
//! A module shares nothing with the Node or with another module: no memory, no environment, no socket. Its one
//! tie is the pipe on its stdout, where it says it is alive; what it has to log goes to stderr.
//! It still runs as the Node's user, so it can read what the Node can until modules are sandboxed.

use std::{convert::Infallible, future::Future, io::Write, process::Stdio, time::Duration};

use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
    time::{Instant, interval, sleep, timeout},
};

/// How often a module says it is alive.
const BEAT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// A module this long without a beat is hung. Must be well above `BEAT`.
    pub silence: Duration,
    /// The pause before a restart, doubled each time up to `max_delay`.
    pub first_delay: Duration,
    /// Also how long a module must stay up for the pause to start again at `first_delay`.
    pub max_delay: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            silence: Duration::from_secs(10),
            first_delay: Duration::from_millis(100),
            max_delay: Duration::from_secs(30),
        }
    }
}

/// Keeps the module that `command` starts running, for ever. Dropping the future kills the module.
///
/// shortcut: only the module's own process is killed, not what it started; its cgroup covers that once
/// modules are sandboxed.
pub async fn supervise(name: &str, mut command: Command, limits: Limits) -> Infallible {
    command.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).kill_on_drop(true);
    let mut delay = limits.first_delay;
    loop {
        let started = Instant::now();
        match command.spawn() {
            Ok(mut child) => {
                let why = watch(&mut child, limits.silence).await;
                // Does nothing to a module that has already exited.
                let _ = child.start_kill();
                match child.wait().await {
                    Ok(status) => eprintln!("module {name} {why}: {status}"),
                    Err(error) => eprintln!("module {name} {why}: cannot wait for it: {error}"),
                }
            }
            Err(error) => eprintln!("module {name} did not start: {error}"),
        }
        if started.elapsed() >= limits.max_delay {
            delay = limits.first_delay;
        }
        sleep(delay).await;
        delay = (delay * 2).min(limits.max_delay);
    }
}

/// Returns when the module has to be replaced, with the reason.
async fn watch(child: &mut Child, silence: Duration) -> &'static str {
    let mut beats = child.stdout.take().expect("stdout is piped");
    let mut buffer = [0; 64];
    loop {
        tokio::select! {
            _ = child.wait() => return "exited",
            beat = timeout(silence, beats.read(&mut buffer)) => match beat {
                Err(_) => return "went silent",
                Ok(Ok(0) | Err(_)) => return "closed its heartbeat",
                Ok(Ok(_)) => {}
            },
        }
    }
}

/// The module's side: runs `work`, saying it is alive from the same thread, so a thread that is stuck goes
/// silent. The runtime must be `current_thread`. Ends the process if the supervisor is gone.
///
/// shortcut: work that waits for ever without blocking still beats; its handler's time limit is for that.
pub async fn run_module<T>(work: impl Future<Output = T>) -> T {
    tokio::pin!(work);
    let mut beats = interval(BEAT);
    loop {
        tokio::select! {
            done = &mut work => return done,
            _ = beats.tick() => {
                let mut out = std::io::stdout().lock();
                if out.write_all(b"\n").and_then(|()| out.flush()).is_err() {
                    std::process::exit(1);
                }
            }
        }
    }
}
