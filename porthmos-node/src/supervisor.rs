//! Runs each module as its own process and restarts it when it exits or stops answering.
//!
//! A module shares nothing with the Node or with another module: no memory, no environment, no socket, no
//! file (see `sandbox`). Its only ties are the pipes on its stdout, where it says it is alive and publishes events (see `bus`), and on
//! its stdin, where the others' events arrive; what it has to log goes to stderr.

use std::{convert::Infallible, future::Future, io::Write, path::PathBuf, process::Stdio, time::Duration};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::broadcast::{Receiver, error::RecvError},
    time::{Instant, interval, sleep, timeout},
};

use crate::{
    bus::{self, Bus, Event, MAX_EVENT_BYTES},
    sandbox,
};

/// How often a module says it is alive.
const BEAT: Duration = Duration::from_secs(1);
/// How long to read on for what a module had published when it exited.
const LAST_WORDS: Duration = Duration::from_secs(1);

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
/// `folder` is the module's own and has to exist: it starts there and can write nowhere else.
///
/// The module is subscribed to `bus` from this call on, so what is published while it restarts waits for it.
/// Its own events go out under `name`, and so does `module.stopped` each time it has to be replaced.
///
/// shortcut: only the module's own process is killed, not what it started (which stays sandboxed); give each
/// module a cgroup once one starts processes or has a budget of its own.
pub fn supervise(
    name: &str, mut command: Command, folder: PathBuf, limits: Limits, bus: Bus,
) -> impl Future<Output = Infallible> {
    command.env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).kill_on_drop(true);
    let mut events = bus.subscribe();
    async move {
        let mut delay = limits.first_delay;
        loop {
            let started = Instant::now();
            match sandbox::spawn(&mut command, &folder) {
                Ok(mut child) => {
                    let why = watch(&mut child, name, limits.silence, &bus, &mut events).await;
                    // Does nothing to a module that has already exited.
                    let _ = child.start_kill();
                    match child.wait().await {
                        Ok(status) => eprintln!("module {name} {why}: {status}"),
                        Err(error) => eprintln!("module {name} {why}: cannot wait for it: {error}"),
                    }
                    // Nobody listening is not a failure.
                    let _ = bus.send(Event { source: name.into(), kind: "module.stopped".into(), about: why.into() });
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
}

/// Returns when the module has to be replaced, with the reason.
async fn watch(
    child: &mut Child, name: &str, silence: Duration, bus: &Bus, events: &mut Receiver<Event>,
) -> &'static str {
    let stdin = child.stdin.take().expect("stdin is piped");
    let stdout = child.stdout.take().expect("stdout is piped");
    let listening = listen(stdout, name, silence, bus);
    tokio::pin!(listening);
    tokio::select! {
        why = &mut listening => why,
        _ = child.wait() => {
            // What it published last may still be in the pipe.
            let _ = timeout(LAST_WORDS, listening).await;
            "exited"
        }
        never = feed(stdin, name, events) => match never {},
    }
}

/// Reads the module's beats (empty lines) and events until it goes wrong, and says how.
async fn listen(stdout: ChildStdout, name: &str, silence: Duration, bus: &Bus) -> &'static str {
    let mut stdout = BufReader::new(stdout);
    let mut line = Vec::new();
    loop {
        line.clear();
        let mut capped = (&mut stdout).take(MAX_EVENT_BYTES as u64 + 1);
        match timeout(silence, capped.read_until(b'\n', &mut line)).await {
            Err(_) => return "went silent",
            Ok(Ok(0) | Err(_)) => return "closed its heartbeat",
            Ok(Ok(_)) => {}
        }
        if line.len() > MAX_EVENT_BYTES {
            return "sent too long a line";
        }
        if line == b"\n" {
            continue;
        }
        match bus::parse(&line, name) {
            // Nobody listening is not a failure.
            Some(event) => drop(bus.send(event)),
            // Not the line itself: it could forge lines in our log.
            None => eprintln!("module {name}: ignored a line that is not an event"),
        }
    }
}

/// Passes the others' events to the module, for as long as it is watched. A module that does not read them
/// holds up only itself: the bus drops the oldest.
async fn feed(mut stdin: ChildStdin, name: &str, events: &mut Receiver<Event>) -> Infallible {
    loop {
        match events.recv().await {
            Ok(event) if event.source == name => {}
            Ok(event) => {
                let Ok(line) = bus::line(&event) else { continue };
                if stdin.write_all(&line).await.is_err() {
                    break;
                }
            }
            Err(RecvError::Lagged(lost)) => eprintln!("module {name} missed {lost} events"),
            Err(RecvError::Closed) => break,
        }
    }
    // The module is gone or going; `listen` and `wait` report that.
    std::future::pending().await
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
