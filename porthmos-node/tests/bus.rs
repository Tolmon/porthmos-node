use std::{convert::Infallible, fs, io::Write, path::Path, time::Duration};

use porthmos_node::{
    bus::{self, Bus, Event},
    supervisor::{Limits, run_module, supervise},
};
use tokio::{
    process::Command,
    task::JoinHandle,
    time::{sleep, timeout},
};

const LIMITS: Limits = Limits {
    silence: Duration::from_secs(3),
    first_delay: Duration::from_millis(50),
    max_delay: Duration::from_secs(5),
};

fn start(name: &'static str, command: Command, folder: &Path, bus: &Bus) -> JoinHandle<Infallible> {
    tokio::spawn(supervise(name, command, folder.to_owned(), LIMITS, bus.clone()))
}

fn shell(script: &str) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", script]);
    command
}

/// A module built on `run_module`, from `module_process` below.
fn module(behaviour: &str, file: &Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", "module_process", "--nocapture"]).arg(file).arg(behaviour);
    command
}

fn event(source: &str, kind: &str, about: &str) -> Event {
    Event { source: source.into(), kind: kind.into(), about: about.into() }
}

async fn next(events: &mut tokio::sync::broadcast::Receiver<Event>) -> Event {
    timeout(Duration::from_secs(20), events.recv()).await.expect("no event").unwrap()
}

/// Waits until `file` holds `text`, and returns all of it.
async fn holds(file: &Path, text: &str) -> String {
    timeout(Duration::from_secs(20), async {
        loop {
            let found = fs::read_to_string(file).unwrap_or_default();
            if found.contains(text) {
                return found;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never saw {text}"))
}

/// Not a test of its own: the module processes of the tests below.
#[tokio::test]
async fn module_process() {
    let args: Vec<String> = std::env::args().collect();
    let [.., file, behaviour] = args.as_slice() else { return };
    let note = |line: String| {
        let mut file = fs::OpenOptions::new().append(true).create(true).open(file).unwrap();
        file.write_all(format!("{line}\n").as_bytes()).unwrap();
    };
    match behaviour.as_str() {
        "watcher" => {
            run_module(async {
                let mut events = bus::events();
                bus::publish("watcher.ready", "").unwrap();
                while let Some(event) = events.recv().await {
                    note(format!("{} {} {}", event.source, event.kind, event.about));
                }
            })
            .await
        }
        // Says what failed and dies at once, so the event is still in the pipe when the exit is seen.
        "failing" => {
            run_module(async {
                println!();
                bus::publish("service.stopped", "nginx").unwrap();
                std::process::exit(3)
            })
            .await
        }
        _ => {}
    }
}

#[tokio::test]
async fn a_failure_in_one_module_is_seen_by_another_and_by_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let (seen, unused) = (dir.path().join("seen"), dir.path().join("unused"));
    let bus = bus::new();
    let mut node = bus.subscribe();
    let _watcher = start("watcher", module("watcher", &seen), dir.path(), &bus);
    assert_eq!(next(&mut node).await, event("watcher", "watcher.ready", ""));

    let _failing = start("proxy", module("failing", &unused), dir.path(), &bus);

    assert_eq!(next(&mut node).await, event("proxy", "service.stopped", "nginx"));
    let stopped = next(&mut node).await;
    assert_eq!((stopped.source.as_str(), stopped.kind.as_str()), ("proxy", "module.stopped"));
    let seen = holds(&seen, "proxy module.stopped").await;
    assert!(seen.starts_with("proxy service.stopped nginx\n"), "{seen}");
    // A module is not sent what it published itself.
    assert!(!seen.contains("watcher.ready"), "{seen}");
}

#[tokio::test]
async fn a_module_cannot_name_another_source_or_publish_what_breaks_the_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let bus = bus::new();
    let mut node = bus.subscribe();
    let long = "a".repeat(129);
    let script = format!(
        r#"echo 'not an event'
        echo '{{"kind":"Bad Kind","about":""}}'
        echo '{{"kind":"a.b","about":"two\nlines"}}'
        echo '{{"kind":"a.b","about":"{long}"}}'
        echo '{{"source":"deploy","kind":"a.b","about":"x"}}'
        exec sleep 600"#
    );
    let _module = start("proxy", shell(&script), dir.path(), &bus);

    assert_eq!(next(&mut node).await, event("proxy", "a.b", "x"));
}

#[tokio::test]
async fn a_module_that_sends_an_endless_line_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let bus = bus::new();
    let mut node = bus.subscribe();
    let _module = start("proxy", shell("head -c 5000 /dev/zero; exec sleep 600"), dir.path(), &bus);

    let began = tokio::time::Instant::now();
    assert_eq!(next(&mut node).await.kind, "module.stopped");
    assert!(began.elapsed() < LIMITS.silence, "it was the silence limit that ended it");
}

#[tokio::test]
async fn a_module_that_does_not_read_its_events_holds_up_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let seen = dir.path().join("seen");
    let bus = bus::new();
    let mut node = bus.subscribe();
    let _deaf = start("deaf", shell("while :; do echo; sleep 0.05; done"), dir.path(), &bus);
    let _watcher = start("watcher", module("watcher", &seen), dir.path(), &bus);
    assert_eq!(next(&mut node).await.kind, "watcher.ready");

    // Far more than a pipe and the queue hold.
    let about = "a".repeat(128);
    for _ in 0..2000 {
        bus.send(event("test", "a.b", &about)).unwrap();
        tokio::task::yield_now().await;
    }
    sleep(LIMITS.silence + Duration::from_secs(1)).await;
    bus.send(event("test", "last", "one")).unwrap();

    holds(&seen, "test last one").await;
    while let Ok(event) = node.try_recv().map_err(|error| error.to_string()) {
        assert_ne!(event.kind, "module.stopped");
    }
}
