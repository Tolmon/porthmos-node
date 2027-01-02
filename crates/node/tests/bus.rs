//! Events between modules. Each module is a fake one behind its socket.

use std::{convert::Infallible, path::Path, time::Duration};

use porthmos_node::{
    bus::{self, Bus, Event},
    supervisor::{Limits, supervise},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::broadcast::Receiver,
    task::JoinHandle,
    time::{sleep, timeout},
};

const LIMITS: Limits = Limits {
    silence: Duration::from_secs(3),
    first_delay: Duration::from_millis(50),
    max_delay: Duration::from_secs(5),
};

/// The supervisor of module `name`, and the module's end of the connection.
async fn start(name: &'static str, dir: &Path, bus: &Bus) -> (JoinHandle<Infallible>, UnixStream) {
    let socket = dir.join(format!("{name}.sock"));
    let module = UnixListener::bind(&socket).unwrap();
    let node = tokio::spawn(supervise(name, socket, LIMITS, bus.clone()));
    let stream = timeout(Duration::from_secs(20), module.accept()).await.unwrap().unwrap().0;
    (node, stream)
}

fn event(source: &str, kind: &str, about: &str) -> Event {
    Event { source: source.into(), kind: kind.into(), about: about.into() }
}

async fn next(events: &mut Receiver<Event>) -> Event {
    timeout(Duration::from_secs(20), events.recv()).await.expect("no event").unwrap()
}

#[tokio::test]
async fn a_failure_in_one_module_is_seen_by_another_and_by_the_node() {
    let dir = tempfile::tempdir().unwrap();
    let bus = bus::new();
    let mut node = bus.subscribe();
    let (_watcher, watcher) = start("watcher", dir.path(), &bus).await;
    let mut watcher = BufReader::new(watcher).lines();
    let (_proxy, mut proxy) = start("proxy", dir.path(), &bus).await;

    proxy.write_all(b"\n{\"kind\":\"service.stopped\",\"about\":\"nginx\"}\n").await.unwrap();
    drop(proxy);

    assert_eq!(next(&mut node).await, event("proxy", "service.stopped", "nginx"));
    let stopped = next(&mut node).await;
    assert_eq!((stopped.source.as_str(), stopped.kind.as_str()), ("proxy", "module.stopped"));
    for kind in ["service.stopped", "module.stopped"] {
        let line = timeout(Duration::from_secs(20), watcher.next_line()).await.unwrap().unwrap().unwrap();
        assert!(line.contains("\"proxy\"") && line.contains(kind), "{line}");
    }
}

#[tokio::test]
async fn a_module_cannot_name_another_source_or_publish_what_breaks_the_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let bus = bus::new();
    let mut node = bus.subscribe();
    let (_node, mut module) = start("proxy", dir.path(), &bus).await;
    let long = "a".repeat(129);

    let lines = format!(
        "not an event\n\
         {{\"kind\":\"Bad Kind\",\"about\":\"\"}}\n\
         {{\"kind\":\"a.b\",\"about\":\"two\\nlines\"}}\n\
         {{\"kind\":\"a.b\",\"about\":\"{long}\"}}\n\
         {{\"source\":\"deploy\",\"kind\":\"a.b\",\"about\":\"x\"}}\n"
    );
    module.write_all(lines.as_bytes()).await.unwrap();

    assert_eq!(next(&mut node).await, event("proxy", "a.b", "x"));
}

#[tokio::test]
async fn a_module_that_does_not_read_its_events_holds_up_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let bus = bus::new();
    let (_deaf, _unread) = start("deaf", dir.path(), &bus).await;
    let (_watcher, watcher) = start("watcher", dir.path(), &bus).await;
    let reading = tokio::spawn(async move {
        let mut lines = BufReader::new(watcher).lines();
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("\"last\"") {
                return true;
            }
        }
        false
    });

    // Far more than a socket and the queue hold.
    let about = "a".repeat(128);
    for _ in 0..2000 {
        bus.send(event("test", "a.b", &about)).unwrap();
        tokio::task::yield_now().await;
    }
    sleep(Duration::from_millis(100)).await;
    bus.send(event("test", "last", "one")).unwrap();

    assert!(timeout(Duration::from_secs(2), reading).await.unwrap().unwrap());
}
