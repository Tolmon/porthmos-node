//! The Node's side: a fake module answers on the socket systemd would hold.

use std::{convert::Infallible, path::Path, time::Duration};

use porthmos_node::{
    bus::{self, Event},
    supervisor::{Limits, supervise},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    sync::broadcast::Receiver,
    task::JoinHandle,
    time::{Instant, timeout},
};

const LIMITS: Limits = Limits {
    silence: Duration::from_secs(1),
    first_delay: Duration::from_millis(50),
    max_delay: Duration::from_secs(5),
};

fn start(socket: &Path) -> (JoinHandle<Infallible>, Receiver<Event>, bus::Bus) {
    let bus = bus::new();
    let events = bus.subscribe();
    let (socket, to) = (socket.to_owned(), bus.clone());
    (tokio::spawn(supervise("test", socket, LIMITS, to)), events, bus)
}

async fn accept(module: &UnixListener) -> UnixStream {
    timeout(Duration::from_secs(20), module.accept()).await.unwrap().unwrap().0
}

async fn next(events: &mut Receiver<Event>) -> (String, String, String) {
    let event = timeout(Duration::from_secs(20), events.recv()).await.unwrap().unwrap();
    (event.source, event.kind, event.about)
}

fn owned(source: &str, kind: &str, about: &str) -> (String, String, String) {
    (source.into(), kind.into(), about.into())
}

#[tokio::test]
async fn events_pass_both_ways_under_the_modules_name() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("module.sock");
    let module = UnixListener::bind(&socket).unwrap();
    let (_node, mut events, bus) = start(&socket);
    let mut stream = BufReader::new(accept(&module).await);

    stream.write_all(b"not an event\n{\"source\":\"node\",\"kind\":\"a.b\",\"about\":\"c\"}\n").await.unwrap();
    assert_eq!(next(&mut events).await, owned("test", "a.b", "c"));
    assert_eq!(next_from(&mut events, &bus).await, "node");

    let mut line = String::new();
    timeout(Duration::from_secs(20), stream.read_line(&mut line)).await.unwrap().unwrap();
    // Its own event is not sent back to it.
    assert!(line.contains("d.e"), "{line}");
}

/// Publishes an event of another source and returns the source it arrives under.
async fn next_from(events: &mut Receiver<Event>, bus: &bus::Bus) -> String {
    bus.send(Event { source: "node".into(), kind: "d.e".into(), about: String::new() }).unwrap();
    next(events).await.0
}

#[tokio::test]
async fn a_module_that_closes_or_goes_silent_is_reported_and_connected_to_again() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("module.sock");
    let module = UnixListener::bind(&socket).unwrap();
    let (_node, mut events, _bus) = start(&socket);

    let mut first = accept(&module).await;
    first.write_all(b"\n").await.unwrap();
    drop(first);
    assert_eq!(next(&mut events).await, owned("test", "module.stopped", "closed its connection"));

    let mut second = accept(&module).await;
    second.write_all(b"\n").await.unwrap();
    assert_eq!(next(&mut events).await, owned("test", "module.stopped", "went silent"));

    accept(&module).await;
}

#[tokio::test]
async fn a_module_that_never_says_anything_is_retried_with_growing_pauses_and_not_reported() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("module.sock");
    let module = UnixListener::bind(&socket).unwrap();
    let began = Instant::now();
    let (_node, mut events, _bus) = start(&socket);

    for _ in 0..5 {
        drop(accept(&module).await);
    }

    // The pauses before the fifth connection are 50, 100, 200 and 400 ms.
    assert!(began.elapsed() >= Duration::from_millis(750), "{:?}", began.elapsed());
    assert!(events.try_recv().is_err());
}

#[tokio::test]
async fn an_endless_line_ends_the_connection() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("module.sock");
    let module = UnixListener::bind(&socket).unwrap();
    let (_node, mut events, _bus) = start(&socket);

    let mut stream = accept(&module).await;
    stream.write_all(&[b'x'; 2000]).await.unwrap();

    assert_eq!(next(&mut events).await, owned("test", "module.stopped", "sent too long a line"));
}

#[tokio::test]
async fn the_latest_report_is_kept_until_the_module_is_lost() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("module.sock");
    let module = UnixListener::bind(&socket).unwrap();
    let (_node, mut events, bus) = start(&socket);

    let mut stream = accept(&module).await;
    // Far longer than an event may be.
    let long = "x".repeat(4000);
    stream.write_all(format!("report 1\nreport {long}\n").as_bytes()).await.unwrap();
    timeout(Duration::from_secs(20), async {
        while bus.report("test").as_deref() != Some(long.as_bytes()) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    drop(stream);
    assert_eq!(next(&mut events).await, owned("test", "module.stopped", "closed its connection"));
    assert_eq!(bus.report("test"), None);
}
