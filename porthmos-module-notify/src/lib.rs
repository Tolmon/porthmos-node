//! Sends the server's notifications to the channels its owner configured: ntfy, email and webhooks.
//!
//! The Node passes it the channel entries and the values of the secrets they name (`Config`), and the other
//! modules' events. It connects only to what a channel names. The values stay in memory: none goes into its
//! folder, a log line or an event.
//!
//! Each channel has a task and a bounded queue of its own, so one that fails or hangs holds up no other.
//! Delivery is best effort: what is queued is lost when the module stops.

mod channel;
mod send;
mod url;

use std::{
    collections::{HashMap, VecDeque},
    hash::{DefaultHasher, Hash, Hasher},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use tokio::{
    sync::mpsc,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

pub use channel::{Channel, Config, MAX_CHANNELS, Named, SECRETS};
pub use send::AUTHORITIES;

/// The most messages of one channel in any hour; what is over is counted and told in one later.
const PER_HOUR: usize = 30;
/// The most messages waiting for one channel, and events waiting for the first `Config`.
const QUEUE: usize = 32;
/// Before the second and third try.
const BACKOFF: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
const ATTEMPT: Duration = Duration::from_secs(20);

/// How the module announces `notify.sent` and `notify.failed`, with the channel's name.
pub type Publish = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Clone)]
pub(crate) struct Message {
    pub kind: String,
    pub source: String,
    pub about: String,
    pub at: DateTime<Utc>,
}

impl Message {
    fn new(kind: &str, source: &str, about: &str) -> Self {
        Self { kind: kind.into(), source: source.into(), about: about.into(), at: Utc::now() }
    }

    /// Built from names and codes only.
    pub fn text(&self, server: &str) -> String {
        let about = if self.about.is_empty() { String::new() } else { format!(": {}", self.about) };
        let at = self.at.format("%Y-%m-%d %H:%M:%S UTC");
        format!("{server}: {} from {}{about} ({at})", self.kind, self.source)
    }
}

pub struct Notifier {
    /// Its own folder, for which entries have had their test.
    folder: PathBuf,
    authorities: PathBuf,
    publish: Publish,
    server: String,
    channels: HashMap<String, Running>,
    /// Events from before the first `Config`.
    early: Option<Vec<Message>>,
}

struct Running {
    channel: Named,
    queue: mpsc::Sender<Message>,
    task: JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Notifier {
    /// Must be used inside a Tokio runtime.
    pub fn new(folder: PathBuf, authorities: PathBuf, publish: Publish) -> Self {
        Self { folder, authorities, publish, server: String::new(), channels: HashMap::new(), early: Some(Vec::new()) }
    }

    /// Takes the channels as they are now. One that did not change keeps its queue.
    pub fn configure(&mut self, config: Config) {
        let renamed = self.server != config.server;
        self.server = config.server;
        let mut old = std::mem::take(&mut self.channels);
        for channel in config.channels.into_iter().take(MAX_CHANNELS) {
            let running = match old.remove(&channel.name) {
                Some(running) if running.channel == channel && !renamed => running,
                _ => self.start(channel.clone()),
            };
            self.channels.insert(channel.name, running);
        }
        for message in self.early.take().unwrap_or_default() {
            self.queue(message);
        }
    }

    /// Passes on an event that is worth telling.
    pub fn event(&mut self, kind: &str, source: &str, about: &str) {
        if !kind.starts_with("check.") && kind != "module.stopped" {
            return;
        }
        let message = Message::new(kind, source, about);
        match &mut self.early {
            Some(early) if early.len() < QUEUE => early.push(message),
            Some(_) => {}
            None => self.queue(message),
        }
    }

    fn queue(&self, message: Message) {
        for running in self.channels.values() {
            if running.queue.try_send(message.clone()).is_err() {
                tracing::warn!("channel {}: too many waiting, one is dropped", running.channel.name);
            }
        }
    }

    fn start(&self, channel: Named) -> Running {
        let (queue, waiting) = mpsc::channel(QUEUE);
        let digest = |of: &[u8]| {
            let mut hash = DefaultHasher::new();
            of.hash(&mut hash);
            format!("{:016x}", hash.finish())
        };
        // Of the entry alone: a new secret value needs no test, and none is written down.
        let entry = digest(&serde_json::to_vec(&channel.channel).unwrap_or_default());
        let marker = self.folder.join(format!("tested-{}", digest(channel.name.as_bytes())));
        let test = std::fs::read_to_string(&marker).ok().as_deref() != Some(&entry);
        let worker = Worker {
            channel: channel.clone(),
            server: self.server.clone(),
            authorities: self.authorities.clone(),
            publish: self.publish.clone(),
            sent: Sent::default(),
        };
        let task = tokio::spawn(worker.run(waiting, test.then_some((marker, entry))));
        Running { channel, queue, task }
    }
}

struct Worker {
    channel: Named,
    server: String,
    authorities: PathBuf,
    publish: Publish,
    sent: Sent,
}

impl Worker {
    async fn run(mut self, mut waiting: mpsc::Receiver<Message>, test: Option<(PathBuf, String)>) {
        if let Some((marker, entry)) = test {
            let delivered = self.send(Message::new("notify.test", "notify", &self.channel.name)).await;
            if delivered {
                (self.publish)("notify.sent", &self.channel.name);
            }
            // With a secret still to be set the test has not been tried: it is once it is.
            if self.channel.channel.secrets().all(|secret| self.channel.secrets.contains_key(secret))
                && let Err(error) = std::fs::write(marker, entry)
            {
                tracing::warn!("cannot note a test: {}", error.kind());
            }
        }
        let mut held = 0_u64;
        loop {
            let free = self.sent.free_at(Instant::now());
            let message = tokio::select! {
                message = waiting.recv() => match message {
                    Some(message) => message,
                    None => return,
                },
                () = sleep(free.saturating_duration_since(Instant::now())), if held > 0 => {
                    let summary = Message::new("notify.held", "notify", &format!("{held} more were not sent one by one"));
                    held = 0;
                    self.send(summary).await;
                    continue;
                }
            };
            if held > 0 || free > Instant::now() {
                held += 1;
            } else {
                self.send(message).await;
            }
        }
    }

    /// Three tries, then `notify.failed`, which is never itself sent.
    async fn send(&mut self, message: Message) -> bool {
        self.sent.note(Instant::now());
        let mut pauses = BACKOFF.into_iter();
        loop {
            let attempt = send::deliver(&self.channel, &message, &self.server, &self.authorities);
            let why = match timeout(ATTEMPT, attempt).await {
                Ok(Ok(())) => return true,
                Ok(Err(why)) => why,
                Err(_) => "took too long".into(),
            };
            tracing::warn!("channel {}: {why}", self.channel.name);
            match pauses.next() {
                Some(pause) => sleep(pause).await,
                None => break,
            }
        }
        (self.publish)("notify.failed", &self.channel.name);
        false
    }
}

/// When the last hour's messages went out.
#[derive(Default)]
struct Sent(VecDeque<Instant>);

impl Sent {
    fn note(&mut self, now: Instant) {
        self.0.push_back(now);
        if self.0.len() > PER_HOUR {
            self.0.pop_front();
        }
    }

    /// When the next may go: `now` or later.
    fn free_at(&self, now: Instant) -> Instant {
        match self.0.front() {
            Some(oldest) if self.0.len() >= PER_HOUR => now.max(*oldest + Duration::from_secs(3600)),
            _ => now,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, path::Path, sync::Mutex};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;

    #[test]
    fn the_thirty_first_message_of_an_hour_waits() {
        let mut sent = Sent::default();
        let start = Instant::now();
        for _ in 0..PER_HOUR - 1 {
            sent.note(start);
        }
        assert_eq!(sent.free_at(start), start);
        sent.note(start);
        assert_eq!(sent.free_at(start), start + Duration::from_secs(3600));
    }

    /// Answers every request with `status` and returns their bodies.
    async fn webhook(status: &'static str) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let (got, bodies) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                let body = loop {
                    let read = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if let Some((head, body)) = text.split_once("\r\n\r\n")
                        && body.ends_with('}')
                    {
                        assert!(head.starts_with("POST /hook HTTP/1.1"), "{head}");
                        break body.to_owned();
                    }
                };
                let _ = stream.write_all(format!("HTTP/1.1 {status}\r\nLocation: /elsewhere\r\n\r\n").as_bytes()).await;
                let _ = got.send(body).await;
            }
        });
        (url, bodies)
    }

    fn named(name: &str, url: &str, secrets: &[(&str, &str)]) -> Named {
        let secrets: BTreeMap<String, String> = secrets.iter().map(|&(k, v)| (k.into(), v.into())).collect();
        Named { name: name.into(), channel: Channel::Webhook { url: url.into(), token: None, test: 0 }, secrets }
    }

    fn notifier(folder: &Path) -> (Notifier, Arc<Mutex<Vec<String>>>) {
        let told = Arc::new(Mutex::new(Vec::new()));
        let publish = {
            let told = told.clone();
            Arc::new(move |kind: &str, about: &str| told.lock().unwrap().push(format!("{kind} {about}"))) as Publish
        };
        (Notifier::new(folder.into(), AUTHORITIES.into(), publish), told)
    }

    async fn next(bodies: &mut mpsc::Receiver<String>) -> serde_json::Value {
        let body = timeout(Duration::from_secs(10), bodies.recv()).await.expect("a message").unwrap();
        serde_json::from_str(&body).unwrap()
    }

    #[tokio::test]
    async fn a_failing_channel_holds_up_no_other_and_a_new_entry_is_tested_once() {
        let dir = tempfile::tempdir().unwrap();
        let (good, mut got) = webhook("200 OK").await;
        // A redirect is not followed: it is a failure.
        let (moved, mut tries) = webhook("302 Found").await;
        // Listens and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let silent = format!("http://{}/", silent.local_addr().unwrap());
        let secret = "secret://node/notify/good";
        let channels = || {
            vec![named("moved", &moved, &[]), named("silent", &silent, &[]), named("good", secret, &[(secret, &good)])]
        };
        let (mut first, told) = notifier(dir.path());
        first.event("check.failed", "checks", "shop");
        first.event("service.stopped", "discovery", "nginx");
        first.configure(Config { server: "web1".into(), channels: channels() });
        assert_eq!(next(&mut got).await["kind"], "notify.test");
        assert_eq!(next(&mut got).await["about"], "shop", "the early event, and no other");
        assert_eq!(next(&mut tries).await["kind"], "notify.test");
        assert_eq!(*told.lock().unwrap(), ["notify.sent good"]);
        drop(first);

        let (mut again, _) = notifier(dir.path());
        again.configure(Config { server: "web1".into(), channels: channels() });
        again.event("module.stopped", "metrics", "went silent");
        assert_eq!(next(&mut got).await["kind"], "module.stopped", "no second test");
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let kept = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!kept.contains("127.0.0.1"), "a secret value was written down");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn after_three_tries_the_channel_is_said_to_have_failed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut notifier, told) = notifier(dir.path());
        let missing = named("unset", "secret://node/notify/unset", &[]);
        notifier.configure(Config { server: "web1".into(), channels: vec![missing] });
        sleep(Duration::from_secs(60)).await;
        assert_eq!(*told.lock().unwrap(), ["notify.failed unset"]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0, "still to be tested");
    }
}
