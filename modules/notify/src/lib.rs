//! Sends the server's notifications to the channels its owner configured: ntfy, email, webhooks, Discord, Slack and
//! Telegram.
//!
//! The Node passes it the channel entries and the values of the secrets they name (`Config`), and the other
//! modules' events. It connects only to what a channel names. The values stay in memory: none goes into its
//! folder, a log line or an event.
//!
//! Each channel has a task and a bounded queue of its own, so one that fails or hangs holds up no other.
//! A `check.*` or `owner.*` message is also kept in the module's folder until it is delivered or a day old. The rest is best
//! effort: it is lost when the module stops.

mod channel;
mod send;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    hash::{DefaultHasher, Hash, Hasher},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::Notify,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

pub use channel::{Channel, Config, MAX_CHANNELS, Named, SECRETS};
pub use porthmos_net::AUTHORITIES;

/// The most messages of one channel in any hour; what is over is counted and told in one later.
const PER_HOUR: usize = 30;
/// The most messages waiting for one channel, of those kept and of the rest each, and events waiting for the first
/// `Config`.
const QUEUE: usize = 32;
/// Before the second and third try.
const BACKOFF: [Duration; 2] = [Duration::from_secs(5), Duration::from_secs(30)];
const ATTEMPT: Duration = Duration::from_secs(20);
/// The pause before a kept message is tried again.
const AGAIN: Duration = Duration::from_secs(300);
/// Older than this it is no news.
const KEPT_FOR: TimeDelta = TimeDelta::days(1);

/// Before the kind of a check's message, in the event that says it has been queued.
pub const KEPT: &str = "notify.kept.";

/// How the module announces `notify.sent` and `notify.failed`, with the channel's name.
pub type Publish = Arc<dyn Fn(&str, &str) + Send + Sync>;

#[derive(Clone, Serialize, Deserialize)]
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

    /// Whether it must outlive the module.
    fn kept(&self) -> bool {
        self.kind.starts_with("check.") || self.kind.starts_with("owner.")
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

/// What waits for one channel, oldest first; of it, what must be kept is written to `file` at every change.
struct Outbox {
    file: PathBuf,
    waiting: Mutex<VecDeque<Message>>,
    added: Notify,
}

impl Outbox {
    fn open(file: PathBuf) -> Self {
        // Names and codes only: nothing secret is in a message.
        let kept = std::fs::read(&file).ok().and_then(|kept| serde_json::from_slice(&kept).ok());
        Self { file, waiting: Mutex::new(kept.unwrap_or_default()), added: Notify::new() }
    }

    fn waiting(&self) -> MutexGuard<'_, VecDeque<Message>> {
        self.waiting.lock().expect("no holder of the lock panics")
    }

    /// `false` when there is no room for it.
    fn add(&self, message: Message) -> bool {
        let mut waiting = self.waiting();
        // Room of its own for what is kept, so that the rest cannot crowd it out.
        if waiting.iter().filter(|other| other.kept() == message.kept()).count() >= QUEUE {
            return false;
        }
        let kept = message.kept();
        waiting.push_back(message);
        if kept {
            self.save(&waiting);
        }
        self.added.notify_one();
        true
    }

    /// Whether the last that waits of this check news is `message` itself, sent again.
    fn holds(&self, message: &Message) -> bool {
        let waiting = self.waiting();
        let last = waiting.iter().rev().find(|other| other.kind.starts_with("check.") && other.about == message.about);
        last.is_some_and(|last| last.kind == message.kind)
    }

    /// The oldest, which stays until `done`: only the channel's own task takes from here.
    async fn first(&self) -> Message {
        loop {
            if let Some(message) = self.waiting().front() {
                return message.clone();
            }
            self.added.notified().await;
        }
    }

    fn done(&self) {
        let mut waiting = self.waiting();
        if waiting.pop_front().is_some_and(|message| message.kept()) {
            self.save(&waiting);
        }
    }

    fn save(&self, waiting: &VecDeque<Message>) {
        let kept: Vec<&Message> = waiting.iter().filter(|message| message.kept()).collect();
        let new = self.file.with_extension("new");
        let written = serde_json::to_vec(&kept)
            .map_err(std::io::Error::from)
            .and_then(|bytes| std::fs::write(&new, bytes))
            .and_then(|()| std::fs::rename(&new, &self.file));
        if let Err(error) = written {
            tracing::warn!("cannot keep what is not yet sent: {}", error.kind());
        }
    }
}

struct Running {
    channel: Named,
    queue: Arc<Outbox>,
    task: JoinHandle<()>,
    /// The check news, as kind and about, that it has taken and another channel has not.
    took: HashSet<(String, String)>,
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
        // What waited for a channel that is no more goes to nobody.
        for name in old.keys() {
            let _ = std::fs::remove_file(self.file("unsent", name));
        }
        for message in self.early.take().unwrap_or_default() {
            self.queue(message);
        }
    }

    /// Passes on an event that is worth telling.
    pub fn event(&mut self, kind: &str, source: &str, about: &str) {
        // Any module can announce any kind; these are only believed from the module whose news they are.
        let told = match kind {
            "module.stopped" => true,
            "certificate.failed" => source == "logs",
            _ if ["reconcile.", "deploy.", "owner."].iter().any(|own| kind.starts_with(own)) => source == "node",
            _ => kind.starts_with("check.") && source == "checks",
        };
        if !told {
            return;
        }
        let message = Message::new(kind, source, about);
        match &mut self.early {
            Some(early) if early.len() < QUEUE => early.push(message),
            Some(_) => {}
            None => self.queue(message),
        }
    }

    fn queue(&mut self, message: Message) {
        let check = message.kind.starts_with("check.");
        let news = (message.kind.clone(), message.about.clone());
        let mut all = true;
        for running in self.channels.values_mut() {
            if check {
                // Newer news of the group: what was taken before it may come again.
                running.took.retain(|(kind, about)| *about != news.1 || *kind == news.0);
                if running.took.contains(&news) || running.queue.holds(&message) {
                    continue;
                }
            }
            if !running.queue.add(message.clone()) {
                tracing::warn!("channel {}: too many waiting, one is dropped", running.channel.name);
                all = false;
            } else if check {
                running.took.insert(news.clone());
            }
        }
        // Tells the checks module that it need not send this again. Until every channel has it, it will.
        if all && check {
            for running in self.channels.values_mut() {
                running.took.remove(&news);
            }
            (self.publish)(&format!("{KEPT}{}", message.kind), &message.about);
        }
    }

    /// A file of the module's folder about the channel `name`.
    fn file(&self, what: &str, name: &str) -> PathBuf {
        self.folder.join(format!("{what}-{}", digest(name.as_bytes())))
    }

    fn start(&self, channel: Named) -> Running {
        let queue = Arc::new(Outbox::open(self.file("unsent", &channel.name)));
        // Of the entry alone: a new secret value needs no test, and none is written down.
        let entry = digest(&serde_json::to_vec(&channel.channel).unwrap_or_default());
        let marker = self.file("tested", &channel.name);
        let test = std::fs::read_to_string(&marker).ok().as_deref() != Some(&entry);
        let worker = Worker {
            channel: channel.clone(),
            server: self.server.clone(),
            authorities: self.authorities.clone(),
            publish: self.publish.clone(),
            sent: Sent::default(),
        };
        let task = tokio::spawn(worker.run(queue.clone(), test.then_some((marker, entry))));
        Running { channel, queue, task, took: HashSet::new() }
    }
}

fn digest(of: &[u8]) -> String {
    let mut hash = DefaultHasher::new();
    of.hash(&mut hash);
    format!("{:016x}", hash.finish())
}

struct Worker {
    channel: Named,
    server: String,
    authorities: PathBuf,
    publish: Publish,
    sent: Sent,
}

impl Worker {
    async fn run(mut self, waiting: Arc<Outbox>, test: Option<(PathBuf, String)>) {
        if let Some((marker, entry)) = test {
            let delivered = self.send(Message::new("notify.test", "notify", &self.channel.name)).await;
            if delivered {
                (self.publish)("notify.sent", &self.channel.name);
            } else {
                (self.publish)("notify.failed", &self.channel.name);
            }
            // With a secret still to be set the test has not been tried: it is once it is.
            if self.channel.channel.secrets().all(|secret| self.channel.secrets.contains_key(secret))
                && let Err(error) = std::fs::write(marker, entry)
            {
                tracing::warn!("cannot note a test: {}", error.kind());
            }
        }
        let mut held = 0_u64;
        // Whether the oldest has been said to have failed, so that it is said once.
        let mut said = false;
        loop {
            let free = self.sent.free_at(Instant::now());
            let message = tokio::select! {
                message = waiting.first() => message,
                () = sleep(free.saturating_duration_since(Instant::now())), if held > 0 => {
                    let summary = Message::new("notify.held", "notify", &format!("{held} more were not sent one by one"));
                    held = 0;
                    if !self.send(summary).await {
                        (self.publish)("notify.failed", &self.channel.name);
                    }
                    continue;
                }
            };
            if message.kept() && Utc::now() - message.at > KEPT_FOR {
                tracing::warn!("channel {}: a message a day old is dropped", self.channel.name);
            } else if message.kept() && free > Instant::now() {
                // It is not folded into the count: it stays first until the limit frees.
                sleep(free.saturating_duration_since(Instant::now())).await;
                continue;
            } else if !message.kept() && (held > 0 || free > Instant::now()) {
                held += 1;
            } else if !self.send(message.clone()).await {
                if !std::mem::replace(&mut said, true) {
                    (self.publish)("notify.failed", &self.channel.name);
                }
                // Those behind it wait too, so that a recovery never arrives before its failure.
                if message.kept() {
                    sleep(AGAIN).await;
                    continue;
                }
            }
            said = false;
            waiting.done();
        }
    }

    /// Three tries. `notify.failed`, which the caller announces, is never itself sent.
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
                None => return false,
            }
        }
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
        sync::mpsc,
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

    /// Answers every request with `status` and returns them.
    async fn webhook(status: &'static str) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let (got, requests) = mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut chunk = [0; 1024];
                let whole = loop {
                    let read = stream.read(&mut chunk).await.unwrap();
                    request.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&request);
                    if text.contains("\r\n\r\n") && text.ends_with('}') {
                        break text.into_owned();
                    }
                };
                let _ = stream.write_all(format!("HTTP/1.1 {status}\r\nLocation: /elsewhere\r\n\r\n").as_bytes()).await;
                let _ = got.send(whole).await;
            }
        });
        (url, requests)
    }

    fn named(name: &str, url: &str, secrets: &[(&str, &str)]) -> Named {
        let secrets: BTreeMap<String, String> = secrets.iter().map(|&(k, v)| (k.into(), v.into())).collect();
        Named { name: name.into(), channel: Channel::Webhook { url: url.into(), token: None, test: 0 }, secrets }
    }

    async fn until_nothing_is_kept(file: &Path) {
        timeout(Duration::from_secs(10), async {
            while std::fs::read_to_string(file).unwrap() != "[]" {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("emptied");
    }

    fn notifier(folder: &Path) -> (Notifier, Arc<Mutex<Vec<String>>>) {
        let told = Arc::new(Mutex::new(Vec::new()));
        let publish = {
            let told = told.clone();
            Arc::new(move |kind: &str, about: &str| told.lock().unwrap().push(format!("{kind} {about}"))) as Publish
        };
        (Notifier::new(folder.into(), AUTHORITIES.into(), publish), told)
    }

    /// The next request's line and body.
    async fn request(requests: &mut mpsc::Receiver<String>) -> (String, serde_json::Value) {
        let request = timeout(Duration::from_secs(10), requests.recv()).await.expect("a message").unwrap();
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        (head.lines().next().unwrap().to_owned(), serde_json::from_str(body).unwrap())
    }

    async fn next(requests: &mut mpsc::Receiver<String>) -> serde_json::Value {
        request(requests).await.1
    }

    /// Each alone: its test message arrives in the form its service takes.
    #[tokio::test]
    async fn discord_slack_and_telegram_each_get_their_test() {
        let secret = "secret://node/notify/it";
        for kind in ["discord", "slack", "telegram"] {
            let dir = tempfile::tempdir().unwrap();
            let (url, mut got) = webhook("204 No Content").await;
            let base = url.trim_end_matches("/hook");
            let (entry, value) = match kind {
                "telegram" => (
                    serde_json::json!({"type": kind, "token": secret, "chat_id": "-100", "api": base}),
                    "123:Ab_c-d".to_owned(),
                ),
                _ => (serde_json::json!({"type": kind, "url": secret}), url.clone()),
            };
            let channel: Channel = serde_json::from_value(entry).unwrap();
            assert_eq!(channel.check(), Ok(()));
            let secrets = BTreeMap::from([(secret.to_owned(), value)]);
            let (mut notifier, told) = notifier(dir.path());
            notifier.configure(Config {
                server: "<!channel>&co".into(),
                channels: vec![Named { name: kind.into(), channel, secrets }],
            });
            let (line, body) = request(&mut got).await;
            let (path, text) = match kind {
                "discord" => ("/hook", &body["content"]),
                "slack" => ("/hook", &body["text"]),
                _ => ("/bot123:Ab_c-d/sendMessage", &body["text"]),
            };
            assert_eq!(line, format!("POST {path} HTTP/1.1"));
            let server = if kind == "slack" { "&lt;!channel&gt;&amp;co" } else { "<!channel>&co" };
            let start = format!("{server}: notify.test from notify: {kind} (");
            assert!(text.as_str().unwrap().starts_with(&start), "{body}");
            match kind {
                "discord" => assert_eq!(body["allowed_mentions"], serde_json::json!({"parse": []})),
                "telegram" => assert_eq!(body["chat_id"], "-100"),
                _ => {}
            }
            timeout(Duration::from_secs(10), async {
                while told.lock().unwrap().is_empty() {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("told");
            assert_eq!(*told.lock().unwrap(), [format!("notify.sent {kind}")]);
        }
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
        assert_eq!(*told.lock().unwrap(), ["notify.kept.check.failed shop", "notify.sent good"]);
        until_nothing_is_kept(&first.file("unsent", "good")).await;
        drop(first);

        let (mut again, _) = notifier(dir.path());
        again.configure(Config { server: "web1".into(), channels: channels() });
        again.event("module.stopped", "metrics", "went silent");
        assert_eq!(next(&mut got).await["kind"], "module.stopped", "no second test");
        again.event("certificate.failed", "logs", "a.com: refused");
        assert_eq!(next(&mut got).await["about"], "a.com: refused");
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let kept = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            assert!(!kept.contains("127.0.0.1"), "a secret value was written down");
        }
    }

    /// The channel is down when the check fails: the message is kept, and the next module sends it.
    #[tokio::test]
    async fn an_unsent_check_message_outlives_the_module_and_arrives_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let (good, mut got) = webhook("200 OK").await;
        let secret = "secret://node/notify/hook";
        let channel =
            |value: &[(&str, &str)]| Config { server: "web1".into(), channels: vec![named("hook", secret, value)] };
        let (mut first, _) = notifier(dir.path());
        first.configure(channel(&[]));
        first.event("check.failed", "checks", "shop");
        first.event("module.stopped", "metrics", "went silent");
        first.event("check.recovered", "checks", "shop");
        drop(first);

        let (mut again, _) = notifier(dir.path());
        again.configure(channel(&[(secret, &good)]));
        assert_eq!(next(&mut got).await["kind"], "notify.test");
        assert_eq!(next(&mut got).await["kind"], "check.failed");
        assert_eq!(next(&mut got).await["kind"], "check.recovered", "and nothing that need not be kept");
        // Delivered is delivered: the file empties.
        let file = again.file("unsent", "hook");
        until_nothing_is_kept(&file).await;
        again.configure(Config { server: "web1".into(), channels: Vec::new() });
        assert!(!file.exists(), "a removed channel leaves nothing");
    }

    #[tokio::test(start_paused = true)]
    async fn a_check_message_waits_out_the_limit_and_only_its_own_module_is_believed() {
        let dir = tempfile::tempdir().unwrap();
        let (mut notifier, told) = notifier(dir.path());
        notifier.event("check.failed", "repo", "forged");
        notifier.event("certificate.failed", "scrape", "forged");
        assert!(notifier.early.as_ref().unwrap().is_empty());

        let queue = Arc::new(Outbox::open(dir.path().join("unsent")));
        for _ in 0..=QUEUE {
            queue.add(Message::new("module.stopped", "metrics", ""));
        }
        assert!(queue.add(Message::new("check.failed", "checks", "shop")), "the rest leave it room");
        queue.waiting().retain(Message::kept);
        let mut sent = Sent::default();
        (0..PER_HOUR).for_each(|_| sent.note(Instant::now()));
        let worker = Worker {
            channel: named("unset", "secret://node/notify/unset", &[]),
            server: "web1".into(),
            authorities: AUTHORITIES.into(),
            publish: notifier.publish.clone(),
            sent,
        };
        tokio::spawn(worker.run(queue.clone(), None));
        sleep(Duration::from_secs(3500)).await;
        assert_eq!((queue.waiting().len(), told.lock().unwrap().len()), (1, 0), "neither sent nor counted");
        sleep(Duration::from_secs(200)).await;
        assert_eq!(*told.lock().unwrap(), ["notify.failed unset"], "tried once the limit freed");
    }

    #[tokio::test]
    async fn reconcile_news_is_only_believed_from_the_node() {
        let dir = tempfile::tempdir().unwrap();
        let (mut notifier, _) = notifier(dir.path());
        notifier.event("reconcile.pending", "repo", "forged");
        assert!(notifier.early.as_ref().unwrap().is_empty());
        notifier.event("reconcile.pending", "node", "shop 3f9a0c1d2e4b5a69");
        assert_eq!(notifier.early.as_ref().unwrap().len(), 1);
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

    /// One full channel leaves the news unacknowledged, and its being sent again adds nothing to the others.
    #[tokio::test]
    async fn check_news_is_acknowledged_only_once_every_channel_has_taken_it() {
        let dir = tempfile::tempdir().unwrap();
        let (mut notifier, told) = notifier(dir.path());
        let channel = |name: &str| named(name, "secret://node/notify/unset", &[]);
        // No worker runs: nothing here waits.
        notifier.configure(Config { server: "web1".into(), channels: vec![channel("full"), channel("free")] });
        let full = notifier.channels["full"].queue.clone();
        let free = notifier.channels["free"].queue.clone();
        for n in 0..QUEUE {
            assert!(full.add(Message::new("check.failed", "checks", &n.to_string())));
        }
        let waiting = |queue: &Outbox| -> Vec<String> {
            let waiting = queue.waiting();
            waiting.iter().filter(|message| message.about == "shop").map(|message| message.kind.clone()).collect()
        };
        notifier.event("check.failed", "checks", "shop");
        notifier.event("check.failed", "checks", "shop");
        assert!(told.lock().unwrap().is_empty(), "one channel never got it");
        assert_eq!(waiting(&free), ["check.failed"], "not twice");
        // Delivered by the one, and sent again by the checks module.
        free.done();
        notifier.event("check.failed", "checks", "shop");
        assert!(waiting(&free).is_empty(), "nor once more after it was delivered");
        full.done();
        notifier.event("check.failed", "checks", "shop");
        assert_eq!(*told.lock().unwrap(), ["notify.kept.check.failed shop"]);
        assert_eq!(waiting(&full), ["check.failed"]);
        assert!(waiting(&free).is_empty());
        // The next news of the group is news to both.
        full.done();
        notifier.event("check.recovered", "checks", "shop");
        assert_eq!(waiting(&free), ["check.recovered"]);
    }

    /// The checks module sends its news again until it hears this, so it is said only once the news is on disk.
    #[tokio::test]
    async fn check_news_is_acknowledged_once_it_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let (said, mut heard) = mpsc::unbounded_channel();
        let publish: Publish = Arc::new(move |kind: &str, about: &str| {
            let _ = said.send(format!("{kind} {about}"));
        });
        let mut notifier = Notifier::new(dir.path().into(), AUTHORITIES.into(), publish);
        notifier.event("check.failed", "checks", "shop");
        assert!(heard.try_recv().is_err(), "held in memory only, before the channels are known");
        notifier.configure(Config { server: "web1".into(), channels: Vec::new() });
        assert_eq!(heard.try_recv().unwrap(), "notify.kept.check.failed shop");
        notifier.event("check.recovered", "checks", "shop");
        assert_eq!(heard.try_recv().unwrap(), "notify.kept.check.recovered shop");
        notifier.event("owner.added", "node", "a");
        notifier.event("check.failed", "repo", "forged");
        assert!(heard.try_recv().is_err());
    }
}
