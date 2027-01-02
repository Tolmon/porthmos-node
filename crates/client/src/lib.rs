//! Talking to a Porthmos Node. One connection carries our `hello`, at most one question, and the Node's `hello` and
//! answer. The way there is a [`Transport`]: the Node's socket on this machine ([`Socket`]), or `porthmos-node
//! bridge` run by any [`Exec`], such as one over SSH. Everything that comes back is untrusted.

#[cfg(unix)]
mod socket;

use std::time::Duration;

use async_trait::async_trait;
use porthmos_api::{API_VERSIONS, Hello, MAX_MESSAGE_BYTES, Message, decode, encode, negotiate};
use porthmos_exec::{Command, CommandOutput, Exec, ExecError};
use porthmos_ops::Subject;
use tokio::time::timeout;

#[cfg(unix)]
pub use socket::{SOCKET, Socket};

const TIMEOUT: Duration = Duration::from_secs(20);
/// What a shell exits with when it finds no such program.
const NOT_FOUND: u32 = 127;
/// `EACCES`, as it is printed in any language: the account is not in the `porthmos` group.
const DENIED: &[u8] = b"(os error 13)";

/// One connection to a Node: sends `input`, closes its side and returns what came back, as `porthmos-node bridge`
/// does: status 127 when there is no Node program, the system's error text on stderr when it cannot be reached.
#[async_trait]
pub trait Transport: Send + Sync {
    async fn exchange(&self, input: &[u8]) -> Result<CommandOutput, ExecError>;
}

#[async_trait]
impl<T: Exec + ?Sized> Transport for T {
    async fn exchange(&self, input: &[u8]) -> Result<CommandOutput, ExecError> {
        self.run_with_input(&bridge(), input).await
    }
}

/// The command that reaches the Node's socket from a shell on its server.
pub fn bridge() -> Command {
    Command::new("porthmos-node").arg("bridge")
}

/// Why there is no Node to talk to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unusable {
    /// It speaks no wire version this client does. `version` is the Node's own text.
    TooOld {
        version: String,
    },
    TooNew {
        version: String,
    },
    /// No `porthmos-node` on the server.
    Absent,
    /// The account may not open the Node's socket.
    Denied,
    /// The Node answered with a refusal; only its code.
    Refused(String),
    /// Something is there and no Node answered through it.
    Silent,
    /// The connection did not open or did not end in time.
    Unreachable,
}

/// Why a question has no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Node(Unusable),
    /// The Node does not advertise the capability: it needs an update.
    NotOffered,
    /// The Node refused the question; only its code.
    Refused(String),
    /// Nothing that can be read came back.
    NoAnswer,
}

/// What came back on one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply(pub CommandOutput);

impl Reply {
    fn split(&self) -> impl Iterator<Item = &[u8]> {
        self.0.stdout.split(|byte| *byte == b'\n')
    }

    /// The Node's `hello`, when it is one this client can talk to.
    pub fn hello(&self) -> Result<Hello, Unusable> {
        let first = self.split().next().unwrap_or_default();
        let message = (first.len() <= MAX_MESSAGE_BYTES).then(|| decode(first).ok()).flatten();
        match message {
            Some(Message::Hello(theirs)) => match negotiate(&API_VERSIONS, &theirs) {
                Ok(_) => Ok(theirs),
                Err(error) if &*error.code == "api.peer_too_old" => {
                    Err(Unusable::TooOld { version: theirs.product_version })
                }
                Err(_) => Err(Unusable::TooNew { version: theirs.product_version }),
            },
            Some(Message::Refused { code, .. }) => Err(Unusable::Refused(code)),
            _ if self.0.status == Some(NOT_FOUND) => Err(Unusable::Absent),
            _ if self.0.stderr.windows(DENIED.len()).any(|bytes| bytes == DENIED) => Err(Unusable::Denied),
            _ => Err(Unusable::Silent),
        }
    }

    /// The line after the `hello`: `None` when there is none or it is longer than a message may be.
    pub fn answer(&self) -> Option<&[u8]> {
        self.split().nth(1).filter(|line| line.len() <= MAX_MESSAGE_BYTES)
    }

    /// Every line after the `hello`, for an answer in several messages; `None` when one is too long.
    pub fn answers(&self) -> Option<Vec<&[u8]>> {
        let lines = self.split().skip(1).filter(|line| !line.is_empty());
        lines.map(|line| (line.len() <= MAX_MESSAGE_BYTES).then_some(line)).collect()
    }
}

/// What one page says of the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Page<C> {
    /// Ask again from this cursor.
    More(C),
    Last,
    /// There is more, and asking again would not get it.
    Cut,
}

pub struct Client<'a, T: Transport + ?Sized> {
    transport: &'a T,
    /// Our `hello`'s `product_version`, such as `porthmos 1.2.0`.
    product: &'a str,
}

impl<'a, T: Transport + ?Sized> Client<'a, T> {
    pub fn new(transport: &'a T, product: &'a str) -> Self {
        Self { transport, product }
    }

    /// Only the `hello`s.
    pub async fn hello(&self) -> Result<Hello, Unusable> {
        // A product version `hello` cannot carry: nothing is sent.
        let input = self.input(None).ok_or(Unusable::Silent)?;
        self.send(&input).await.ok_or(Unusable::Unreachable)?.hello()
    }

    /// Our `hello` and `question`, one encoded message. `None` when the connection did not open or did not end in
    /// time. Nothing of the reply is checked.
    pub async fn exchange(&self, question: &[u8]) -> Option<Reply> {
        let input = self.input(Some(question))?;
        self.send(&input).await
    }

    /// The line that answers `question`. With a `capability`, the Node's `hello` must be usable and advertise it.
    pub async fn ask(&self, capability: Option<&str>, question: &[u8]) -> Result<Vec<u8>, Failure> {
        let reply = self.exchange(question).await.ok_or(Failure::Node(Unusable::Unreachable))?;
        if let Some(capability) = capability {
            let hello = reply.hello().map_err(Failure::Node)?;
            if !hello.capabilities.iter().any(|one| one == capability) {
                return Err(Failure::NotOffered);
            }
        }
        let answer = reply.answer().ok_or(Failure::NoAnswer)?;
        if let Ok(Message::Refused { code, .. }) = decode(answer) {
            return Err(Failure::Refused(code));
        }
        Ok(answer.to_vec())
    }

    /// A long answer, a page per connection and at most `max` of them. `question` encodes the one that follows a
    /// cursor (none for the first) and `read` takes each answer; either gives `None` for [`Failure::NoAnswer`].
    /// `false` when something was left unread.
    pub async fn pages<C>(
        &self, capability: Option<&str>, max: usize, mut question: impl FnMut(Option<C>) -> Option<Vec<u8>> + Send,
        mut read: impl FnMut(&[u8]) -> Option<Page<C>> + Send,
    ) -> Result<bool, Failure>
    where
        C: Send,
    {
        let mut cursor = None;
        for _ in 0..max {
            let question = question(cursor).ok_or(Failure::NoAnswer)?;
            let line = self.ask(capability, &question).await?;
            match read(&line).ok_or(Failure::NoAnswer)? {
                Page::More(next) => cursor = Some(next),
                Page::Last => return Ok(true),
                Page::Cut => break,
            }
        }
        Ok(false)
    }

    fn input(&self, question: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut input = encode(&Message::Hello(Hello::new(self.product))).ok()?;
        input.push(b'\n');
        if let Some(question) = question {
            input.extend_from_slice(question);
            input.push(b'\n');
        }
        Some(input)
    }

    async fn send(&self, input: &[u8]) -> Option<Reply> {
        timeout(TIMEOUT, self.transport.exchange(input)).await.ok()?.ok().map(Reply)
    }
}

/// Who a question over `exec` claims to be: the Node only answers for the account it sees on its socket.
/// `Err` is [`Failure::Node`] when the command did not run, [`Failure::NoAnswer`] when it printed no name.
pub async fn account<T: Exec + ?Sized>(exec: &T) -> Result<Subject, Failure> {
    let command = Command::new("id").arg("-un");
    let output = timeout(TIMEOUT, exec.run(&command)).await.ok().and_then(Result::ok);
    let output = output.ok_or(Failure::Node(Unusable::Unreachable))?;
    let account = String::from_utf8(output.stdout).map_err(|_| Failure::NoAnswer)?;
    Ok(Subject::user(account.trim_end_matches('\n')))
}

#[cfg(test)]
mod tests;
