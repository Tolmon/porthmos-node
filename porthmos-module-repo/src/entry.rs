//! What a `repo` entry of the control plane holds, and what the Node passes this module.

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// The only secrets an entry may name: what it names is used wherever it says, so no other may be.
pub const SECRETS: &str = "secret://node/repo/";
/// The most repositories on one server.
pub const MAX_REPOS: usize = 8;

/// One `repo` entry, under its project's name.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Repo {
    /// `ssh://user@host[:port]/path`
    pub url: String,
    pub branch: String,
    /// The server's public host key, as `ssh-ed25519 AAAA...`. No other is accepted.
    pub host_key: String,
    /// The secret holding the private deploy key.
    pub key: String,
    /// Raise it to fetch again.
    #[serde(default)]
    pub check: u64,
}

impl Repo {
    /// What is wrong with it, without repeating any of it. Nothing it lets through can be read as an option by
    /// `git` or `ssh`, or means anything to a shell.
    pub fn validate(&self) -> Result<(), &'static str> {
        let only = |text: &str, extra: &[u8]| {
            !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
        };
        let plain = |text: &str, extra: &[u8]| only(text, extra) && !text.starts_with('-');
        let url = || {
            let (user, rest) = self.url.strip_prefix("ssh://")?.split_once('@')?;
            let (server, path) = rest.split_once('/')?;
            let (host, port) = server.split_once(':').map_or((server, None), |(host, port)| (host, Some(port)));
            let port_ok = port.is_none_or(|port| only(port, b"") && port.parse::<u16>().is_ok_and(|port| port > 0));
            (plain(user, b"._-") && plain(host, b".-") && port_ok && only(path, b"._-/~")).then_some(())
        };
        if self.url.len() > 1024 || url().is_none() {
            return Err("url is ssh://user@host[:port]/path, without spaces or unusual characters");
        }
        if self.branch.len() > 200 || !plain(&self.branch, b"._-/") || self.branch.contains("..") {
            return Err("branch is a plain branch name");
        }
        let kinds = ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa"];
        let host_key = self.host_key.split_once(' ');
        if self.host_key.len() > 2048 || !host_key.is_some_and(|(kind, key)| kinds.contains(&kind) && only(key, b"+/="))
        {
            return Err("host_key is the server's public key: its type and its base64, nothing else");
        }
        // The store's own rule for a name: one it refuses would keep every repository's key from the module.
        if !self.key.strip_prefix(SECRETS).is_some_and(secret_name) {
            return Err("key is named secret://node/repo/<name>");
        }
        Ok(())
    }
}

/// A project's name as the manifest writes it. `node` is the Node's own.
pub fn project_name(name: &str) -> bool {
    secret_name(name) && name != "node"
}

/// A name in a `secret://` reference: a-z, 0-9 and -, at most 63.
fn secret_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    !name.is_empty() && name.len() <= 63 && name.bytes().all(plain)
}

/// What the Node tells the module. No `Debug`: it holds keys.
#[derive(Serialize, Deserialize)]
pub struct Config {
    pub repos: Vec<Named>,
}

#[derive(Serialize, Deserialize)]
pub struct Named {
    /// The project.
    pub name: String,
    pub repo: Repo,
    /// Of the key's value; 0 when it is not set.
    pub version: i64,
    pub key: Option<String>,
}

impl Drop for Named {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}
