//! What a `repo` entry of the control plane holds, and what the Node passes this module.

use std::{collections::BTreeMap, num::NonZeroU16};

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
    /// With `host`: poll the branch and report this environment's routes for that host. Set on the server, so
    /// the repository cannot choose what a server applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Which of the manifest's hosts this server is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Seconds between two polls.
    #[serde(default = "every")]
    pub every: u64,
}

fn every() -> u64 {
    60
}

/// A blueprint the manifest names for this host, as it names it: `builtin:<name>` or a file of the repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Blueprint {
    pub source: String,
    pub version: u32,
}

/// What one poll found, as the module hands it to the Node, which checks it again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Polled {
    pub project: String,
    /// The entry's, so that what was read under an older entry is not taken for this one's.
    pub url: String,
    pub branch: String,
    pub environment: String,
    pub host: String,
    /// The commit `routes` or `error` is about.
    pub commit: Option<String>,
    /// This host's routes, by public host name; `None` when the commit cannot be used.
    pub routes: Option<BTreeMap<String, Route>>,
    /// Every app for this host, by name; `None` for one that needs something this version cannot deploy, which
    /// is neither started nor, if it runs already, taken away.
    #[serde(default)]
    pub apps: BTreeMap<String, Option<App>>,
    /// The blueprints for this host, by their name in the manifest.
    #[serde(default)]
    pub blueprints: BTreeMap<String, Blueprint>,
    /// What for this host this version does not apply.
    pub not_applied: Vec<String>,
    pub error: Option<String>,
}

/// An app as it is deployed: all that may be said of a container. The Node passes it to `porthmos-deploy` as
/// it is, so a field added here is one the root service takes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    /// Empty for one that is built.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<Build>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<Port>,
    /// Plain text, or a `secret://` reference; never a secret's value.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

/// A Dockerfile in a public repository at one commit, as `porthmos-build` is asked for it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Build {
    /// `https://host/path.git`
    pub git: String,
    pub commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Port {
    /// On the server's loopback address.
    pub host: NonZeroU16,
    /// The one the app listens on.
    pub container: NonZeroU16,
}

/// A route as a desired body holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub app: String,
    pub port: NonZeroU16,
    #[serde(default, skip_serializing_if = "Tls::is_auto")]
    pub tls: Tls,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    #[default]
    Auto,
    Off,
}

impl Tls {
    fn is_auto(&self) -> bool {
        *self == Self::Auto
    }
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
        match (&self.environment, &self.host) {
            (None, None) => {}
            (Some(environment), Some(host)) if secret_name(environment) && secret_name(host) => {}
            _ => return Err("environment and host are names from the manifest, given together"),
        }
        if !(5..=86_400).contains(&self.every) {
            return Err("every is 5 to 86400 seconds");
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
