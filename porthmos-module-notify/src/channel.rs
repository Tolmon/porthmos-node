//! What a `channel` entry of the control plane holds, and what the Node passes this module.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use porthmos_net::{Url, host_port};

/// The only secrets a channel may name: what it names is sent wherever it says, so no other may be.
pub const SECRETS: &str = "secret://node/notify/";
/// The most channels on one server.
pub const MAX_CHANNELS: usize = 16;

/// One `channel` entry. Changing it, `test` included, sends a test message.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Channel {
    Ntfy {
        /// The topic's address, or the secret that holds it.
        url: String,
        /// The secret holding an access token.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
        #[serde(default)]
        test: u64,
    },
    Webhook {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        token: Option<String>,
        #[serde(default)]
        test: u64,
    },
    Discord {
        /// The secret holding the incoming webhook's address: whoever has it can post.
        url: String,
        #[serde(default)]
        test: u64,
    },
    Slack {
        /// As for Discord.
        url: String,
        #[serde(default)]
        test: u64,
    },
    Telegram {
        /// The secret holding the bot's token.
        token: String,
        /// A chat's number, or `@name` of a public one.
        chat_id: String,
        /// The Bot API server, if not Telegram's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api: Option<String>,
        #[serde(default)]
        test: u64,
    },
    Email {
        /// `host:port` of the submission server. Port 465 is TLS from the start, any other uses STARTTLS.
        server: String,
        from: String,
        to: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user: Option<String>,
        /// The secret holding the password of `user`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(default)]
        test: u64,
    },
}

impl Channel {
    /// The secrets it names.
    pub fn secrets(&self) -> impl Iterator<Item = &str> {
        let named = match self {
            Self::Ntfy { url, token, .. } | Self::Webhook { url, token, .. } => {
                [url.starts_with("secret://").then_some(url.as_str()), token.as_deref()]
            }
            // Named as they are: one that is not a secret is refused by `check`.
            Self::Discord { url, .. } | Self::Slack { url, .. } => [Some(url.as_str()), None],
            Self::Telegram { token, .. } => [Some(token.as_str()), None],
            Self::Email { password, .. } => [password.as_deref(), None],
        };
        named.into_iter().flatten()
    }

    /// What is wrong with it, without repeating any of it.
    pub fn check(&self) -> Result<(), &'static str> {
        let name = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
        let ours = |reference: &str| {
            reference.strip_prefix(SECRETS).is_some_and(|rest| !rest.is_empty() && rest.bytes().all(name))
        };
        if !self.secrets().all(ours) {
            return Err(
                "a channel's secrets are named secret://node/notify/<name>; tokens, passwords and Discord and Slack urls are only secrets",
            );
        }
        match self {
            Self::Ntfy { url, token, .. } | Self::Webhook { url, token, .. } => {
                if !url.starts_with("secret://") {
                    self::url(url)?;
                } else if token.is_some() {
                    // Who can set the url's secret would choose where the token is sent.
                    return Err("a channel with a token has a plain url, not a secret one");
                }
            }
            Self::Discord { .. } | Self::Slack { .. } => {}
            Self::Telegram { chat_id, api, .. } => {
                let (digits, name) = match chat_id.strip_prefix('@') {
                    Some(name) => ("", name),
                    None => (chat_id.strip_prefix('-').unwrap_or(chat_id), ""),
                };
                let number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
                if !number && (name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
                    return Err("chat_id is a chat's number or @name");
                }
                if let Some(api) = api {
                    self::url(api)?;
                }
            }
            Self::Email { server, from, to, user, password, .. } => {
                host_port(server).ok_or("server is host:port")?;
                if !address(from) || !address(to) {
                    return Err("from and to are plain addresses, such as porthmos@example.com");
                }
                if user.is_some() != password.is_some() {
                    return Err("user and password come together");
                }
            }
        }
        Ok(())
    }
}

/// A channel's address: `https`, or `http` to loopback, as the message and its token go to it.
pub(crate) fn url(url: &str) -> Result<Url, &'static str> {
    let url = Url::parse(url)?;
    if !url.tls && !url.loopback() {
        return Err("plain http only to loopback");
    }
    Ok(url)
}

/// Nothing that could end a line of SMTP or add a second address.
fn address(address: &str) -> bool {
    address.len() <= 254
        && address.contains('@')
        && address.bytes().all(|b| b.is_ascii_graphic() && !b"<>,;\"".contains(&b))
}

/// What the Node tells the module: its channels and the values of the secrets they name. No `Debug`: it holds
/// secrets.
#[derive(Serialize, Deserialize)]
pub struct Config {
    /// The server's host name, to say in a message.
    pub server: String,
    pub channels: Vec<Named>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub name: String,
    pub channel: Channel,
    /// By reference; one that is not stored is left out.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
}

impl Named {
    /// `field` itself, or the value of the secret it names.
    pub(crate) fn value<'a>(&'a self, field: &'a str) -> Option<&'a str> {
        if field.starts_with("secret://") { self.secrets.get(field).map(String::as_str) } else { Some(field) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(body: &str) -> Result<(), &'static str> {
        serde_json::from_str::<Channel>(body).map_err(|_| "shape")?.check()
    }

    #[test]
    fn a_channel_names_only_its_own_secrets_and_sends_nothing_in_the_clear() {
        for good in [
            r#"{"type":"ntfy","url":"https://ntfy.sh/topic","token":"secret://node/notify/t","test":2}"#,
            r#"{"type":"webhook","url":"secret://node/notify/hook"}"#,
            r#"{"type":"webhook","url":"http://127.0.0.1:8080/x"}"#,
            r#"{"type":"email","server":"mail.example:587","from":"a@x.example","to":"b@x.example","user":"a","password":"secret://node/notify/p"}"#,
            r#"{"type":"discord","url":"secret://node/notify/d"}"#,
            r#"{"type":"slack","url":"secret://node/notify/s","test":1}"#,
            r#"{"type":"telegram","token":"secret://node/notify/bot","chat_id":"-1001234"}"#,
            r#"{"type":"telegram","token":"secret://node/notify/bot","chat_id":"@my_channel","api":"http://127.0.0.1:8081"}"#,
        ] {
            assert_eq!(checked(good), Ok(()), "{good}");
        }
        for bad in [
            r#"{"type":"webhook","url":"secret://shop/production/db"}"#,
            r#"{"type":"webhook","url":"secret://node/notify/a/b"}"#,
            r#"{"type":"webhook","url":"http://example.com/"}"#,
            r#"{"type":"webhook","url":"https://example.com/","token":"abc"}"#,
            r#"{"type":"webhook","url":"secret://node/notify/hook","token":"secret://node/notify/t"}"#,
            r#"{"type":"ntfy","url":"secret://node/notify/topic","token":"secret://node/notify/t"}"#,
            r#"{"type":"webhook","url":"https://example.com/","extra":1}"#,
            r#"{"type":"email","server":"mail.example","from":"a@x.example","to":"b@x.example"}"#,
            r#"{"type":"email","server":"mail.example:587","from":"a@x.example\r\nRCPT","to":"b@x.example"}"#,
            r#"{"type":"email","server":"mail.example:587","from":"a@x.example","to":"b@x.example","password":"secret://node/notify/p"}"#,
            r#"{"type":"discord","url":"https://discord.com/api/webhooks/1/x"}"#,
            r#"{"type":"slack","url":"https://hooks.slack.com/services/T/B/x"}"#,
            r#"{"type":"slack","url":"secret://shop/production/db"}"#,
            r#"{"type":"telegram","token":"123:abc","chat_id":"1"}"#,
            r#"{"type":"telegram","token":"secret://node/notify/bot","chat_id":"-"}"#,
            r#"{"type":"telegram","token":"secret://node/notify/bot","chat_id":"@a b"}"#,
            r#"{"type":"telegram","token":"secret://node/notify/bot","chat_id":"1","api":"http://example.com"}"#,
        ] {
            assert!(checked(bad).is_err(), "{bad}");
        }
    }
}
