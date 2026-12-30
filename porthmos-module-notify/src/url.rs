//! The little of a URL that a POST needs. Nothing that could add a line or a header to a request gets through.

pub(crate) struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// As written, for the `Host` header.
    pub authority: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Self, &'static str> {
        const BAD: &str = "a url is https://host[:port]/path, or http:// to loopback";
        if url.len() > 2048 || !url.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'#') {
            return Err(BAD);
        }
        let (tls, rest) = match url.split_once("://") {
            Some(("https", rest)) => (true, rest),
            Some(("http", rest)) => (false, rest),
            _ => return Err(BAD),
        };
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        // A user name in a URL would be sent to nobody and logged by many.
        if authority.contains('@') {
            return Err(BAD);
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(v6) => {
                let (host, after) = v6.split_once(']').ok_or(BAD)?;
                (host, if after.is_empty() { None } else { Some(after.strip_prefix(':').ok_or(BAD)?) })
            }
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        let port = match port {
            Some(port) => port.parse().map_err(|_| BAD)?,
            None if tls => 443,
            None => 80,
        };
        if host.is_empty() || port == 0 {
            return Err(BAD);
        }
        let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !tls && !loopback {
            return Err("plain http only to loopback");
        }
        let path = if path.starts_with('/') { path.into() } else { format!("/{path}") };
        Ok(Self { tls, host: host.into(), port, path, authority: authority.into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let url = Url::parse("https://[2001:db8::1]:8443?x=1").unwrap();
        assert_eq!((url.host.as_str(), url.port, url.path.as_str()), ("2001:db8::1", 8443, "/?x=1"));
        for bad in ["ftp://x/", "https://", "https://a@b/", "https://a b/", "https://x/\r\nHost: y", "https://x:0/"] {
            assert!(Url::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Url::parse("http://localhost/").is_ok() && Url::parse("http://10.0.0.1/").is_err());
    }
}
