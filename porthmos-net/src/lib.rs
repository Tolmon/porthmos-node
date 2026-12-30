//! What a module with outbound access connects with. No error here repeats an address or what the other side
//! said, and link-local and multicast addresses are never reached.

use std::{io, net::IpAddr, path::Path, sync::Arc};

use tokio::net::{TcpStream, lookup_host};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

/// Where Debian and Ubuntu keep the authorities the server trusts.
pub const AUTHORITIES: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Why a connection failed; safe to log.
pub type Failed = String;

/// For `map_err`: `what` and the kind of error.
pub fn io_failed(what: &str) -> impl FnOnce(io::Error) -> Failed {
    // The kind only: the text of a TLS or resolver error can repeat the address.
    move |error| format!("{what}: {}", error.kind())
}

/// An address a module may connect to. The unit's `IPAddressDeny=link-local multicast` says the same to the
/// kernel; this holds where it cannot enforce that, and says so in words.
fn allowed(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && !ip.is_multicast(),
    }
}

/// Connects to the first address of `host` that answers, of those a module may connect to; with `loopback`, only
/// to this server itself.
pub async fn connect(host: &str, port: u16, loopback: bool) -> Result<TcpStream, Failed> {
    let found = lookup_host((host, port)).await.map_err(io_failed("the name cannot be resolved"))?;
    let mut why = Failed::from("no address it may be sent to");
    for address in found {
        if !allowed(address.ip()) || (loopback && !address.ip().to_canonical().is_loopback()) {
            continue;
        }
        match TcpStream::connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => why = io_failed("cannot connect")(error),
        }
    }
    Err(why)
}

/// TLS as `host`, against the certificate authorities in `authorities`, a PEM file.
pub async fn secure(stream: TcpStream, host: &str, authorities: &Path) -> Result<TlsStream<TcpStream>, Failed> {
    let mut roots = RootCertStore::empty();
    let read = CertificateDer::pem_file_iter(authorities).map_err(|_| "the certificate authorities cannot be read")?;
    roots.add_parsable_certificates(read.filter_map(Result::ok));
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| "no TLS version")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).map_err(|_| "not a server name")?;
    TlsConnector::from(Arc::new(config)).connect(name, stream).await.map_err(io_failed("no TLS connection"))
}

/// The little of a URL that an HTTP request needs. Nothing that could add a line or a header to a request gets through.
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
    /// As written, for the `Host` header.
    pub authority: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Self, &'static str> {
        const BAD: &str = "a url is http:// or https://host[:port]/path";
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
        let path = if path.starts_with('/') { path.into() } else { format!("/{path}") };
        Ok(Self { tls, host: host.into(), port, path, authority: authority.into() })
    }

    /// Whether it names this server itself.
    pub fn loopback(&self) -> bool {
        self.host == "localhost" || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

/// `host:port`, with the port written.
pub fn host_port(server: &str) -> Option<(String, u16)> {
    let url = Url::parse(&format!("https://{server}")).ok()?;
    (url.path == "/" && server.contains(':') && !server.contains('/')).then_some((url.host, url.port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_and_multicast_are_never_connected_to() {
        for blocked in ["169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1", "255.255.255.255", "::ffff:169.254.1.1"] {
            assert!(!allowed(blocked.parse().unwrap()), "{blocked}");
        }
        for open in ["127.0.0.1", "::1", "10.0.0.1", "192.168.1.1", "1.1.1.1", "fd00::1"] {
            assert!(allowed(open.parse().unwrap()), "{open}");
        }
    }

    #[test]
    fn urls() {
        let url = Url::parse("https://[2001:db8::1]:8443?x=1").unwrap();
        assert_eq!((url.host.as_str(), url.port, url.path.as_str()), ("2001:db8::1", 8443, "/?x=1"));
        for bad in ["ftp://x/", "https://", "https://a@b/", "https://a b/", "https://x/\r\nHost: y", "https://x:0/"] {
            assert!(Url::parse(bad).is_err(), "{bad:?}");
        }
        assert!(
            Url::parse("http://localhost/").unwrap().loopback() && !Url::parse("http://10.0.0.1/").unwrap().loopback()
        );
    }
}
