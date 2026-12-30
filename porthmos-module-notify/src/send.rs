//! One delivery: an HTTP POST or an SMTP submission, over TLS against the server's certificate authorities.
//! No redirect is followed, and no error repeats an address, a secret or what the other side said.

use std::{io, net::IpAddr, path::Path, sync::Arc};

use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpStream, lookup_host},
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        ClientConfig, RootCertStore,
        crypto::aws_lc_rs,
        pki_types::{CertificateDer, ServerName, pem::PemObject},
    },
};

use crate::{
    Message,
    channel::{Channel, Named, host_port},
    url::Url,
};

/// Where Debian and Ubuntu keep the authorities the server trusts.
pub const AUTHORITIES: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Why a delivery failed; safe to log.
pub(crate) type Failed = String;

fn io_failed(what: &str) -> impl FnOnce(io::Error) -> Failed {
    // The kind only: the text of a TLS or resolver error can repeat the address.
    move |error| format!("{what}: {}", error.kind())
}

pub(crate) async fn deliver(to: &Named, message: &Message, server: &str, authorities: &Path) -> Result<(), Failed> {
    let value = |field| to.value(field).ok_or_else(|| Failed::from("a secret it names is not set"));
    match &to.channel {
        Channel::Ntfy { url, token, .. } => {
            let token = token.as_deref().map(value).transpose()?;
            post(value(url)?, token, "text/plain; charset=utf-8", &message.text(server), authorities).await
        }
        Channel::Webhook { url, token, .. } => {
            let token = token.as_deref().map(value).transpose()?;
            let body = serde_json::json!({
                "server": server, "kind": message.kind, "source": message.source, "about": message.about,
                "at": message.at.to_rfc3339(), "text": message.text(server),
            });
            post(value(url)?, token, "application/json", &body.to_string(), authorities).await
        }
        Channel::Email { server: submission, from, to: recipient, user, password, .. } => {
            let password = password.as_deref().map(value).transpose()?;
            let login = user.as_deref().zip(password);
            let (host, port) = host_port(submission).ok_or("server is not host:port")?;
            let mail = mail(from, recipient, message, server);
            submit(&host, port, login, (from, recipient), &mail, authorities).await
        }
    }
}

/// An address a notification may go to. The unit's `IPAddressDeny=link-local multicast` says the same to the
/// kernel; this holds where it cannot enforce that, and says so in words.
fn allowed(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => !ip.is_link_local() && !ip.is_multicast() && !ip.is_broadcast(),
        IpAddr::V6(ip) => !ip.is_unicast_link_local() && !ip.is_multicast(),
    }
}

async fn connect(host: &str, port: u16, loopback: bool) -> Result<TcpStream, Failed> {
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

async fn secure(stream: TcpStream, host: &str, authorities: &Path) -> Result<TlsStream<TcpStream>, Failed> {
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

async fn post(url: &str, token: Option<&str>, kind: &str, body: &str, authorities: &Path) -> Result<(), Failed> {
    let url = Url::parse(url).map_err(Failed::from)?;
    let authorization = match token {
        Some(token) if token.bytes().all(|byte| byte.is_ascii_graphic()) => {
            format!("Authorization: Bearer {token}\r\n")
        }
        Some(_) => return Err("the token is not one line of visible ASCII".into()),
        None => String::new(),
    };
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: porthmos-node\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         {authorization}Connection: close\r\n\r\n{body}",
        url.path,
        url.authority,
        body.len(),
    );
    let stream = connect(&url.host, url.port, !url.tls).await?;
    if url.tls {
        exchange(secure(stream, &url.host, authorities).await?, request.as_bytes()).await
    } else {
        exchange(stream, request.as_bytes()).await
    }
}

/// Sends the request and takes a 2xx status for delivered; the rest of the answer is not read.
async fn exchange(mut stream: impl AsyncRead + AsyncWrite + Unpin, request: &[u8]) -> Result<(), Failed> {
    stream.write_all(request).await.map_err(io_failed("cannot send"))?;
    stream.flush().await.map_err(io_failed("cannot send"))?;
    let mut line = String::new();
    BufReader::new(stream.take(1024)).read_line(&mut line).await.map_err(io_failed("no answer"))?;
    let status = line.strip_prefix("HTTP/1.").and_then(|rest| rest.get(2..5)).and_then(|code| code.parse().ok());
    match status {
        Some(200..300) => Ok(()),
        Some(code @ 100..1000_u16) => Err(format!("HTTP status {code}")),
        _ => Err("not an HTTP answer".into()),
    }
}

fn mail(from: &str, to: &str, message: &Message, server: &str) -> String {
    let server: String = server.chars().filter(|c| c.is_ascii_alphanumeric() || ".-".contains(*c)).collect();
    // Lines of their own: a line that is only a dot would end the message.
    let body = message.text(&server).replace("\r", "").replace('\n', "\r\n").replace("\r\n.", "\r\n..");
    let dot = if body.starts_with('.') { "." } else { "" };
    format!(
        "From: <{from}>\r\nTo: <{to}>\r\nSubject: Porthmos {server}: {}\r\nDate: {}\r\nMessage-ID: <{}.porthmos@{server}>\r\n\
         MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n\
         {dot}{body}\r\n.\r\n",
        message.kind,
        message.at.to_rfc2822(),
        message.at.timestamp_nanos_opt().unwrap_or_default(),
    )
}

/// Sends the command, if any, and takes the reply, which has to start with `expected`.
async fn say<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>, command: &str, expected: u8,
) -> Result<(), Failed> {
    if !command.is_empty() {
        stream.write_all(command.as_bytes()).await.map_err(io_failed("cannot send"))?;
        stream.flush().await.map_err(io_failed("cannot send"))?;
    }
    let mut line = String::new();
    // Bounded: a server that never ends its reply must not fill our memory.
    for _ in 0..64 {
        line.clear();
        (&mut *stream).take(1024).read_line(&mut line).await.map_err(io_failed("no answer"))?;
        let code = line.get(..3).filter(|code| code.bytes().all(|b| b.is_ascii_digit()));
        let Some(code) = code else { break };
        if line.as_bytes().get(3) == Some(&b'-') {
            continue;
        }
        return match code.as_bytes()[0] == expected {
            true => Ok(()),
            false => Err(format!("SMTP status {code}")),
        };
    }
    Err("not an SMTP answer".into())
}

async fn submit(
    host: &str, port: u16, login: Option<(&str, &str)>, (from, to): (&str, &str), mail: &str, authorities: &Path,
) -> Result<(), Failed> {
    const HELLO: &str = "EHLO localhost\r\n";
    let stream = connect(host, port, false).await?;
    let mut tls = if port == 465 {
        let mut tls = BufReader::new(secure(stream, host, authorities).await?);
        say(&mut tls, "", b'2').await?;
        tls
    } else {
        let mut plain = BufReader::new(stream);
        say(&mut plain, "", b'2').await?;
        say(&mut plain, HELLO, b'2').await?;
        say(&mut plain, "STARTTLS\r\n", b'2').await?;
        // Anything sent ahead of TLS would be read as if it came through it.
        if !plain.buffer().is_empty() {
            return Err("not an SMTP answer".into());
        }
        BufReader::new(secure(plain.into_inner(), host, authorities).await?)
    };
    say(&mut tls, HELLO, b'2').await?;
    if let Some((user, password)) = login {
        let plain = base64(format!("\0{user}\0{password}").as_bytes());
        say(&mut tls, &format!("AUTH PLAIN {plain}\r\n"), b'2').await?;
    }
    say(&mut tls, &format!("MAIL FROM:<{from}>\r\n"), b'2').await?;
    say(&mut tls, &format!("RCPT TO:<{to}>\r\n"), b'2').await?;
    say(&mut tls, "DATA\r\n", b'3').await?;
    say(&mut tls, mail, b'2').await?;
    // Accepted; how the goodbye goes changes nothing.
    let _ = say(&mut tls, "QUIT\r\n", b'2').await;
    Ok(())
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut three = [0; 3];
        three[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, three[0], three[1], three[2]]);
        for place in 0..4 {
            let digit = DIGITS[(bits >> (18 - 6 * place)) as usize & 63] as char;
            out.push(if place <= chunk.len() { digit } else { '=' });
        }
    }
    out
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
    fn base64_pads() {
        assert_eq!([&b""[..], b"f", b"fo", b"foo", b"\0a\0pw"].map(base64), ["", "Zg==", "Zm8=", "Zm9v", "AGEAcHc="]);
    }

    #[tokio::test]
    async fn an_smtp_reply_is_read_to_its_last_line() {
        let (ours, mut theirs) = tokio::io::duplex(4096);
        theirs.write_all(b"250-one\r\n250 two\r\n535 no, hunter2\r\n").await.unwrap();
        let mut ours = BufReader::new(ours);
        assert_eq!(say(&mut ours, "", b'2').await, Ok(()));
        assert_eq!(say(&mut ours, "", b'2').await, Err("SMTP status 535".into()));
    }
}
