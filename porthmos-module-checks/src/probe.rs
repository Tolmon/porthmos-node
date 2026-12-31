//! One try of one check. It follows no redirect, and why it missed never repeats the address or what the other
//! side said.

use std::path::Path;

use chrono::{NaiveDateTime, Utc};
use porthmos_net::{Failed, Url, connect, host_port, io_failed, secure};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

use crate::check::{Check, Kind};

/// A certificate with less than this left is a miss.
const LEFT_DAYS: i64 = 14;

pub(crate) async fn probe(check: &Check, authorities: &Path) -> Result<(), Failed> {
    match check.kind {
        // Judged from `Figures` before it gets here.
        Kind::Cpu | Kind::Memory | Kind::Disk | Kind::Log => Ok(()),
        Kind::Http => http(check, authorities).await,
        Kind::Tcp => {
            let (host, port) = host_port(&check.target).ok_or("target is not host:port")?;
            connect(&host, port, false).await.map(drop)
        }
        Kind::Certificate => {
            let (host, port) = host_port(&check.target).ok_or("target is not host:port")?;
            // The handshake refuses one that is expired, of another name or from nobody we trust.
            let tls = secure(connect(&host, port, false).await?, &host, authorities).await?;
            let leaf = tls.get_ref().1.peer_certificates().and_then(<[_]>::first).ok_or("no certificate")?;
            let left = not_after(leaf).ok_or("the certificate's end cannot be read")? - Utc::now().naive_utc();
            match left.num_days() {
                LEFT_DAYS.. => Ok(()),
                days => Err(format!("the certificate ends in {days} days")),
            }
        }
    }
}

async fn http(check: &Check, authorities: &Path) -> Result<(), Failed> {
    let url = Url::parse(&check.target)?;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: porthmos-node\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path, url.authority,
    );
    let stream = connect(&url.host, url.port, false).await?;
    let status = if url.tls {
        status(secure(stream, &url.host, authorities).await?, &request).await?
    } else {
        status(stream, &request).await?
    };
    match check.status {
        Some(wanted) if status == wanted => Ok(()),
        None if (200..300).contains(&status) => Ok(()),
        _ => Err(format!("HTTP status {status}")),
    }
}

/// Sends the request and reads the status line; the rest of the answer is not read.
async fn status(mut stream: impl AsyncRead + AsyncWrite + Unpin, request: &str) -> Result<u16, Failed> {
    stream.write_all(request.as_bytes()).await.map_err(io_failed("cannot send"))?;
    stream.flush().await.map_err(io_failed("cannot send"))?;
    let mut line = String::new();
    BufReader::new(stream.take(1024)).read_line(&mut line).await.map_err(io_failed("no answer"))?;
    let code = line.strip_prefix("HTTP/1.").and_then(|rest| rest.get(2..5)).and_then(|code| code.parse().ok());
    code.filter(|code| (100..1000).contains(code)).ok_or_else(|| "not an HTTP answer".into())
}

/// The DER value of `tag` at the start of `der`, and what follows it.
fn value(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&first, rest) = der.split_first()?;
    let (&length, mut rest) = rest.split_first()?;
    let mut length = usize::from(length);
    if length > 0x7f {
        let bytes = length & 0x7f;
        if bytes == 0 || bytes > 3 {
            return None;
        }
        let (head, tail) = rest.split_at_checked(bytes)?;
        length = head.iter().fold(0, |length, &byte| length << 8 | usize::from(byte));
        rest = tail;
    }
    (first == tag).then(|| rest.split_at_checked(length)).flatten()
}

/// When an X.509 certificate ends: `tbsCertificate.validity.notAfter`. Only of one the handshake accepted.
fn not_after(certificate: &[u8]) -> Option<NaiveDateTime> {
    const SEQUENCE: u8 = 0x30;
    let (certificate, _) = value(certificate, SEQUENCE)?;
    let (mut fields, _) = value(certificate, SEQUENCE)?;
    // The version, left out by version 1.
    if let Some((_, rest)) = value(fields, 0xa0) {
        fields = rest;
    }
    let (_, fields) = value(fields, 0x02)?;
    let (_, fields) = value(fields, SEQUENCE)?;
    let (_, fields) = value(fields, SEQUENCE)?;
    let (validity, _) = value(fields, SEQUENCE)?;
    let not_before = *validity.first()?;
    let (_, end) = value(validity, not_before)?;
    // UTCTime, with a year of two digits, up to 2049; GeneralizedTime after.
    let (time, format) = match value(end, 0x17) {
        Some((time, _)) => (time, "%y%m%d%H%M%SZ"),
        None => (value(end, 0x18)?.0, "%Y%m%d%H%M%SZ"),
    };
    NaiveDateTime::parse_from_str(std::str::from_utf8(time).ok()?, format).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A certificate with nothing in it but where the end is.
    fn certificate(version: bool, end: (u8, &str)) -> Vec<u8> {
        let der = |tag: u8, value: &[u8]| {
            let mut out = vec![tag];
            match u8::try_from(value.len()) {
                Ok(length @ ..0x80) => out.push(length),
                _ => out.extend([0x82, (value.len() >> 8) as u8, value.len() as u8]),
            }
            out.extend_from_slice(value);
            out
        };
        let validity = [der(0x17, b"200101000000Z"), der(end.0, end.1.as_bytes())].concat();
        let version = if version { der(0xa0, &der(0x02, &[2])) } else { Vec::new() };
        let fields = [version, der(0x02, &[1]), der(0x30, &[0; 200]), der(0x30, &[]), der(0x30, &validity)].concat();
        der(0x30, &der(0x30, &fields))
    }

    #[test]
    fn the_end_of_a_certificate_is_read_from_either_time() {
        let at = |text: &str| NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").ok();
        assert_eq!(not_after(&certificate(true, (0x17, "270301120000Z"))), at("2027-03-01 12:00:00"));
        assert_eq!(not_after(&certificate(false, (0x18, "20550301120000Z"))), at("2055-03-01 12:00:00"));
        let whole = certificate(true, (0x17, "270301120000Z"));
        // Cut anywhere, it is refused rather than a panic.
        for length in 0..whole.len() {
            assert_eq!(not_after(&whole[..length]), None, "{length}");
        }
    }
}
