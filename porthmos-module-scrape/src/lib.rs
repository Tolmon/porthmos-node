//! Reads the Prometheus endpoints the server's owner lists, on loopback only, keeping the metrics they name.
//!
//! The list is a file only root can write (`CONFIG`); nothing sent to the Node changes it. One endpoint a line,
//! then the names of the metrics to keep:
//!
//! ```text
//! 127.0.0.1:9100/metrics node_load1 node_filesystem_avail_bytes
//! ```
//!
//! The module's sandbox is what holds it to loopback (see `porthmos_node::module`); the check here only says
//! early, and plainly, what would be refused.

use std::{
    convert::Infallible,
    fs::File,
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::Path,
    time::Duration,
};

use porthmos_api::{
    discovery::MAX_NAME_BYTES,
    metrics::{MAX_SAMPLE_SERIES, Scrape, Series, encode_scrape},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub const CONFIG: &str = "/etc/porthmos-node/scrape.conf";
/// Twice a sample's minute, so that each minute gets a reading.
const PAUSE: Duration = Duration::from_secs(30);
const MAX_ENDPOINTS: usize = 8;
const MAX_CONFIG_BYTES: u64 = 16 << 10;
const MAX_ANSWER_BYTES: u64 = 1 << 20;
const TIME: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub path: String,
    pub names: Vec<String>,
}

/// The endpoints in the file at `path`, none if there is no file. Refuses one that others than `owner` (root)
/// could have written.
pub fn load(path: &Path, owner: u32) -> io::Result<Vec<Endpoint>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    // Of the file that is open, so it cannot be swapped after the look.
    let about = file.metadata()?;
    if !about.is_file() || about.uid() != owner || about.mode() & 0o022 != 0 {
        return Err(io::Error::other("the scrape list must be a file that only root can write"));
    }
    let mut text = String::new();
    file.take(MAX_CONFIG_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(io::Error::other("the scrape list is over 16 KiB"));
    }
    Ok(endpoints(&text))
}

/// A line that is not an endpoint on loopback with names is said so in the log and left out.
fn endpoints(text: &str) -> Vec<Endpoint> {
    let mut all = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match endpoint(line) {
            Ok(_) if all.len() == MAX_ENDPOINTS => tracing::warn!("scrape list line {}: too many", number + 1),
            Ok(endpoint) => all.push(endpoint),
            Err(why) => tracing::warn!("scrape list line {}: {why}", number + 1),
        }
    }
    all
}

fn endpoint(line: &str) -> Result<Endpoint, &'static str> {
    let mut words = line.split_ascii_whitespace();
    let url = words.next().ok_or("empty")?;
    let slash = url.find('/').ok_or("no path: write address:port/path")?;
    let (address, path) = url.split_at(slash);
    // An address, never a name: nothing is looked up.
    let address: SocketAddr = address.parse().map_err(|_| "not an IP address and a port")?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("only loopback addresses are read");
    }
    // It goes into the request line.
    if !path.bytes().all(|byte| byte.is_ascii_graphic()) || url.len() > MAX_NAME_BYTES {
        return Err("the path is not plain, or too long");
    }
    let metric =
        |name: &str| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':');
    let names: Vec<String> = words.map(str::to_owned).collect();
    if names.is_empty() || !names.iter().all(|name| metric(name)) {
        return Err("name the metrics to keep, after the address");
    }
    Ok(Endpoint { address, path: path.into(), names })
}

/// Reads the endpoints for ever, handing each reading to `send`. With none listed it only waits.
pub async fn work(endpoints: Vec<Endpoint>, send: impl Fn(&[u8]) -> io::Result<()>) -> Infallible {
    if endpoints.is_empty() {
        std::future::pending::<()>().await;
    }
    loop {
        let reading = read(&endpoints).await;
        match encode_scrape(&reading) {
            // A connection that is gone is noticed by the beat.
            Ok(bytes) => drop(send(&bytes)),
            Err(error) => tracing::warn!("cannot pass the reading on: {}", error.code),
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// One reading of them all, in the order listed, as many series as a sample holds.
pub async fn read(endpoints: &[Endpoint]) -> Scrape {
    let mut all = Scrape::default();
    for endpoint in endpoints {
        let at = format!("{}{}", endpoint.address, endpoint.path);
        match fetch(endpoint).await {
            Ok(body) => keep(&mut all, &at, &endpoint.names, &body),
            Err(error) => tracing::warn!("cannot read {at}: {error}"),
        }
    }
    all
}

/// The body of one GET. No redirect is followed: it could point anywhere.
async fn fetch(endpoint: &Endpoint) -> io::Result<String> {
    let Endpoint { address, path, .. } = endpoint;
    let answer = timeout(TIME, async {
        let mut stream = TcpStream::connect(address).await?;
        // HTTP/1.0, so the answer is not chunked and ends with the connection.
        let request = format!("GET {path} HTTP/1.0\r\nHost: {address}\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let mut answer = Vec::new();
        stream.take(MAX_ANSWER_BYTES + 1).read_to_end(&mut answer).await?;
        io::Result::Ok(answer)
    })
    .await??;
    if answer.len() as u64 > MAX_ANSWER_BYTES {
        return Err(io::Error::other("the answer is over 1 MiB"));
    }
    let answer = String::from_utf8(answer).map_err(|_| io::Error::other("the answer is not text"))?;
    let (head, body) = answer.split_once("\r\n\r\n").ok_or_else(|| io::Error::other("not an HTTP answer"))?;
    if !(head.starts_with("HTTP/1.0 200 ") || head.starts_with("HTTP/1.1 200 ")) {
        return Err(io::Error::other("it did not say 200"));
    }
    Ok(body.to_owned())
}

/// Adds the lines of `body` (Prometheus's text format) whose metric is one of `names`.
fn keep(all: &mut Scrape, endpoint: &str, names: &[String], body: &str) {
    for line in body.lines() {
        let line = line.trim();
        let end = line.find(|c: char| c == '{' || c.is_ascii_whitespace()).unwrap_or(line.len());
        if !names.iter().any(|name| *name == line[..end]) {
            continue;
        }
        let end = if line[end..].starts_with('{') {
            match after_labels(&line[end..]) {
                Some(labels) => end + labels,
                None => continue,
            }
        } else {
            end
        };
        let (name, rest) = line.split_at(end);
        // A timestamp may follow. `NaN` and infinities have no place in JSON.
        let value = rest.split_ascii_whitespace().next().and_then(|value| value.parse::<f64>().ok());
        let Some(value) = value.filter(|value| value.is_finite()) else { continue };
        if all.series.len() == MAX_SAMPLE_SERIES || name.len() > MAX_NAME_BYTES || name.chars().any(char::is_control) {
            all.truncated = true;
            continue;
        }
        all.series.push(Series { endpoint: endpoint.into(), name: name.into(), value });
    }
}

/// How long the `{...}` at the start of `text` is. A label's value may hold braces, spaces and escaped quotes.
fn after_labels(text: &str) -> Option<usize> {
    let (mut quoted, mut escaped) = (false, false);
    for (at, byte) in text.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'}' if !quoted => return Some(at + 1),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn only_loopback_endpoints_with_names_are_taken() {
        let text = "# comment\n\n127.0.0.1:9100/metrics a b:c\n[::1]:9100/metrics a\n127.8.9.1:1/x a\n\
                    10.0.0.1:9100/metrics a\n0.0.0.0:9100/metrics a\n[::]:9100/metrics a\n\
                    [::ffff:127.0.0.1]:9100/metrics a\nlocalhost:9100/metrics a\n127.0.0.1:0/metrics a\n\
                    127.0.0.1:9100 a\n127.0.0.1:9100/metrics\n127.0.0.1:9100/metrics a{b}\n";
        let taken: Vec<String> = endpoints(text).iter().map(|e| e.address.to_string()).collect();
        assert_eq!(taken, ["127.0.0.1:9100", "[::1]:9100", "127.8.9.1:1"]);
        assert_eq!(endpoints(&"127.0.0.1:1/ a\n".repeat(20)).len(), MAX_ENDPOINTS);
    }

    #[test]
    fn a_list_others_could_write_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("scrape.conf");
        let me = fs::metadata(dir.path()).unwrap().uid();
        assert_eq!(load(&file, me).unwrap(), []);
        fs::write(&file, "127.0.0.1:9100/metrics up\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load(&file, me).unwrap().len(), 1);
        assert!(load(&file, me + 1).is_err(), "another's file");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(load(&file, me).is_err(), "group writable");
    }

    #[test]
    fn the_named_metrics_are_read_and_bounded() {
        let body = "# HELP up x\nup 1 1700000000\nup_total 5\nup{job=\"a } \\\" b\",i=\"2\"} 2.5e3\n\
                    up{open=\"} 1\nup NaN\nup +Inf\nup nonsense\nupper 3\n";
        let mut all = Scrape::default();
        keep(&mut all, "e", &["up".into()], body);
        let got: Vec<(&str, f64)> = all.series.iter().map(|s| (s.name.as_str(), s.value)).collect();
        assert_eq!(got, [("up", 1.0), ("up{job=\"a } \\\" b\",i=\"2\"}", 2500.0)]);
        assert!(!all.truncated);

        keep(&mut all, "e", &["up".into()], &"up 1\n".repeat(MAX_SAMPLE_SERIES));
        assert_eq!((all.series.len(), all.truncated), (MAX_SAMPLE_SERIES, true));
    }

    #[tokio::test]
    async fn an_endpoint_is_asked_once_and_only_200_is_read() {
        async fn serve(answer: &'static str) -> (Scrape, String) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let endpoint = Endpoint { address, path: "/metrics".into(), names: vec!["up".into()] };
            let server = tokio::spawn(async move {
                let mut stream = listener.accept().await.unwrap().0;
                let mut asked = [0; 1024];
                let length = stream.read(&mut asked).await.unwrap();
                stream.write_all(answer.as_bytes()).await.unwrap();
                String::from_utf8_lossy(&asked[..length]).into_owned()
            });
            (read(&[endpoint]).await, server.await.unwrap())
        }
        let (got, asked) = serve("HTTP/1.0 200 OK\r\n\r\nup 1\n").await;
        assert_eq!(got.series[0].value, 1.0);
        assert!(asked.starts_with("GET /metrics HTTP/1.0\r\n"), "{asked}");
        let (got, _) = serve("HTTP/1.0 302 Found\r\nLocation: http://10.0.0.1/\r\n\r\nup 1\n").await;
        assert_eq!(got, Scrape::default());
    }
}
