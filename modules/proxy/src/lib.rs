//! Turns routes into Caddy site blocks and puts them into the Caddy of porthmos-common's `caddy` blueprint.
//! A set with one bad route is refused whole, and what Caddy does not accept is not written, so the last good
//! routes stay: in Caddy, and in `ROUTES`, which it reads at its own start.
//!
//! Whoever can open Caddy's admin socket can rewrite its whole configuration, which includes serving any file
//! Caddy can read, its certificates' keys among them. That this posts only the server's Caddyfile with its
//! routes in is a rule of this code, not a limit on the module.

use std::{
    collections::BTreeMap,
    fmt::Write,
    fs, io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use porthmos_error::Error;
use porthmos_manifest::{Route, Tls};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    time::timeout,
};

/// Where the `caddy` blueprint puts them.
pub const CADDYFILE: &str = "/etc/caddy/Caddyfile";
pub const ROUTES: &str = "/var/lib/porthmos-caddy/routes.caddy";
pub const ADMIN: &str = "/run/porthmos-caddy/admin.sock";

const HEADER: &str = "# Written by the Porthmos Node.\n";
/// The longest Caddy may take to load a configuration.
const LOAD_LIMIT: Duration = Duration::from_secs(30);
/// How long a configuration Caddy refused is not posted again.
const REFUSED_FOR: Duration = Duration::from_secs(60);
pub const MAX_ROUTES: usize = 256;
/// Caddy's own: its admin API (whoever reaches that rewrites the configuration) and the ports it serves,
/// which would send a request round for ever.
const CADDY_PORTS: [u16; 3] = [80, 443, 2019];

/// The site blocks for `routes`, keyed by public host name, each to its port on `127.0.0.1`. The same routes
/// give the same text.
pub fn caddyfile(routes: &BTreeMap<String, Route>) -> Result<String, Error> {
    if routes.len() > MAX_ROUTES {
        return Err(Error::new("proxy.too_many_routes"));
    }
    let mut out = String::new();
    for (host, route) in routes {
        // The only text of a route that reaches the file, so this is what keeps it from saying more.
        if !is_host(host) {
            // Not the text itself: it could forge lines in a log.
            return Err(Error::new("proxy.route_host").affects(host.escape_default().take(80).collect::<String>()));
        }
        let port = route.port.get();
        if CADDY_PORTS.contains(&port) {
            return Err(Error::new("proxy.route_port").affects(host.as_str()));
        }
        let scheme = match route.tls {
            Tls::Auto => "",
            Tls::Off => "http://",
        };
        // Writing to a String cannot fail.
        let _ = write!(out, "{scheme}{host} {{\n\treverse_proxy 127.0.0.1:{port}\n}}\n");
    }
    Ok(out)
}

/// The routes of the desired state: a JSON array of the manifest's `routes` tables. A host in two is refused.
fn merge(told: &[u8]) -> Result<BTreeMap<String, Route>, Error> {
    // Not serde's words, which can repeat the text.
    let tables: Vec<BTreeMap<String, Route>> =
        serde_json::from_slice(told).map_err(|_| Error::new("proxy.route_invalid"))?;
    let mut routes = BTreeMap::new();
    for (host, route) in tables.into_iter().flatten() {
        let name = host.escape_default().take(80).collect::<String>();
        if routes.insert(host, route).is_some() {
            return Err(Error::new("proxy.route_conflict").affects(name));
        }
    }
    Ok(routes)
}

/// One Caddy and what was last put into it.
pub struct Caddy {
    caddyfile: PathBuf,
    routes: PathBuf,
    admin: PathBuf,
    /// What Caddy last accepted from us; none after a start, so that the first set is always posted.
    applied: Option<String>,
    refused: Option<(String, Instant)>,
}

impl Caddy {
    pub fn new(caddyfile: PathBuf, routes: PathBuf, admin: PathBuf) -> Self {
        Self { caddyfile, routes, admin, applied: None, refused: None }
    }

    /// Makes the routes `told` (see `merge`) the live ones, and says whether anything had to be done. Caddy is
    /// given the server's whole Caddyfile with the new routes where it imports `ROUTES`, and only once it has
    /// accepted that are they written there.
    pub async fn apply(&mut self, told: &[u8]) -> Result<bool, Error> {
        let block = format!("{HEADER}{}", caddyfile(&merge(told)?)?);
        if self.applied.as_ref() == Some(&block) && fs::read_to_string(&self.routes).is_ok_and(|on| on == block) {
            return Ok(false);
        }
        let file = fs::read_to_string(&self.caddyfile).map_err(|error| Error::new("proxy.caddyfile").cause(error))?;
        let import = format!("import {ROUTES}");
        if !file.lines().any(|line| line.trim() == import) {
            return Err(Error::new("proxy.caddyfile").cause("it does not import the routes: run the caddy blueprint"));
        }
        let whole: String =
            file.split_inclusive('\n').map(|line| if line.trim() == import { &block } else { line }).collect();
        if let Some((refused, at)) = &self.refused
            && *refused == whole
            && at.elapsed() < REFUSED_FOR
        {
            return Err(Error::new("proxy.caddy_refused"));
        }
        self.applied = None;
        let answer = timeout(LOAD_LIMIT, load(&self.admin, &whole))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            .map_err(|error| Error::new("proxy.caddy_unreachable").cause(error))?;
        if !answer.starts_with("HTTP/1.1 200 ") {
            self.refused = Some((whole, Instant::now()));
            // Caddy's reason, without the headers.
            let reason = answer.split_once("\r\n\r\n").map_or(answer.as_str(), |(_, body)| body.trim_end());
            return Err(Error::new("proxy.caddy_refused").cause(reason.escape_debug()));
        }
        self.refused = None;
        replace(&self.routes, &block).map_err(|error| Error::new("proxy.write_failed").cause(error))?;
        self.applied = Some(block);
        Ok(true)
    }
}

/// Posts `config` to Caddy's `/load` and returns its answer. The `Host` is empty, which is what Caddy expects
/// on a Unix socket.
async fn load(admin: &Path, config: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(admin).await?;
    let head = format!(
        "POST /load HTTP/1.1\r\nHost: \r\nContent-Type: text/caddyfile\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        config.len()
    );
    stream.write_all(&[head.as_bytes(), config.as_bytes()].concat()).await?;
    let mut answer = Vec::new();
    // Enough for the status and Caddy's reason.
    stream.take(4096).read_to_end(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

/// Replaces the file at once and for good. Its mode is left to the umask, at most 0640; its group is the
/// folder's, which is set-group-ID.
fn replace(path: &Path, text: &str) -> io::Result<()> {
    use io::Write;
    let new = path.with_extension("tmp");
    match fs::remove_file(&new) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&new)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, path)?;
    fs::File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
}

/// A lower-case DNS name of at least two labels, the last not a number: no address, port, path, wildcard,
/// placeholder or space.
fn is_host(host: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len())
            && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let last = host.rsplit('.').next().unwrap_or_default();
    host.len() <= 253 && host.contains('.') && host.split('.').all(label) && !last.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU16;

    use super::*;

    fn set(routes: &[(&str, u16, Tls)]) -> BTreeMap<String, Route> {
        let route = |port, tls| Route { app: "web".into(), port: NonZeroU16::new(port).unwrap(), tls };
        routes.iter().map(|&(host, port, tls)| (host.into(), route(port, tls))).collect()
    }

    #[test]
    fn routes_become_site_blocks() {
        let routes = set(&[("shop.example.com", 8080, Tls::Auto), ("a-1.lan", 3000, Tls::Off)]);
        assert_eq!(
            caddyfile(&routes).unwrap(),
            "http://a-1.lan {\n\treverse_proxy 127.0.0.1:3000\n}\n\
             shop.example.com {\n\treverse_proxy 127.0.0.1:8080\n}\n"
        );
        assert_eq!(caddyfile(&BTreeMap::new()).unwrap(), "");
    }

    #[test]
    fn one_bad_route_refuses_the_whole_set() {
        let long = format!("{}.com", "a".repeat(64));
        let longer = ["a".repeat(63).as_str(); 4].join(".");
        let bad = [
            "",
            "localhost",
            "Example.com",
            "a..com",
            ".a.com",
            "a.com.",
            "-a.com",
            "a-.com",
            "a_b.com",
            "*.a.com",
            "a.com:2019",
            "a.com/x",
            "http://a.com",
            "a.com, b.com",
            "a.com {",
            "a.com\n:2019 {",
            "a.com #",
            "{$HOME}.com",
            "{env.HOME}.com",
            "127.0.0.1",
            "[::1]",
            "é.com",
            &long,
            &longer,
        ];
        for host in bad {
            let routes = set(&[("good.example.com", 8080, Tls::Auto), (host, 8080, Tls::Auto)]);
            let refused = caddyfile(&routes).unwrap_err();
            assert_eq!(refused.code, "proxy.route_host", "{host:?}");
            assert!(!refused.to_string().contains('\n'));
        }
        for port in CADDY_PORTS {
            assert_eq!(caddyfile(&set(&[("a.com", port, Tls::Auto)])).unwrap_err().code, "proxy.route_port");
        }
    }

    #[test]
    fn a_set_is_bounded() {
        let many = |n: usize| {
            let hosts: Vec<String> = (0..n).map(|i| format!("h{i}.example.com")).collect();
            set(&hosts.iter().map(|host| (host.as_str(), 8080, Tls::Auto)).collect::<Vec<_>>())
        };
        assert!(caddyfile(&many(MAX_ROUTES)).is_ok());
        assert_eq!(caddyfile(&many(MAX_ROUTES + 1)).unwrap_err().code, "proxy.too_many_routes");
    }
}

#[cfg(test)]
mod apply_tests {
    use std::{
        fs,
        io::{Read, Write},
        os::unix::net::UnixListener,
        sync::mpsc,
    };

    use super::*;

    const FILE: &str = "{\n\tadmin unix//run/x\n}\nimport /var/lib/porthmos-caddy/routes.caddy\n";
    const SHOP: &[u8] = br#"[{"shop.example.com":{"app":"web","port":8080}}]"#;

    /// A folder with the blueprint's files, and an admin socket that answers `status` to every request.
    fn caddy(status: &'static str) -> (tempfile::TempDir, Caddy, mpsc::Receiver<String>) {
        let dir = tempfile::tempdir().unwrap();
        let [caddyfile, routes, admin] = ["Caddyfile", "routes.caddy", "admin.sock"].map(|name| dir.path().join(name));
        fs::write(&caddyfile, FILE).unwrap();
        fs::write(&routes, "old\n").unwrap();
        let listener = UnixListener::bind(&admin).unwrap();
        let (seen, requests) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let (mut got, mut part) = (String::new(), [0; 4096]);
                // Until the headers and as much body as they say.
                loop {
                    let read = stream.read(&mut part).unwrap();
                    got.push_str(std::str::from_utf8(&part[..read]).unwrap());
                    let complete = got.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let length = head.split("Content-Length: ").nth(1).unwrap().lines().next().unwrap();
                        body.len() >= length.parse().unwrap()
                    });
                    if complete || read == 0 {
                        break;
                    }
                }
                seen.send(got).unwrap();
                let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno");
            }
        });
        (dir, Caddy::new(caddyfile, routes, admin), requests)
    }

    #[tokio::test]
    async fn an_accepted_set_is_posted_with_the_whole_caddyfile_then_written() {
        let (dir, mut caddy, requests) = caddy("200 OK");
        assert!(caddy.apply(SHOP).await.unwrap());
        let request = requests.recv().unwrap();
        assert!(request.starts_with("POST /load HTTP/1.1\r\nHost: \r\nContent-Type: text/caddyfile\r\n"), "{request}");
        let block = "# Written by the Porthmos Node.\nshop.example.com {\n\treverse_proxy 127.0.0.1:8080\n}\n";
        assert_eq!(request.split_once("\r\n\r\n").unwrap().1, format!("{{\n\tadmin unix//run/x\n}}\n{block}"));
        assert_eq!(fs::read_to_string(dir.path().join("routes.caddy")).unwrap(), block);
        // The same set again is left alone; a file that no longer says it is put right.
        assert!(!caddy.apply(SHOP).await.unwrap());
        fs::write(dir.path().join("routes.caddy"), "").unwrap();
        assert!(caddy.apply(SHOP).await.unwrap());
        assert_eq!(requests.try_iter().count(), 1);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 3, "no temporary file is left");
    }

    #[tokio::test]
    async fn a_refused_set_keeps_the_old_routes_and_is_not_posted_again_at_once() {
        let (dir, mut caddy, requests) = caddy("400 Bad Request");
        assert_eq!(caddy.apply(SHOP).await.unwrap_err().cause.as_deref(), Some("no"));
        for _ in 0..2 {
            assert_eq!(caddy.apply(SHOP).await.unwrap_err().code, "proxy.caddy_refused");
        }
        assert_eq!(requests.try_iter().count(), 1);
        assert_eq!(fs::read_to_string(dir.path().join("routes.caddy")).unwrap(), "old\n");
    }

    #[tokio::test]
    async fn a_bad_set_never_reaches_caddy() {
        let (dir, mut caddy, requests) = caddy("200 OK");
        for (told, code) in [
            (&b"nonsense"[..], "proxy.route_invalid"),
            (br#"[{"a.com":{"app":"a"}}]"#, "proxy.route_invalid"),
            (br#"[{"a.com":{"app":"a","port":80,"extra":1}}]"#, "proxy.route_invalid"),
            (br#"[{"a.com":{"app":"a","port":2019}}]"#, "proxy.route_port"),
            (br#"[{"a.com {":{"app":"a","port":81}}]"#, "proxy.route_host"),
            (br#"[{"a.com":{"app":"a","port":81}},{"a.com":{"app":"b","port":82}}]"#, "proxy.route_conflict"),
        ] {
            assert_eq!(caddy.apply(told).await.unwrap_err().code, code);
        }
        fs::write(dir.path().join("Caddyfile"), ":80 {\n}\n").unwrap();
        assert_eq!(caddy.apply(SHOP).await.unwrap_err().code, "proxy.caddyfile");
        assert_eq!(requests.try_iter().count(), 0);
        assert_eq!(fs::read_to_string(dir.path().join("routes.caddy")).unwrap(), "old\n");
    }

    #[tokio::test]
    async fn without_caddy_nothing_is_written_and_it_is_tried_again() {
        let (dir, mut caddy, _requests) = caddy("200 OK");
        fs::remove_file(dir.path().join("admin.sock")).unwrap();
        for _ in 0..2 {
            assert_eq!(caddy.apply(SHOP).await.unwrap_err().code, "proxy.caddy_unreachable");
        }
        assert_eq!(fs::read_to_string(dir.path().join("routes.caddy")).unwrap(), "old\n");
    }
}
