//! Turns a manifest's routes into Caddy site blocks, for the Caddyfile of porthmos-common's `caddy`
//! blueprint. A set with one bad route is refused whole, so that the caller keeps the last good one.
//!
//! Nothing here talks to Caddy, and no module runs yet: changing Caddy's configuration is an access that no
//! module has been granted.

use std::{collections::BTreeMap, fmt::Write};

use porthmos_error::Error;
use porthmos_manifest::{Route, Tls};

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
