//! What a server is and runs: the scripts the desktop sends over SSH, run here and read by the same parser,
//! so both show the same figures.
//!
//! It runs as a module's unprivileged user, which cannot ask systemd or Docker anything and can open no
//! socket. So there are no services, no interface addresses and no owners of sockets. Containers come from
//! whoever calls `work`.

use std::{
    convert::Infallible,
    io,
    process::Stdio,
    time::{Duration, Instant},
};

use porthmos_api::discovery::{
    Container, Cpu, Disk, Host, Interface, Listening, Load, MAX_CONTAINERS, MAX_DISKS, MAX_INTERFACES, MAX_LISTENING,
    MAX_NAME_BYTES, MAX_PORTS, Memory, Protocol, Report, encode_report,
};
use porthmos_monitor::{
    POLL_TIMEOUT, Parsed, ParsedPorts, PortsSnapshot, SHELL_COMMAND, Sample, Section, Snapshot, SocketProtocol, Token,
    parse, parse_ports, ports_command, probe_command,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

/// The pause between readings; the CPU and network rates are measured over it.
const PAUSE: Duration = Duration::from_secs(5);
/// Readings without asking again once there is no Docker to ask, so a server without it does not fill the log.
const ASK_AGAIN_AFTER: u32 = 12;

/// The last reading's counters, and when they were taken.
pub type Previous = Option<(Sample, Instant)>;

/// Reads the server for ever, handing each report to `send`. A failed reading is logged and tried again.
///
/// `containers` gives `None` while Docker cannot be asked. Its error means it can never be asked again, and
/// ends the work.
pub async fn work(
    mut containers: impl AsyncFnMut() -> io::Result<Option<Vec<Container>>>, send: impl Fn(&[u8]) -> io::Result<()>,
) -> io::Result<Infallible> {
    let mut previous = None;
    let mut wait = 0;
    loop {
        let listed = if wait > 0 {
            wait -= 1;
            None
        } else {
            let listed = containers().await?;
            if listed.is_none() {
                wait = ASK_AGAIN_AFTER - 1;
            }
            listed
        };
        match read(&mut previous).await.map(|report| with_containers(report, listed)).and_then(encoded) {
            // A connection that is gone is noticed by the beat.
            Ok(report) => drop(send(&report)),
            Err(error) => tracing::warn!("cannot read the server: {error}"),
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// Adds what Docker listed, leaving out whatever a report cannot carry and saying so.
fn with_containers(mut report: Report, listed: Option<Vec<Container>>) -> Report {
    let Some(mut listed) = listed else {
        report.problems.push("containers".into());
        return report;
    };
    let fits = |text: &str| text.len() <= MAX_NAME_BYTES && !text.chars().any(char::is_control);
    let all = listed.len();
    listed.retain(|c| {
        [&c.id, &c.name, &c.image, &c.state, &c.status].into_iter().all(|text| fits(text))
            && c.ports.iter().all(|port| fits(&port.protocol) && port.ip.as_deref().is_none_or(fits))
    });
    report.truncated |= listed.len() < all || listed.len() > MAX_CONTAINERS;
    listed.truncate(MAX_CONTAINERS);
    for container in &mut listed {
        report.truncated |= container.ports.len() > MAX_PORTS;
        container.ports.truncate(MAX_PORTS);
    }
    report.containers = Some(listed);
    report
}

/// One reading of the server this runs on.
pub async fn read(previous: &mut Previous) -> io::Result<Report> {
    let token = Token::new();
    let probed = shell(&probe_command(&token)).await?;
    let now = Instant::now();
    let elapsed = previous.as_ref().map_or(Duration::ZERO, |(_, at)| now - *at);
    let Parsed::Linux { snapshot, sample } = parse(&probed, &token, previous.as_ref().map(|(s, _)| s), elapsed) else {
        return Err(io::Error::other("the probe's output is not readable"));
    };
    *previous = Some((sample, now));
    let token = Token::new();
    let ParsedPorts::Linux(ports) = parse_ports(&shell(&ports_command(&token)).await?, &token) else {
        return Err(io::Error::other("the port list is not readable"));
    };
    let at = chrono::Utc::now().timestamp_millis().try_into().unwrap_or(0);
    Ok(report(at, *snapshot, *ports))
}

async fn shell(script: &str) -> io::Result<Vec<u8>> {
    let mut words = SHELL_COMMAND.split(' ');
    let mut child = Command::new(words.next().unwrap_or("sh"))
        .args(words)
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child.stdin.take().expect("stdin was piped");
    let script = script.as_bytes();
    let run = async move {
        input.write_all(script).await?;
        drop(input);
        child.wait_with_output().await
    };
    Ok(timeout(POLL_TIMEOUT, run).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??.stdout)
}

fn report(at: u64, seen: Snapshot, ports: PortsSnapshot) -> Report {
    let mut truncated = false;
    let fits = |text: &str| text.len() <= MAX_NAME_BYTES;
    let named = |text: Option<String>| text.filter(|text| fits(text));
    let mut disks: Vec<Disk> = seen
        .disks
        .into_iter()
        .map(|disk| Disk { mount: disk.mount, device: disk.device, total: disk.total, used: disk.used })
        .collect();
    let all = disks.len();
    disks.retain(|disk| fits(&disk.mount) && fits(&disk.device));
    truncated |= disks.len() < all || disks.len() > MAX_DISKS;
    disks.truncate(MAX_DISKS);

    truncated |= ports.interfaces.len() > MAX_INTERFACES;
    let interfaces = ports
        .interfaces
        .into_iter()
        .take(MAX_INTERFACES)
        .map(|interface| {
            let rate = seen.interfaces.iter().find(|rate| rate.name == interface.name);
            Interface {
                rx_per_second: rate.and_then(|rate| rate.rx_per_second),
                tx_per_second: rate.and_then(|rate| rate.tx_per_second),
                name: interface.name,
                up: interface.up,
                mac: interface.mac,
                mtu: interface.mtu,
                rx_bytes: interface.rx_bytes,
                tx_bytes: interface.tx_bytes,
            }
        })
        .collect();

    truncated |= ports.listening.len() > MAX_LISTENING;
    let listening = ports
        .listening
        .into_iter()
        .take(MAX_LISTENING)
        .map(|socket| Listening {
            protocol: match socket.protocol {
                SocketProtocol::Tcp => Protocol::Tcp,
                SocketProtocol::Udp => Protocol::Udp,
            },
            local: socket.local,
        })
        .collect();

    // Processes are not reported, so whether they could be read does not matter.
    let mut problems: Vec<String> = seen
        .problems
        .iter()
        .filter(|section| **section != Section::Processes)
        .map(|section| format!("{section:?}").to_lowercase())
        .collect();
    problems.extend(ports.problems.iter().map(|section| format!("{section:?}").to_lowercase()));

    Report {
        at,
        host: Some(Host {
            hostname: named(seen.host.hostname),
            os: named(seen.host.os),
            kernel: named(seen.host.kernel),
            uptime_seconds: seen.host.uptime_seconds,
        }),
        cpu: Some(Cpu { cores: seen.cpu.cores, percent: seen.cpu.percent }),
        load: seen.load.map(|load| Load { one: load.one, five: load.five, fifteen: load.fifteen }),
        memory: seen.memory.map(|memory| Memory {
            total: memory.total,
            available: memory.available,
            swap_total: memory.swap_total,
            swap_free: memory.swap_free,
        }),
        disks,
        interfaces,
        listening,
        containers: None,
        truncated,
        problems,
    }
}

/// The report as it is sent, with as many sockets, then containers, left out as it takes to fit.
fn encoded(mut report: Report) -> io::Result<Vec<u8>> {
    loop {
        match encode_report(&report) {
            Ok(bytes) => return Ok(bytes),
            Err(error) if error.code == "api.message_too_large" && !report.listening.is_empty() => {
                report.listening.truncate(report.listening.len() / 2);
                report.truncated = true;
            }
            Err(error)
                if error.code == "api.message_too_large"
                    && report.containers.as_ref().is_some_and(|all| !all.is_empty()) =>
            {
                if let Some(all) = &mut report.containers {
                    all.truncate(all.len() / 2);
                }
                report.truncated = true;
            }
            Err(error) => return Err(io::Error::other(error.code.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use porthmos_api::discovery::{MAX_REPORT_BYTES, decode_report};

    use super::*;

    #[tokio::test]
    async fn this_server_is_read_with_the_monitor_scripts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap().to_string();
        let mut previous = None;
        read(&mut previous).await.unwrap();
        let report = read(&mut previous).await.unwrap();

        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        assert_eq!(report.host.as_ref().and_then(|host| host.kernel.as_deref()), Some(kernel.trim()));
        assert!(report.memory.is_some_and(|memory| memory.total > 0), "{report:?}");
        assert!(report.cpu.as_ref().is_some_and(|cpu| cpu.percent.is_some()), "{report:?}");
        assert!(report.listening.iter().any(|socket| socket.local == local), "{local}: {report:?}");
        assert_eq!(decode_report(&encoded(report.clone()).unwrap()), Ok(report));
    }

    #[test]
    fn containers_that_do_not_fit_are_left_out_and_said_so() {
        let fine = Container { name: "web".into(), ..Container::default() };
        let odd = Container { status: "a\nb".into(), ..Container::default() };
        let report = with_containers(Report::default(), Some(vec![odd, fine.clone()]));
        assert_eq!((report.containers, report.truncated), (Some(vec![fine]), true));

        let none = with_containers(Report::default(), None);
        assert_eq!((none.containers, none.problems), (None, vec!["containers".to_owned()]));

        let long = Container { image: "i".repeat(MAX_NAME_BYTES), ..Container::default() };
        let many = with_containers(Report::default(), Some(vec![long; MAX_CONTAINERS + 1]));
        let sent = decode_report(&encoded(many).unwrap()).unwrap();
        assert!(sent.truncated && sent.containers.is_some_and(|all| !all.is_empty()));
    }

    #[tokio::test]
    async fn losing_the_way_to_docker_ends_the_work() {
        let gone = async || Err(io::Error::other("gone"));
        assert!(work(gone, |_| Ok(())).await.is_err());
    }

    #[test]
    fn a_report_too_long_to_send_loses_sockets_and_says_so() {
        let socket = Listening { protocol: Protocol::Tcp, local: "\"".repeat(MAX_NAME_BYTES) };
        let report = Report { listening: vec![socket; MAX_LISTENING], ..Report::default() };
        let bytes = encoded(report).unwrap();
        assert!(bytes.len() <= MAX_REPORT_BYTES);
        assert!(decode_report(&bytes).unwrap().truncated);
    }
}
