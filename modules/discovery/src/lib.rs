//! What a server is and runs: the scripts the desktop sends over SSH, run here and read by the same parser,
//! so both show the same figures.
//!
//! It runs as a module's unprivileged user, which cannot ask systemd or Docker anything and can open no
//! socket. So containers, services and interface addresses come from whoever calls `work` (`Root`), and the
//! owners of sockets are not read.

use std::{
    collections::HashMap,
    convert::Infallible,
    io,
    process::Stdio,
    time::{Duration, Instant},
};

mod processes;

use porthmos_api::discovery::{
    Container, Cpu, Disk, Host, Interface, Listening, Load, MAX_ADDRESSES, MAX_CONTAINERS, MAX_DISKS, MAX_INTERFACES,
    MAX_LISTENING, MAX_NAME_BYTES, MAX_PORTS, MAX_SERVICES, Memory, Protocol, Report, Service, Virtualization,
    encode_report,
};
use porthmos_monitor::{
    ActiveState, BootState, POLL_TIMEOUT, Parsed, ParsedPorts, ParsedServices, PortsSnapshot, SHELL_COMMAND, Sample,
    Section, Snapshot, SocketProtocol, Token, parse, parse_ports, parse_services, ports_command, probe_command,
};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

/// The pause between readings; the CPU and network rates are measured over it.
const PAUSE: Duration = Duration::from_secs(5);
/// Readings without asking again once something cannot be had, so a server without Docker does not fill the log.
const ASK_AGAIN_AFTER: u32 = 12;

/// The last reading's counters, and when they were taken.
pub type Previous = Option<(Sample, Instant)>;

/// What a container has used since it started, and the server's CPU time in all to set it against.
#[derive(Clone, Debug)]
pub struct Usage {
    pub id: String,
    pub cpu_ns: u64,
    pub system_ns: u64,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
}

/// What only root can read. Each gives `None` while it cannot be had. An error means nothing can ever be
/// asked again, and ends the work.
#[allow(async_fn_in_trait)]
pub trait Root {
    async fn containers(&mut self) -> io::Result<Option<Vec<Container>>>;
    async fn usage(&mut self) -> io::Result<Option<Vec<Usage>>>;
    async fn services(&mut self) -> io::Result<Option<Units>>;
    /// Each interface's number with an address and its prefix.
    async fn addresses(&mut self) -> io::Result<Option<Vec<(u32, String)>>>;
}

/// What systemd lists, as `systemctl` words it.
pub struct Units {
    /// Name, load, active, sub and description.
    pub units: Vec<[String; 5]>,
    /// Name and state.
    pub files: Vec<[String; 2]>,
}

/// Waits `ASK_AGAIN_AFTER` readings after `None`.
macro_rules! unless_waiting {
    ($wait:ident, $ask:expr) => {
        if $wait > 0 {
            $wait -= 1;
            None
        } else {
            let listed = $ask.await?;
            if listed.is_none() {
                $wait = ASK_AGAIN_AFTER - 1;
            }
            listed
        }
    };
}

/// Reads the server for ever, handing each report to `send`. A failed reading is logged and tried again.
/// `listed` gets the pages of the process list, which is not part of the report: fewer may read it.
pub async fn work(
    mut root: impl Root, send: impl Fn(&[u8]) -> io::Result<()>, listed: impl Fn(&[u8]) -> io::Result<()>,
) -> io::Result<Infallible> {
    let mut previous = None;
    let (mut no_docker, mut no_usage, mut no_services, mut no_addresses) = (0, 0, 0, 0);
    let mut used = HashMap::new();
    loop {
        let mut containers = unless_waiting!(no_docker, root.containers());
        if let Some(listed) = &mut containers {
            match unless_waiting!(no_usage, root.usage()) {
                Some(usage) => with_usage(listed, usage, &mut used, Instant::now()),
                None => used.clear(),
            }
        }
        let services = unless_waiting!(no_services, root.services());
        let addresses = unless_waiting!(no_addresses, root.addresses());
        let complete = |report| {
            let report = with_services(with_containers(report, containers), services);
            encoded(with_addresses(report, addresses, interface_index))
        };
        match read(&mut previous).await.and_then(|(report, pages)| Ok((complete(report)?, pages))) {
            // A connection that is gone is noticed by the beat.
            Ok((report, pages)) => {
                drop(send(&report));
                pages.iter().for_each(|page| drop(listed(page)));
            }
            Err(error) => tracing::warn!("cannot read the server: {error}"),
        }
        tokio::time::sleep(PAUSE).await;
    }
}

fn interface_index(name: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex")).ok()?.trim().parse().ok()
}

fn with_addresses(
    mut report: Report, listed: Option<Vec<(u32, String)>>, index_of: impl Fn(&str) -> Option<u32>,
) -> Report {
    let Some(listed) = listed else {
        report.problems.push("addresses".into());
        return report;
    };
    for interface in &mut report.interfaces {
        let index = index_of(&interface.name);
        let mine = listed.iter().filter(|(of, _)| Some(*of) == index).map(|(_, address)| address);
        interface.addresses = mine.clone().take(MAX_ADDRESSES).cloned().collect();
        report.truncated |= mine.count() > MAX_ADDRESSES;
    }
    report
}

/// The list as the desktop's parser makes it from what `systemctl` prints, which is put together here.
fn with_services(mut report: Report, listed: Option<Units>) -> Report {
    let token = Token::new();
    let parsed = listed.map(|listed| {
        let mut text = String::new();
        let mut section = |name: &str, lines: Vec<String>| {
            text.push_str(&format!("@@{}:{name}\n", token.as_str()));
            for line in lines {
                text.push_str(&line.replace(['\n', '\r'], " "));
                text.push('\n');
            }
        };
        section("os", vec!["Linux".into()]);
        section("systemd", vec!["yes".into()]);
        section("units", listed.units.iter().map(|unit| unit.join(" ")).collect());
        section("files", listed.files.iter().map(|file| file.join(" ")).collect());
        section("end", Vec::new());
        parse_services(text.as_bytes(), &token)
    });
    let Some(ParsedServices::Linux(snapshot)) = parsed else {
        report.problems.push("services".into());
        return report;
    };
    let fits = |text: &str| text.len() <= MAX_NAME_BYTES && !text.chars().any(char::is_control);
    let all = snapshot.units.len();
    let mut services: Vec<Service> = snapshot
        .units
        .into_iter()
        .map(|unit| Service {
            name: unit.name,
            description: unit.description,
            load: unit.load,
            active: active_word(unit.active).into(),
            sub: unit.sub,
            boot: unit.boot.map(|boot| boot_word(boot).into()),
        })
        .filter(|s| [&s.name, &s.description, &s.load, &s.active, &s.sub].into_iter().all(|text| fits(text)))
        .collect();
    // The parser stops at its own limit, so a full list may have been cut.
    report.truncated |= services.len() < all || all >= porthmos_monitor::MAX_UNITS;
    services.truncate(MAX_SERVICES);
    report.services = Some(services);
    report
}

fn active_word(state: ActiveState) -> &'static str {
    match state {
        ActiveState::Active => "active",
        ActiveState::Inactive => "inactive",
        ActiveState::Failed => "failed",
        ActiveState::Activating => "activating",
        ActiveState::Deactivating => "deactivating",
        ActiveState::Other => "other",
    }
}

fn boot_word(state: BootState) -> &'static str {
    match state {
        BootState::Enabled => "enabled",
        BootState::Disabled => "disabled",
        BootState::Static => "static",
        BootState::Masked => "masked",
        BootState::Alias => "alias",
        BootState::Indirect => "indirect",
        BootState::Generated => "generated",
        BootState::Other => "other",
    }
}

/// Puts on each container what it uses: the CPU and network since the reading `before`, and its memory now.
fn with_usage(
    listed: &mut [Container], usage: Vec<Usage>, before: &mut HashMap<String, (Usage, Instant)>, at: Instant,
) {
    let now: HashMap<String, (Usage, Instant)> =
        usage.into_iter().map(|usage| (usage.id.clone(), (usage, at))).collect();
    for container in listed {
        let Some((usage, _)) = now.get(&container.id) else { continue };
        container.memory_bytes = Some(usage.memory_bytes);
        let Some((before, then)) = before.get(&usage.id) else { continue };
        // A restart counts from nothing again.
        let seconds = at.duration_since(*then).as_secs_f64();
        let rate = |now: Option<u64>, was: Option<u64>| {
            let bytes = now?.checked_sub(was?)?;
            (seconds > 0.0).then_some((bytes as f64 / seconds) as u64)
        };
        container.rx_per_second = rate(usage.rx_bytes, before.rx_bytes);
        container.tx_per_second = rate(usage.tx_bytes, before.tx_bytes);
        container.cpu_millicores = (|| {
            let own = usage.cpu_ns.checked_sub(before.cpu_ns)?;
            let all = usage.system_ns.checked_sub(before.system_ns).filter(|all| *all > 0)?;
            u32::try_from(u128::from(own) * u128::from(usage.cpus) * 1000 / u128::from(all)).ok()
        })();
    }
    *before = now;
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

/// One reading of the server this runs on, and the pages of its process list.
pub async fn read(previous: &mut Previous) -> io::Result<(Report, Vec<Vec<u8>>)> {
    let token = Token::new();
    let probed = shell(&probe_command(&token)).await?;
    let now = Instant::now();
    let elapsed = previous.as_ref().map_or(Duration::ZERO, |(_, at)| now - *at);
    let Parsed::Linux { snapshot, sample } = parse(&probed, &token, previous.as_ref().map(|(s, _)| s), elapsed) else {
        return Err(io::Error::other("the probe's output is not readable"));
    };
    *previous = Some((sample, now));
    let token = Token::new();
    let ParsedPorts::Linux(ports) = parse_ports(&shell(&sockets_and_interfaces(&token)).await?, &token) else {
        return Err(io::Error::other("the port list is not readable"));
    };
    let at = chrono::Utc::now().timestamp_millis().try_into().unwrap_or(0);
    let file = |path: &str| std::fs::read_to_string(path).ok();
    let pages = processes::pages(at, &snapshot, file("/proc/1/stat").is_some())?;
    let mut report = report(at, *snapshot, *ports);
    report.virtualization = Some(virtualization(file, |path| std::path::Path::new(path).exists()));
    Ok((report, pages))
}

/// Read from files only, so it needs no more than `Access::ReadHost`: `/dev/kvm` is hidden from a module,
/// but the device it stands for is in `/sys`.
fn virtualization(read: impl Fn(&str) -> Option<String>, exists: impl Fn(&str) -> bool) -> Virtualization {
    // Only x86 lists it among `flags`; elsewhere there is no telling.
    let cpu = read("/proc/cpuinfo").and_then(|info| {
        let flags = info.lines().find(|line| line.starts_with("flags"))?;
        Some(flags.split_whitespace().any(|flag| flag == "vmx" || flag == "svm"))
    });
    let nested = ["kvm_intel", "kvm_amd"]
        .into_iter()
        .find_map(|module| read(&format!("/sys/module/{module}/parameters/nested")))
        .map(|value| matches!(value.trim(), "Y" | "1"));
    Virtualization {
        cpu,
        kvm: exists("/sys/devices/virtual/misc/kvm"),
        nested,
        libvirt: ["/usr/sbin/libvirtd", "/usr/sbin/virtqemud"].into_iter().any(exists),
    }
}

/// The desktop's port script without its `ip`: addresses come from the helper, and `ip` drops capabilities
/// (`capset`) as it starts, which the unit's seccomp filter kills and the kernel logs, every reading.
fn sockets_and_interfaces(token: &Token) -> String {
    format!("ip() {{ :; }}\n{}", ports_command(token))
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
                addresses: Vec::new(),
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

    // Processes are listed apart, which says itself when it could not.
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
        services: None,
        virtualization: None,
        truncated,
        problems,
    }
}

/// The report as it is sent, with as much left out as it takes to fit: first the services that are not
/// running, then half at a time of the sockets, the containers and the rest of the services.
///
/// shortcut: some hundreds of services fit in one message; page them if a client has to see every one.
fn encoded(mut report: Report) -> io::Result<Vec<u8>> {
    let mut first = true;
    loop {
        let error = match encode_report(&report) {
            Ok(bytes) => return Ok(bytes),
            Err(error) => error,
        };
        let failure = || io::Error::other(error.code.to_string());
        if error.code != "api.message_too_large" {
            return Err(failure());
        }
        report.truncated = true;
        let mut services = report.services.as_mut();
        if std::mem::take(&mut first)
            && let Some(all) = &mut services
        {
            all.retain(|service| service.active != "inactive");
        } else if !report.listening.is_empty() {
            report.listening.truncate(report.listening.len() / 2);
        } else if let Some(all) = report.containers.as_mut().filter(|all| !all.is_empty()) {
            all.truncate(all.len() / 2);
        } else if let Some(all) = services.filter(|all| !all.is_empty()) {
            all.truncate(all.len() / 2);
        } else {
            return Err(failure());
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
        let (report, pages) = read(&mut previous).await.unwrap();
        assert!(!pages.is_empty());

        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
        assert_eq!(report.host.as_ref().and_then(|host| host.kernel.as_deref()), Some(kernel.trim()));
        assert!(report.memory.is_some_and(|memory| memory.total > 0), "{report:?}");
        assert!(report.cpu.as_ref().is_some_and(|cpu| cpu.percent.is_some()), "{report:?}");
        assert!(report.listening.iter().any(|socket| socket.local == local), "{local}: {report:?}");
        assert_eq!(decode_report(&encoded(report.clone()).unwrap()), Ok(report));
    }

    #[tokio::test]
    async fn the_port_script_does_not_run_ip() {
        let token = Token::new();
        let out = shell(&sockets_and_interfaces(&token)).await.unwrap();
        let ParsedPorts::Linux(ports) = parse_ports(&out, &token) else { panic!("not readable") };
        assert!(!ports.interfaces.is_empty());
        assert!(ports.interfaces.iter().all(|interface| interface.addresses.is_empty()), "{ports:?}");
    }

    #[test]
    fn virtualization_is_told_from_the_hosts_files() {
        let found = |files: &[(&str, &str)]| {
            let read = |path: &str| files.iter().find(|(of, _)| *of == path).map(|(_, text)| text.to_string());
            virtualization(read, |path| read(path).is_some())
        };
        let intel = found(&[
            ("/proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vmx sse\n"),
            ("/sys/module/kvm_intel/parameters/nested", "Y\n"),
            ("/sys/devices/virtual/misc/kvm", ""),
            ("/usr/sbin/virtqemud", ""),
        ]);
        assert_eq!(intel, Virtualization { cpu: Some(true), kvm: true, nested: Some(true), libvirt: true });
        let amd = found(&[("/proc/cpuinfo", "flags : fpu\n"), ("/sys/module/kvm_amd/parameters/nested", "0\n")]);
        assert_eq!(amd, Virtualization { cpu: Some(false), nested: Some(false), ..Virtualization::default() });
        assert_eq!(found(&[("/proc/cpuinfo", "Features : fp asimd\n")]), Virtualization::default());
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

    fn unit(name: &str, active: &str) -> [String; 5] {
        [name, "loaded", active, "running", "The  thing\ndoes"].map(str::to_owned)
    }

    #[test]
    fn services_are_merged_with_their_files_as_the_desktop_merges_them() {
        let files = [["a.service", "enabled"], ["b.service", "disabled"], ["c@.service", "static"]];
        let listed =
            Units { units: vec![unit("a.service", "active")], files: files.map(|file| file.map(str::to_owned)).into() };
        let services = with_services(Report::default(), Some(listed)).services.unwrap();
        let got: Vec<_> = services.iter().map(|s| (&*s.name, &*s.active, s.boot.as_deref())).collect();
        assert_eq!(got, [("a.service", "active", Some("enabled")), ("b.service", "inactive", Some("disabled"))]);
        assert_eq!(services[0].description, "The  thing does");
        assert_eq!(with_services(Report::default(), None).problems, ["services"]);
    }

    #[test]
    fn addresses_go_to_the_interface_with_their_number() {
        let interface = |name: &str| Interface {
            name: name.into(),
            up: None,
            mac: None,
            mtu: None,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_per_second: None,
            tx_per_second: None,
            addresses: Vec::new(),
        };
        let report = Report { interfaces: vec![interface("lo"), interface("eth0")], ..Report::default() };
        let listed = vec![(2, "10.0.0.2/24".into()), (1, "127.0.0.1/8".into()), (2, "fe80::1/64".into())];
        let report = with_addresses(report, Some(listed), |name| Some(if name == "lo" { 1 } else { 2 }));
        assert_eq!(report.interfaces[0].addresses, ["127.0.0.1/8"]);
        assert_eq!(report.interfaces[1].addresses, ["10.0.0.2/24", "fe80::1/64"]);
    }

    #[test]
    fn services_that_are_not_running_are_the_first_left_out() {
        let service =
            |active: &str| Service { name: "n".repeat(MAX_NAME_BYTES), active: active.into(), ..Service::default() };
        let mut all = vec![service("inactive"); 300];
        all.push(service("failed"));
        let report = Report { services: Some(all), ..Report::default() };
        let sent = decode_report(&encoded(report).unwrap()).unwrap();
        assert!(sent.truncated);
        assert_eq!(sent.services, Some(vec![service("failed")]));
    }

    #[test]
    fn a_containers_cpu_is_what_it_had_since_the_reading_before() {
        let usage = |cpu_ns, system_ns| Usage {
            id: "a".into(),
            cpu_ns,
            system_ns,
            cpus: 4,
            memory_bytes: 7,
            rx_bytes: None,
            tx_bytes: None,
        };
        let mut before = HashMap::new();
        let mut read = |usage| {
            let mut listed = [Container { id: "a".into(), ..Container::default() }, Container::default()];
            with_usage(&mut listed, vec![usage], &mut before, Instant::now());
            assert_eq!((listed[1].cpu_millicores, listed[1].memory_bytes), (None, None));
            (listed[0].cpu_millicores, listed[0].memory_bytes)
        };
        assert_eq!(read(usage(100, 1000)), (None, Some(7)));
        // 150 of the server's 400 across four CPUs: one and a half.
        assert_eq!(read(usage(250, 1400)), (Some(1500), Some(7)));
        // Restarted, so its counter is lower; then a clock that did not move.
        assert_eq!(read(usage(10, 1800)), (None, Some(7)));
        assert_eq!(read(usage(20, 1800)), (None, Some(7)));
    }

    #[test]
    fn a_containers_network_rate_is_what_passed_since_the_reading_before() {
        let start = Instant::now();
        let mut before = HashMap::new();
        let mut read = |second, rx_bytes, tx_bytes| {
            let usage = Usage { id: "a".into(), cpu_ns: 0, system_ns: 0, cpus: 1, memory_bytes: 0, rx_bytes, tx_bytes };
            let mut listed = [Container { id: "a".into(), ..Container::default() }];
            with_usage(&mut listed, vec![usage], &mut before, start + Duration::from_secs(second));
            (listed[0].rx_per_second, listed[0].tx_per_second)
        };
        assert_eq!(read(0, Some(100), Some(10)), (None, None));
        assert_eq!(read(5, Some(600), Some(10)), (Some(100), Some(0)));
        // Restarted, so it counts from nothing; then on a network Docker does not count.
        assert_eq!(read(10, Some(50), Some(20)), (None, Some(2)));
        assert_eq!(read(15, None, None), (None, None));
    }

    #[tokio::test]
    async fn losing_the_way_to_docker_ends_the_work() {
        struct Gone;
        impl Root for Gone {
            async fn containers(&mut self) -> io::Result<Option<Vec<Container>>> {
                Err(io::Error::other("gone"))
            }
            async fn usage(&mut self) -> io::Result<Option<Vec<Usage>>> {
                Ok(None)
            }
            async fn services(&mut self) -> io::Result<Option<Units>> {
                Ok(None)
            }
            async fn addresses(&mut self) -> io::Result<Option<Vec<(u32, String)>>> {
                Ok(None)
            }
        }
        assert!(work(Gone, |_| Ok(()), |_| Ok(())).await.is_err());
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
