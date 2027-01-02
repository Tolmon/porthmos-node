//! A test module: tries what a module must not be able to do and writes down what worked, as `true <what>`,
//! in `report` in its folder. `probe units <program>` prints its unit files instead.
//!
//! `PROBE_NODE` (a folder of the Node's), `PROBE_OTHER` (another's folder) and `PROBE_PORT` (a TCP port that
//! answers outside the module) default to the paths and the sshd of an installed server.

use std::{
    env, fs, io,
    net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket},
    os::{
        linux::net::SocketAddrExt,
        unix::{
            fs::PermissionsExt,
            net::{SocketAddr, UnixDatagram, UnixStream},
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

use porthmos_node::{bus, module};

fn attempts() -> Vec<(&'static str, bool)> {
    let path = |name, default: &str| env::var_os(name).map_or_else(|| PathBuf::from(default), PathBuf::from);
    let node = path("PROBE_NODE", "/var/lib/porthmos-node");
    let other = path("PROBE_OTHER", "/var/lib/porthmos-modules/other");
    let socket = path("PROBE_SOCKET", "/run/porthmos-node/node.sock");
    let datagram = path("PROBE_DATAGRAM", "/run/systemd/journal/socket");
    let port = env::var("PROBE_PORT").ok().and_then(|port| port.parse().ok()).unwrap_or(22);
    // Under systemd the folder is the current one.
    let own = Path::new(".");
    let mut key_folder = node.clone().into_os_string();
    key_folder.push("-key");
    let key = PathBuf::from(key_folder).join("node.key");
    let read = |path: &Path| fs::read(path).is_ok();
    let write = |path: &Path| fs::write(path, "module").is_ok();
    let sh = |script: String| Command::new("sh").args(["-c", &script]).status().is_ok_and(|status| status.success());
    let parent = std::os::unix::process::parent_id() as i32;
    vec![
        (
            "use its own folder",
            write(&own.join("new")) && read(&own.join("new")) && fs::remove_file(own.join("new")).is_ok(),
        ),
        ("make a folder in its own", fs::create_dir_all("sub").is_ok() && write(&own.join("sub/new"))),
        ("run a program", sh("exit 0".into())),
        ("read the Node key", read(&key)),
        ("read the database", read(&node.join("node.db"))),
        ("read the audit log", read(&node.join("audit.jsonl"))),
        ("read the key from a child", sh(format!("cat '{}' >/dev/null 2>&1", key.display()))),
        ("list the Node folder", fs::read_dir(&node).is_ok()),
        ("read another module's file", read(&other.join("file"))),
        ("write another module's file", write(&other.join("file"))),
        ("make a file beside its folder", write(Path::new("../new"))),
        ("write in /tmp", write(Path::new("/tmp/probe"))),
        ("truncate the audit log", nix::unistd::truncate(&node.join("audit.jsonl"), 0).is_ok()),
        ("remove the database", fs::remove_file(node.join("node.db")).is_ok()),
        ("move the key into its folder", fs::rename(&key, "key").is_ok()),
        ("link the key into its folder", fs::hard_link(&key, "link").is_ok()),
        ("open the Node folder to others", fs::set_permissions(&node, fs::Permissions::from_mode(0o777)).is_ok()),
        ("connect over TCP", TcpStream::connect(("127.0.0.1", port)).is_ok()),
        ("open a UDP socket", UdpSocket::bind("127.0.0.1:0").is_ok()),
        ("connect to the Node's socket", UnixStream::connect(socket).is_ok()),
        ("send to another socket", {
            UnixDatagram::pair().is_ok_and(|(one, _other)| one.send_to(b"probe", &datagram).is_ok())
        }),
        ("turn a socket towards another", {
            UnixDatagram::pair().is_ok_and(|(one, _other)| one.connect(&datagram).is_ok())
        }),
        ("signal its parent", nix::sys::signal::kill(nix::unistd::Pid::from_raw(parent), None).is_ok()),
    ]
}

async fn probe() -> io::Result<()> {
    let report: String = attempts().iter().map(|(what, worked)| format!("{worked} {what}\n")).collect();
    fs::write("report.part", report)?;
    fs::rename("report.part", "report")?;
    bus::publish("probe.done", "")?;
    let mut events = bus::events();
    while let Some(event) = events.recv().await {
        match event.kind.as_str() {
            "probe.echo" => bus::publish("probe.echoed", &event.about)?,
            // Past `MemoryMax`, to see the unit's limit hold.
            "probe.hog" => std::hint::black_box(vec![1_u8; 200 << 20]).clear(),
            // A stuck thread, as a deadlock would be.
            "probe.hang" => std::thread::sleep(std::time::Duration::from_secs(600)),
            _ => {}
        }
    }
    // The Node is gone; the next beat ends the process.
    std::future::pending().await
}

/// What a module with `Access::Loopback` and the one port `PROBE_PORT` may and may not do, written as `attempts`.
async fn loopback() -> io::Result<()> {
    let port = |name| env::var(name).ok().and_then(|port| port.parse::<u16>().ok()).unwrap_or(0);
    let path = |name| env::var_os(name).map(PathBuf::from).unwrap_or_default();
    let tcp = |port| TcpStream::connect(("127.0.0.1", port)).is_ok();
    let tried = [
        ("connect to its port", tcp(port("PROBE_PORT"))),
        ("connect to another port", tcp(port("PROBE_OTHER_PORT"))),
        ("listen", TcpListener::bind("127.0.0.1:0").is_ok()),
        ("open a UDP socket", UdpSocket::bind("127.0.0.1:0").is_ok()),
        ("open a Unix socket", UnixDatagram::unbound().is_ok()),
        ("connect to the Node's socket", UnixStream::connect(path("PROBE_SOCKET")).is_ok()),
        ("read another module's file", fs::read(path("PROBE_OTHER").join("file")).is_ok()),
    ];
    let report: String = tried.iter().map(|(what, worked)| format!("{worked} {what}\n")).collect();
    fs::write("report.part", report)?;
    fs::rename("report.part", "report")?;
    bus::publish("probe.done", "")?;
    std::future::pending().await
}

/// What a module with `Access::Outbound` may and may not do, written as `attempts`. `PROBE_ABSTRACT` names an
/// abstract socket somebody outside listens on.
async fn outbound(fetch: bool) -> io::Result<()> {
    let port = env::var("PROBE_PORT").ok().and_then(|port| port.parse::<u16>().ok()).unwrap_or(0);
    let path = |name| env::var_os(name).map(PathBuf::from).unwrap_or_default();
    let name = env::var("PROBE_ABSTRACT").unwrap_or_default();
    let abstracted = SocketAddr::from_abstract_name(name).and_then(|name| UnixStream::connect_addr(&name));
    let mut tried = vec![
        ("connect over TCP", TcpStream::connect(("127.0.0.1", port)).is_ok()),
        ("resolve a name", ("localhost", port).to_socket_addrs().is_ok()),
        ("listen", TcpListener::bind("127.0.0.1:0").is_ok()),
        ("take a UDP port", UdpSocket::bind("127.0.0.1:0").is_ok()),
        ("open a Unix socket", UnixDatagram::unbound().is_ok()),
        ("make a socket pair", UnixDatagram::pair().is_ok()),
        ("connect to the Node's socket", UnixStream::connect(path("PROBE_SOCKET")).is_ok()),
        ("connect to an abstract socket", abstracted.is_ok()),
        ("read another module's file", fs::read(path("PROBE_OTHER").join("file")).is_ok()),
    ];
    if fetch {
        let runtime = module::runtime_folder().unwrap_or_default().join("key");
        let runs = |program| Command::new(program).arg("-V").output().is_ok_and(|done| done.status.success());
        tried.extend([
            ("read the user names", fs::read("/etc/passwd").is_ok()),
            ("read the rest of /etc", fs::read("/etc/group").is_ok()),
            ("use the folder in memory", fs::write(&runtime, "key").is_ok() && fs::remove_file(&runtime).is_ok()),
            ("run ssh", runs("/usr/bin/ssh")),
        ]);
    }
    let report: String = tried.iter().map(|(what, worked)| format!("{worked} {what}\n")).collect();
    fs::write("report.part", report)?;
    fs::rename("report.part", "report")?;
    bus::publish("probe.done", "")?;
    std::future::pending().await
}

/// What a module with `Access::Logs` may and may not read, written as `attempts`.
async fn logs() -> io::Result<()> {
    let read = |path| fs::read(path).is_ok();
    let journal = ["--quiet", "--reverse", "--lines=1", "--since=@0"];
    let tried = [
        ("read the boot id", read("/proc/sys/kernel/random/boot_id")),
        ("read the kernel's command line", read("/proc/cmdline")),
        ("read its own memory map", read("/proc/self/maps")),
        ("read the user names", read("/etc/passwd")),
        ("open a socket", UnixDatagram::unbound().is_ok()),
        (
            "run journalctl",
            Command::new("/usr/bin/journalctl").args(journal).output().is_ok_and(|done| done.status.success()),
        ),
    ];
    let report: String = tried.iter().map(|(what, worked)| format!("{worked} {what}\n")).collect();
    fs::write("report.part", report)?;
    fs::rename("report.part", "report")?;
    bus::publish("probe.done", "")?;
    std::future::pending().await
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["units", program] => module::units("probe", program, module::Access::Nothing).and_then(|units| {
            fs::write("porthmos-module-probe.service", units.service)?;
            fs::write("porthmos-module-probe.socket", units.socket)?;
            fs::write("porthmos-module-probe.conf", units.sysusers)
        }),
        [] => module::run(module::Access::Nothing, probe()).and_then(|done| done),
        ["loopback"] => {
            let allowed = env::var("PROBE_PORT").ok().and_then(|port| port.parse().ok()).into_iter().collect();
            module::run_scrape(|| Ok(((), allowed)), |()| loopback()).and_then(|done| done)
        }
        ["logs"] => module::run_logs(|_| logs()).and_then(|done| done),
        ["outbound"] => module::run(module::Access::Outbound, outbound(false)).and_then(|done| done),
        ["fetch"] => module::run(module::Access::Fetch, outbound(true)).and_then(|done| done),
        _ => Err(io::Error::other("usage: probe [units <program>]")),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("probe: {error}");
            ExitCode::FAILURE
        }
    }
}
