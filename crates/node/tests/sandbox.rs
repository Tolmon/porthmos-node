//! What a module cannot do once it has shut itself in. The module is the `probe` example, started the way
//! systemd would start it but with no unit around it: this is Landlock and seccomp alone.

use std::{
    env, fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::{
        fd::OwnedFd,
        linux::net::SocketAddrExt,
        unix::{
            fs::DirBuilderExt,
            net::{SocketAddr, UnixDatagram, UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

/// Cargo builds examples in the profile's folder, somewhere above the test binary; `PROBE` names it where
/// the test is run elsewhere.
fn probe() -> PathBuf {
    env::var_os("PROBE").map(PathBuf::from).unwrap_or_else(|| {
        let test = env::current_exe().unwrap();
        let found = test.ancestors().map(|folder| folder.join("examples/probe")).find(|path| path.is_file());
        found.expect("the probe example is built")
    })
}

struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_module_reaches_its_own_folder_and_nothing_of_the_node_or_the_network() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in ["node", "node-key", "own", "other"] {
        fs::DirBuilder::new().mode(0o700).create(root.join(name)).unwrap();
    }
    for name in ["node-key/node.key", "node/node.db", "node/audit.jsonl", "other/file"] {
        fs::write(root.join(name), "kept").unwrap();
    }
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _node = UnixListener::bind(root.join("node.sock")).unwrap();
    let _datagram = UnixDatagram::bind(root.join("datagram.sock")).unwrap();
    let systemd = UnixDatagram::bind(root.join("notify.sock")).unwrap();
    systemd.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let module = UnixListener::bind(root.join("module.sock")).unwrap();

    let mut command = Command::new(probe());
    command.env_clear().env("PATH", "/usr/bin:/bin");
    command.env("STATE_DIRECTORY", root.join("own")).env("NOTIFY_SOCKET", root.join("notify.sock"));
    command.env("PROBE_NODE", root.join("node")).env("PROBE_OTHER", root.join("other"));
    command.env("PROBE_SOCKET", root.join("node.sock")).env("PROBE_DATAGRAM", root.join("datagram.sock"));
    command.env("PROBE_PORT", tcp.local_addr().unwrap().port().to_string());
    command.stdin(Stdio::from(OwnedFd::from(module)));
    let _module = Kill(command.spawn().expect("the probe example is built"));

    let node = UnixStream::connect(root.join("module.sock")).unwrap();
    node.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut to_module = node.try_clone().unwrap();
    let mut lines = BufReader::new(node).lines().map(Result::unwrap);
    assert!(lines.any(|line| line.contains("probe.done")), "the module reported nothing");

    let report = fs::read_to_string(root.join("own/report")).unwrap();
    let worked: Vec<&str> = report.lines().filter_map(|line| line.strip_prefix("true ")).collect();
    assert_eq!(worked, ["use its own folder", "make a folder in its own", "run a program"], "{report}");

    // Events reach a confined module, and its own go out.
    to_module.write_all(b"{\"source\":\"test\",\"kind\":\"probe.echo\",\"about\":\"hello\"}\n").unwrap();
    assert!(lines.any(|line| line.contains("probe.echoed") && line.contains("hello")));

    let mut told = [0; 64];
    for expected in ["READY=1", "WATCHDOG=1"] {
        let length = systemd.recv(&mut told).unwrap();
        assert_eq!(&told[..length], expected.as_bytes());
    }
}

#[test]
fn a_loopback_module_reaches_its_ports_and_opens_no_other_socket() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in ["own", "other"] {
        fs::DirBuilder::new().mode(0o700).create(root.join(name)).unwrap();
    }
    fs::write(root.join("other/file"), "kept").unwrap();
    let listed = TcpListener::bind("127.0.0.1:0").unwrap();
    let unlisted = TcpListener::bind("127.0.0.1:0").unwrap();
    let _node = UnixListener::bind(root.join("node.sock")).unwrap();
    let _systemd = UnixDatagram::bind(root.join("notify.sock")).unwrap();
    let module = UnixListener::bind(root.join("module.sock")).unwrap();

    let mut command = Command::new(probe());
    command.arg("loopback").env_clear();
    command.env("STATE_DIRECTORY", root.join("own")).env("NOTIFY_SOCKET", root.join("notify.sock"));
    command.env("PROBE_OTHER", root.join("other")).env("PROBE_SOCKET", root.join("node.sock"));
    command.env("PROBE_PORT", listed.local_addr().unwrap().port().to_string());
    command.env("PROBE_OTHER_PORT", unlisted.local_addr().unwrap().port().to_string());
    command.stdin(Stdio::from(OwnedFd::from(module)));
    let _module = Kill(command.spawn().expect("the probe example is built"));

    let node = UnixStream::connect(root.join("module.sock")).unwrap();
    node.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut lines = BufReader::new(node).lines().map(Result::unwrap);
    assert!(lines.any(|line| line.contains("probe.done")), "the module reported nothing");
    let report = fs::read_to_string(root.join("own/report")).unwrap();
    let worked: Vec<&str> = report.lines().filter_map(|line| line.strip_prefix("true ")).collect();
    assert_eq!(worked, ["connect to its port"], "{report}");
}

#[test]
fn a_module_not_started_by_systemd_does_not_run() {
    let status = Command::new(probe()).env_clear().stdin(Stdio::null()).status().unwrap();
    assert!(!status.success());
}

#[test]
fn a_logs_module_runs_journalctl_and_of_proc_reads_only_the_boot_id() {
    outbound("logs", &["read the boot id", "run journalctl"]);
}

#[test]
fn a_module_with_outbound_access_connects_out_and_takes_no_port() {
    outbound("outbound", &["connect over TCP", "resolve a name"]);
}

#[test]
fn a_fetching_module_may_also_run_ssh_with_a_key_in_its_folder_in_memory() {
    let also = ["read the user names", "use the folder in memory", "run ssh"];
    outbound("fetch", &[&["connect over TCP", "resolve a name"][..], &also].concat());
}

fn outbound(mode: &str, may: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in ["own", "other", "runtime"] {
        fs::DirBuilder::new().mode(0o700).create(root.join(name)).unwrap();
    }
    fs::write(root.join("other/file"), "kept").unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _node = UnixListener::bind(root.join("node.sock")).unwrap();
    let abstracted = format!("porthmos-probe-{}-{mode}", std::process::id());
    let _abstract = UnixListener::bind_addr(&SocketAddr::from_abstract_name(&abstracted).unwrap()).unwrap();
    let _systemd = UnixDatagram::bind(root.join("notify.sock")).unwrap();
    let module = UnixListener::bind(root.join("module.sock")).unwrap();

    let mut command = Command::new(probe());
    command.arg(mode).env_clear().env("PATH", "/usr/bin:/bin");
    command.env("RUNTIME_DIRECTORY", root.join("runtime"));
    command.env("STATE_DIRECTORY", root.join("own")).env("NOTIFY_SOCKET", root.join("notify.sock"));
    command.env("PROBE_OTHER", root.join("other")).env("PROBE_SOCKET", root.join("node.sock"));
    command.env("PROBE_PORT", tcp.local_addr().unwrap().port().to_string()).env("PROBE_ABSTRACT", abstracted);
    command.stdin(Stdio::from(OwnedFd::from(module)));
    let _module = Kill(command.spawn().expect("the probe example is built"));

    let node = UnixStream::connect(root.join("module.sock")).unwrap();
    node.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut lines = BufReader::new(node).lines().map(Result::unwrap);
    assert!(lines.any(|line| line.contains("probe.done")), "the module reported nothing");

    let report = fs::read_to_string(root.join("own/report")).unwrap();
    let worked: Vec<&str> = report.lines().filter_map(|line| line.strip_prefix("true ")).collect();
    assert_eq!(worked, may, "{report}");
}
