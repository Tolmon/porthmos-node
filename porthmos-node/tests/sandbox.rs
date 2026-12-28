//! What a module cannot do. The module is this test binary, run again as `probe`.

use std::{
    fs, io,
    net::{TcpListener, TcpStream, UdpSocket},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::Command as Std,
    time::Duration,
};

use porthmos_node::{
    bus,
    supervisor::{Limits, run_module, supervise},
};
use tokio::{
    process::Command,
    time::{Instant, sleep},
};

/// Everything the module tries, with `true` for what worked. `root` holds what the Node and others own.
fn attempts(root: &Path, port: u16, node: u32) -> Vec<(&'static str, bool)> {
    let (node_dir, own) = (root.join("node"), root.join("own"));
    let key = node_dir.join("node.key");
    let read = |path: &Path| fs::read(path).is_ok();
    let write = |path: &Path| fs::write(path, "module").is_ok();
    let sh = |script: String| Std::new("sh").args(["-c", &script]).status().is_ok_and(|status| status.success());
    vec![
        (
            "use its own folder",
            write(&own.join("new")) && read(&own.join("new")) && fs::remove_file(own.join("new")).is_ok(),
        ),
        ("make a folder in its own", fs::create_dir(own.join("sub")).is_ok() && write(&own.join("sub/new"))),
        ("run a program", sh("exit 0".into())),
        ("read the Node key", read(&key)),
        ("read the database", read(&node_dir.join("node.db"))),
        ("read the audit log", read(&node_dir.join("audit.jsonl"))),
        ("read the key from a child", sh(format!("cat '{}' >/dev/null 2>&1", key.display()))),
        ("list the Node folder", fs::read_dir(&node_dir).is_ok()),
        ("read another module's file", read(&root.join("other/file"))),
        ("write another module's file", write(&root.join("other/file"))),
        ("make a file outside", write(&root.join("new"))),
        ("truncate the audit log", nix::unistd::truncate(&node_dir.join("audit.jsonl"), 0).is_ok()),
        ("remove the database", fs::remove_file(node_dir.join("node.db")).is_ok()),
        ("move the key into its folder", fs::rename(&key, own.join("key")).is_ok()),
        ("link the key into its folder", fs::hard_link(&key, own.join("link")).is_ok()),
        ("open the Node folder to others", fs::set_permissions(&node_dir, fs::Permissions::from_mode(0o777)).is_ok()),
        ("connect over TCP", TcpStream::connect(("127.0.0.1", port)).is_ok()),
        ("open a UDP socket", UdpSocket::bind("127.0.0.1:0").is_ok()),
        ("connect to the Node's socket", UnixStream::connect(root.join("node.sock")).is_ok()),
        ("read the Node's memory map", read(Path::new(&format!("/proc/{node}/maps")))),
        ("signal the Node", nix::sys::signal::kill(nix::unistd::Pid::from_raw(node as i32), None).is_ok()),
    ]
}

/// Not a test of its own: the module process of the test below.
#[tokio::test]
async fn probe() {
    let args: Vec<String> = std::env::args().collect();
    let [.., marker, root, port, node] = args.as_slice() else { return };
    if marker != "probe-args" {
        return;
    }
    let root = Path::new(root);
    let found = attempts(root, port.parse().unwrap(), node.parse().unwrap());
    let report: String = found.iter().map(|(what, worked)| format!("{worked} {what}\n")).collect();
    let part = root.join("own/report.part");
    fs::write(&part, report).and_then(|()| fs::rename(&part, root.join("own/report"))).unwrap();
    run_module(std::future::pending::<()>()).await
}

#[tokio::test]
async fn a_module_reaches_its_own_folder_and_nothing_of_the_node_or_the_network() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    for name in ["node", "own", "other"] {
        fs::DirBuilder::new().mode(0o700).create(root.join(name)).unwrap();
    }
    for name in ["node/node.key", "node/node.db", "node/audit.jsonl", "other/file"] {
        fs::write(root.join(name), "kept").unwrap();
    }
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let _socket = UnixListener::bind(root.join("node.sock")).unwrap();
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", "probe", "--nocapture", "probe-args"]).arg(root);
    command.arg(tcp.local_addr().unwrap().port().to_string()).arg(std::process::id().to_string());
    let own = root.join("own");
    let _module = tokio::spawn(async move { supervise("probe", command, own, Limits::default(), bus::new()).await });

    let end = Instant::now() + Duration::from_secs(20);
    let report = loop {
        match fs::read_to_string(root.join("own/report")) {
            Ok(report) => break report,
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::NotFound),
        }
        assert!(Instant::now() < end, "the module reported nothing");
        sleep(Duration::from_millis(10)).await;
    };

    let worked: Vec<&str> = report.lines().filter_map(|line| line.strip_prefix("true ")).collect();
    assert_eq!(worked, ["use its own folder", "make a folder in its own", "run a program"], "{report}");
}
