use std::{convert::Infallible, fs, path::Path, process::Command as Std, time::Duration};

use porthmos_node::{
    bus,
    secrets::Secrets,
    supervisor::{Limits, run_module, supervise},
};
use tokio::{
    process::Command,
    task::JoinHandle,
    time::{Instant, sleep},
};

/// Long enough that a busy machine does not look like a hang, for the shell modules that beat every 50 ms.
const LIMITS: Limits = Limits {
    silence: Duration::from_secs(1),
    first_delay: Duration::from_millis(50),
    max_delay: Duration::from_secs(5),
};

const HEALTHY: &str = "while :; do echo; sleep 0.05; done";

/// A shell module that first notes its process id in `starts`, one line per start.
fn module(starts: &Path, script: &str) -> Command {
    let mut command = Command::new("sh");
    command.args(["-c", &format!("echo $$ >> '{}'; {script}", starts.display())]);
    command
}

fn start(command: Command, folder: &Path, limits: Limits) -> JoinHandle<Infallible> {
    let folder = folder.to_owned();
    tokio::spawn(async move { supervise("test", command, folder, limits, bus::new()).await })
}

fn pids(starts: &Path) -> Vec<String> {
    fs::read_to_string(starts).unwrap_or_default().lines().map(str::to_owned).collect()
}

/// The process ids of at least `count` starts.
async fn started(starts: &Path, count: usize) -> Vec<String> {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let found = pids(starts);
        if found.len() >= count {
            return found;
        }
        assert!(Instant::now() < end, "only {} of {count} starts", found.len());
        sleep(Duration::from_millis(10)).await;
    }
}

fn alive(pid: &str) -> bool {
    Path::new("/proc").join(pid).exists()
}

#[tokio::test]
async fn a_killed_module_restarts_and_the_other_keeps_running() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second) = (dir.path().join("first"), dir.path().join("second"));
    let _modules =
        (start(module(&first, HEALTHY), dir.path(), LIMITS), start(module(&second, HEALTHY), dir.path(), LIMITS));
    let victim = started(&first, 1).await.remove(0);
    let neighbour = started(&second, 1).await.remove(0);

    assert!(Std::new("kill").args(["-9", &victim]).status().unwrap().success());

    assert_ne!(started(&first, 2).await[1], victim);
    // Longer than the silence limit: a module that beats is left alone.
    sleep(LIMITS.silence * 2).await;
    assert!(alive(&neighbour));
    assert_eq!(pids(&second), [neighbour]);
    assert_eq!(pids(&first).len(), 2);
}

#[tokio::test]
async fn a_crashing_module_is_restarted_with_growing_pauses() {
    let dir = tempfile::tempdir().unwrap();
    let (broken, healthy) = (dir.path().join("broken"), dir.path().join("healthy"));
    let began = Instant::now();
    let _modules =
        (start(module(&broken, "exit 1"), dir.path(), LIMITS), start(module(&healthy, HEALTHY), dir.path(), LIMITS));

    started(&broken, 5).await;

    // The pauses before the fifth start are 50, 100, 200 and 400 ms.
    assert!(began.elapsed() >= Duration::from_millis(750), "{:?}", began.elapsed());
    assert_eq!(pids(&healthy).len(), 1);
}

#[tokio::test]
async fn a_silent_module_is_killed_and_restarted() {
    let dir = tempfile::tempdir().unwrap();
    let (hung, healthy) = (dir.path().join("hung"), dir.path().join("healthy"));
    // `exec`, so the process that hangs is the one the supervisor started.
    let _modules = (
        start(module(&hung, "echo; exec sleep 600"), dir.path(), LIMITS),
        start(module(&healthy, HEALTHY), dir.path(), LIMITS),
    );
    let first = started(&hung, 1).await.remove(0);

    started(&hung, 2).await;

    assert!(!alive(&first));
    assert_eq!(pids(&healthy).len(), 1);
}

#[tokio::test]
async fn a_module_gets_no_environment_and_no_open_file_of_the_secret_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("node");
    fs::DirBuilder::new().create(&store).unwrap();
    fs::set_permissions(&store, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let log = porthmos_audit::AuditLog::open(&store.join("audit.jsonl"), chrono::Utc::now).unwrap();
    let _secrets = Secrets::open(&store.join("node.db"), log).unwrap();
    let (starts, seen) = (dir.path().join("starts"), dir.path().join("seen"));
    let script = format!("echo \"home=$HOME\" > '{}'; {HEALTHY}", seen.display());
    let mut command = module(&starts, &script);
    command.env("HOME", "/somewhere");
    let _module = start(command, dir.path(), LIMITS);
    let pid = started(&starts, 1).await.remove(0);

    let end = Instant::now() + Duration::from_secs(20);
    while !fs::read_to_string(&seen).unwrap_or_default().ends_with('\n') {
        assert!(Instant::now() < end);
        sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(fs::read_to_string(&seen).unwrap(), "home=\n");
    let open: Vec<_> = fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|fd| fs::read_link(fd.unwrap().path()).ok())
        .collect();
    assert!(!open.is_empty());
    assert!(open.iter().all(|path| !path.starts_with(&store)), "{open:?}");
}

/// Not a test of its own: the module process of the test below, built on `run_module` like a real one.
#[tokio::test]
async fn module_process() {
    let args: Vec<String> = std::env::args().collect();
    let [.., starts, behaviour] = args.as_slice() else { return };
    if behaviour != "healthy" && behaviour != "stuck" {
        return;
    }
    let mut file = fs::OpenOptions::new().append(true).create(true).open(starts).unwrap();
    std::io::Write::write_all(&mut file, format!("{}\n", std::process::id()).as_bytes()).unwrap();
    run_module(async {
        if behaviour == "stuck" {
            // Blocks the module's thread, as a deadlock or an endless loop would.
            std::thread::sleep(Duration::from_secs(600));
        }
        std::future::pending::<()>().await
    })
    .await
}

#[tokio::test]
async fn a_module_with_a_stuck_thread_is_restarted_and_a_healthy_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let (stuck, healthy) = (dir.path().join("stuck"), dir.path().join("healthy"));
    let limits = Limits { silence: Duration::from_secs(3), ..LIMITS };
    let process = |starts: &Path, behaviour: &str| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", "module_process", "--nocapture"]).arg(starts).arg(behaviour);
        command
    };
    let _modules =
        (start(process(&stuck, "stuck"), dir.path(), limits), start(process(&healthy, "healthy"), dir.path(), limits));

    started(&stuck, 2).await;

    sleep(limits.silence).await;
    assert_eq!(pids(&healthy).len(), 1);
}
