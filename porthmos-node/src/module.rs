//! A module's side: what systemd is told to grant it, and how it shuts itself in further.
//!
//! Each module is a unit of its own (`units`): its own user, folder and limits, and no network. systemd holds
//! its socket and hands it over as stdin. `run` takes the Node's connection from it and then applies Landlock
//! and seccomp, so the module speaks on stdin and stdout and can reach nothing else.
//!
//! The only further access that can be declared is `Access::ReadHost`. What is root-equivalent (Docker,
//! packages, services) never is: the discovery module alone holds a connection to the helper, which only
//! lists (containers, services, interface addresses) and changes nothing.

use std::{
    collections::BTreeMap,
    env, fs, io,
    os::{
        fd::AsFd,
        unix::net::{UnixDatagram, UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    time::Duration,
};

use landlock::{
    ABI, Access as _, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetError, Scope, path_beneath_rules,
};
use nix::libc;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
};
use tokio::time::interval;

use crate::helper;

/// How often a module says it is alive. Well below `WatchdogSec` and the Node's `Limits::silence`.
const BEAT: Duration = Duration::from_secs(1);

/// What a module may access beyond its own folder. Both its unit and its own sandbox are written from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Nothing,
    /// Reads how the server is doing: `/proc`, its devices and its network's counters and sockets. It shares
    /// the host's network namespace to see them, and still can open no socket. Other users' processes stay
    /// hidden.
    ReadHost,
}

/// The files that declare one module, to be shipped in the package as they are.
pub struct Units {
    /// `porthmos-module-<name>.service`
    pub service: String,
    /// `porthmos-module-<name>.socket`
    pub socket: String,
    /// `porthmos-module-<name>.sysusers`
    pub sysusers: String,
}

/// The units of module `name`, which runs `program`. Refuses whatever could say more in a unit file than
/// a name or a path.
pub fn units(name: &str, program: &str, access: Access) -> io::Result<Units> {
    let refuse = |why| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
    // A user name is at most 31 bytes, and the prefix takes 16.
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-';
    if name.len() > 15 || !name.starts_with(|c: char| c.is_ascii_lowercase()) || !name.bytes().all(plain) {
        return refuse("a module name is 1 to 15 of a-z, 0-9 and -, starting with a letter");
    }
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte);
    if !program.starts_with("/usr/") || !program.bytes().all(safe) || program.split('/').any(|part| part == "..") {
        return refuse("a module's program is a plain path under /usr");
    }
    let unit = format!("porthmos-module-{name}");
    let (network, home, hostname, processes) = match access {
        Access::Nothing => ("PrivateNetwork=yes\n", "yes", "yes", "ProcSubset=pid"),
        // Home is read-only rather than hidden so that its disk is still counted; Landlock keeps it unread.
        // A hostname of its own would not follow the server's.
        Access::ReadHost => (
            "# Declared: the host's network namespace, to read its interfaces and sockets.\n",
            "read-only",
            "no",
            "ProcSubset=all",
        ),
    };
    let service = format!(
        "[Unit]
Description=Porthmos module {name}
Requires={unit}.socket
After={unit}.socket
# A module that keeps failing is retried ever more slowly, not given up.
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=10
ExecStart={program}
# The listening socket; `porthmos_node::module::run` takes the Node's connection from it.
StandardInput=socket
StandardOutput=journal
StandardError=journal
Restart=on-failure
RestartSec=100ms
RestartSteps=8
RestartMaxDelaySec=30s

User={unit}
Group={unit}
StateDirectory=porthmos-modules/{name}
StateDirectoryMode=0700
UMask=0077

MemoryMax=64M
MemorySwapMax=0
TasksMax=32
CPUQuota=25%

CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
{network}IPAddressDeny=any
RestrictAddressFamilies=AF_UNIX
ProtectSystem=strict
ProtectHome={home}
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectHostname={hostname}
ProtectProc=invisible
{processes}
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service @sandbox
SystemCallFilter=~@privileged @resources
"
    );
    let socket = format!(
        "[Unit]
Description=Porthmos module {name} socket

[Socket]
ListenStream=/run/porthmos-modules/{name}.sock
# The Node, and nobody else: not even the other members of its group.
SocketUser=porthmos
SocketGroup=porthmos
SocketMode=0600
DirectoryMode=0755
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
"
    );
    Ok(Units { service, socket, sysusers: format!("u {unit} - \"Porthmos module {name}\"\n") })
}

/// Runs a module: waits for the Node, shuts itself in, then does `work`, saying it is alive from the same
/// thread, so a thread that is stuck goes silent. Ends the process if the Node is gone.
///
/// Call it from `main` before any thread or runtime is started: the restrictions hold for one thread and what
/// it starts. Anything missing is an error, so a module never runs less confined than this.
///
/// shortcut: work that waits for ever without blocking still beats; its handler's time limit is for that.
pub fn run<T>(access: Access, work: impl Future<Output = T>) -> io::Result<T> {
    enter(access, || Ok(()), |()| work)
}

/// `run` for the discovery module, which may ask the helper (see `helper`) what only root can read: its
/// connection is made first, as none can be made once shut in. The helper answers no other user.
pub fn run_discovery<T, W: Future<Output = T>>(work: impl FnOnce(helper::Client) -> W) -> io::Result<T> {
    let connect = || {
        let stream = UnixStream::connect(helper::SOCKET)?;
        stream.set_nonblocking(true)?;
        Ok(stream)
    };
    // Only a socket that will not register with the runtime can fail here.
    let client = |stream| tokio::net::UnixStream::from_std(stream).map(helper::Client::new);
    enter(Access::ReadHost, connect, |stream| async move { Ok(work(client(stream)?).await) }).and_then(|done| done)
}

/// Makes what `connect` makes while that is still allowed, then shuts in and does the work with it.
fn enter<C, T, W: Future<Output = T>>(
    access: Access, connect: impl FnOnce() -> io::Result<C>, work: impl FnOnce(C) -> W,
) -> io::Result<T> {
    let missing = |what| io::Error::other(format!("{what}: a module is started by its systemd unit"));
    let folder = env::var_os("STATE_DIRECTORY").map(PathBuf::from).filter(|path| path.is_absolute());
    let folder = folder.ok_or_else(|| missing("no STATE_DIRECTORY"))?;
    let watchdog = env::var_os("NOTIFY_SOCKET").ok_or_else(|| missing("no NOTIFY_SOCKET"))?;
    if fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other("a module has to be confined before it starts a thread"));
    }
    // Both are made now: afterwards there is no making or connecting a socket.
    let systemd = UnixDatagram::unbound()?;
    systemd.connect(watchdog)?;
    let (node, _) = UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?).accept()?;
    nix::unistd::dup2_stdin(&node)?;
    nix::unistd::dup2_stdout(&node)?;
    drop(node);
    let made = connect()?;

    env::set_current_dir(&folder)?;
    confine_files(&folder, access).map_err(io::Error::other)?;
    confine_calls().map_err(io::Error::other)?;
    systemd.send(b"READY=1")?;

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    Ok(runtime.block_on(async { beat(work(made), &systemd).await }))
}

async fn beat<T>(work: impl Future<Output = T>, systemd: &UnixDatagram) -> T {
    use io::Write;
    tokio::pin!(work);
    let mut beats = interval(BEAT);
    loop {
        tokio::select! {
            done = &mut work => return done,
            _ = beats.tick() => {
                // A failure here ends in the watchdog replacing us.
                let _ = systemd.send(b"WATCHDOG=1");
                let mut out = io::stdout().lock();
                if out.write_all(b"\n").and_then(|()| out.flush()).is_err() {
                    // Not a failure of the module: the socket starts it again when the Node is back.
                    std::process::exit(0);
                }
            }
        }
    }
}

/// Fails where no module could be confined, so an older kernel is refused at start rather than sandboxed
/// less. Asks the kernel what it can do, not its version, and restricts nothing.
pub fn check_kernel() -> io::Result<()> {
    rules().map(drop).map_err(|error| {
        io::Error::other(format!(
            "porthmos-node needs Linux 6.12 or later with Landlock enabled, as in Debian 13 and Ubuntu 26.04: {error}"
        ))
    })
}

/// The file rights the sandbox decides on, truncating included.
const FILES: ABI = ABI::V3;

/// A module reads and writes its own folder, reads and runs what is under `/usr`, and reads what it declared.
fn confine_files(folder: &Path, access: Access) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let run = read | AccessFs::Execute;
    let own = AccessFs::from_all(FILES)
        & !(AccessFs::Execute | AccessFs::MakeSock | AccessFs::MakeFifo | AccessFs::MakeChar | AccessFs::MakeBlock);
    let host: &[&str] = match access {
        Access::Nothing => &[],
        Access::ReadHost => &["/proc", "/sys/class/net", "/sys/devices"],
    };
    rules()?
        .set_compatibility(CompatLevel::BestEffort)
        .add_rule(PathBeneath::new(PathFd::new(folder)?, own))?
        // These skip a path that is not there.
        .add_rules(path_beneath_rules(["/usr"], run))?
        .add_rules(path_beneath_rules(host, read))?
        .add_rules(path_beneath_rules(["/etc/ld.so.cache", "/dev/zero", "/dev/random", "/dev/urandom"], read))?
        .add_rules(path_beneath_rules(["/dev/null"], AccessFs::ReadFile | AccessFs::WriteFile))?
        .restrict_self()?;
    Ok(())
}

/// What every module is held to; a kernel that cannot do all of it gets an error.
fn rules() -> Result<RulesetCreated, RulesetError> {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(FILES))?
        // A module signals neither the Node nor another module. This is what needs Linux 6.12.
        .scope(Scope::Signal)?
        .create()
}

/// Refuses what Landlock does not cover.
fn confine_calls() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let refused = [
        // The network, and every local socket, the Node's included. io_uring can open one unseen.
        libc::SYS_socket,
        libc::SYS_io_uring_setup,
        // The socket to systemd must not be turned towards anyone else.
        libc::SYS_connect,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        // Channels between modules.
        libc::SYS_msgget,
        libc::SYS_semget,
        libc::SYS_shmget,
        libc::SYS_mq_open,
        // Modes and ACLs: nothing a module makes is opened to others.
        #[cfg(target_arch = "x86_64")]
        libc::SYS_chmod,
        libc::SYS_fchmod,
        libc::SYS_fchmodat,
        libc::SYS_fchmodat2,
        libc::SYS_setxattr,
        libc::SYS_lsetxattr,
        libc::SYS_fsetxattr,
        libc::SYS_removexattr,
        libc::SYS_lremovexattr,
        libc::SYS_fremovexattr,
        // setxattrat and removexattrat, the same number everywhere and not yet in libc.
        463,
        466,
    ];
    let mut rules: BTreeMap<_, _> = refused.into_iter().map(|call| (call, Vec::new())).collect();
    // `sendto` with an address; without one it is `send`, to whoever the socket already talks to.
    let addressed = SeccompCondition::new(4, SeccompCmpArgLen::Qword, SeccompCmpOp::Ne, 0)?;
    rules.insert(libc::SYS_sendto, vec![SeccompRule::new(vec![addressed])?]);
    let filter: BpfProgram = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter(&filter)?;
    Ok(())
}
