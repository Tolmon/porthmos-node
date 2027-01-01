//! A module's side: what systemd is told to grant it, and how it shuts itself in further.
//!
//! Each module is a unit of its own (`units`): its own user, folder and limits, and no network. systemd holds
//! its socket and hands it over as stdin. `run` takes the Node's connection from it and then applies Landlock
//! and seccomp, so the module speaks on stdin and stdout and can reach nothing else.
//!
//! The further accesses that can be declared are `Access::ReadHost`, `Access::Loopback`, `Access::Caddy`,
//! `Access::Outbound`, `Access::Fetch` and `Access::Logs`. What is root-equivalent (Docker, packages, services) never is: the
//! discovery and logs modules alone hold a connection to the helper, which only reads (for discovery,
//! containers and what they use, services and interface addresses; for logs, one container's log) and changes
//! nothing.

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
    ABI, Access as _, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreated, RulesetCreatedAttr, RulesetError, Scope, path_beneath_rules,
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
    /// Opens TCP connections to the server's own loopback addresses, and nothing else on any network. It shares
    /// the host's network namespace to reach them, and systemd has the kernel drop every packet to or from
    /// another address (`IPAddressAllow=localhost`). It listens on nothing, has no UDP, and of TCP only the
    /// ports it names at its start (`run_scrape`). Only scrape has it.
    Loopback,
    /// Opens Caddy's admin socket and writes the routes Caddy imports (see the `caddy` blueprint), as a member
    /// of the `porthmos-caddy` group. Whoever can do that rewrites Caddy's whole configuration. It has no
    /// network, and of `/run` it is shown only that socket's folder and what says it is alive: Landlock cannot
    /// say which Unix socket a process connects to. Only proxy has it.
    Caddy,
    /// Connects out to any address but link-local and multicast ones, so that no cloud metadata service is in
    /// reach (`IPAddressDeny=`), and listens on nothing. It shares the host's network namespace, resolves names
    /// and reads the certificate authorities. Destinations are typed by the owner after the unit is shipped, so
    /// it cannot be narrower: that it connects only to what is configured is a rule of its code. Only notify
    /// and checks have it.
    Outbound,
    /// `Outbound`, for running `git` over `ssh`: it may also read `/etc/passwd` (`ssh` insists on the user
    /// names) and has a folder in memory for a key while it is used (`RuntimeDirectory=`). No file it or what it
    /// starts writes may be over 32 MiB. Only repo has it.
    Fetch,
    /// Reads the journal (as a member of `systemd-journal`) and the log files under `/var/log` that the group
    /// `adm` may read. It has no network. It runs `journalctl`, which is held to the same rules. Only logs has
    /// it.
    Logs,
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
    // One of what it starts running out of memory or outgrowing a file is a failed fetch, not the module's end.
    let fetch = match access {
        Access::Fetch => {
            format!("RuntimeDirectory={unit}\nRuntimeDirectoryMode=0700\nLimitFSIZE=32M\nOOMPolicy=continue\n")
        }
        _ => String::new(),
    };
    let (mut allowed, mut families, mut denied, mut core) = ("", "AF_UNIX", "any", "");
    let mut umask = "0077";
    let (network, home, hostname, processes) = match access {
        Access::Nothing => ("PrivateNetwork=yes\n", "yes", "yes", "ProcSubset=pid"),
        Access::Loopback => {
            (allowed, families) = ("IPAddressAllow=localhost\n", "AF_UNIX AF_INET AF_INET6");
            let declared = "# Declared: the server's loopback addresses, in the host's network namespace. The kernel\n\
                            # drops everything to or from any other address.\n";
            (declared, "yes", "yes", "ProcSubset=pid")
        }
        Access::Caddy => {
            // What it writes is for Caddy's group to read.
            umask = "0027";
            let declared = "# Declared: Caddy's admin socket and the routes it imports. Nothing else of /run is there, so\n\
                            # that no other service's socket is.\n\
                            SupplementaryGroups=porthmos-caddy\n\
                            TemporaryFileSystem=/run:ro\n\
                            BindReadOnlyPaths=/run/systemd/notify -/run/porthmos-caddy\n\
                            ReadWritePaths=-/var/lib/porthmos-caddy\n\
                            PrivateNetwork=yes\n";
            (declared, "yes", "yes", "ProcSubset=pid")
        }
        Access::Outbound | Access::Fetch => {
            (families, denied) = ("AF_UNIX AF_INET AF_INET6", "link-local multicast");
            // Notify holds secrets in memory: none of it goes to disk in a dump.
            core = "LimitCORE=0\n";
            let declared = "# Declared: connections out, in the host's network namespace, to anything but link-local\n\
                            # and multicast addresses. It listens on nothing.\n";
            (declared, "yes", "no", "ProcSubset=pid")
        }
        Access::Logs => {
            // What it reads may hold secrets: none of it goes to disk in a dump.
            core = "LimitCORE=0\n";
            let declared = "# Declared: the journal and the files of /var/log that the group adm may read, and the\n\
                            # privileged helper, which answers it one question: a container's log.\n\
                            SupplementaryGroups=systemd-journal adm porthmos-helper\n\
                            PrivateNetwork=yes\n";
            (declared, "yes", "yes", "ProcSubset=all")
        }
        // Home is read-only rather than hidden so that its disk is still counted; Landlock keeps it unread.
        // A hostname of its own would not follow the server's.
        Access::ReadHost => (
            "# Declared: the host's network namespace, to read its interfaces and sockets.\n",
            "read-only",
            "no",
            "ProcSubset=all",
        ),
    };
    // The process list is of every user's processes; no other module has one to give.
    let others = if access == Access::ReadHost { "default" } else { "invisible" };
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
UMask={umask}
{fetch}
MemoryMax=64M
MemorySwapMax=0
{core}TasksMax=32
CPUQuota=25%

CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
{network}IPAddressDeny={denied}
{allowed}RestrictAddressFamilies={families}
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
ProtectProc={others}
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
    enter(access, || Ok(((), Vec::new())), |()| work)
}

/// `run` for a module with `Access::Loopback`. `load` reads what it is to connect to while files outside its
/// folder can still be read, and names the only TCP ports it may then reach.
pub fn run_scrape<C, T, W: Future<Output = T>>(
    load: impl FnOnce() -> io::Result<(C, Vec<u16>)>, work: impl FnOnce(C) -> W,
) -> io::Result<T> {
    enter(Access::Loopback, load, work)
}

/// `run` for the proxy module, which connects to Caddy's admin socket each time it has something for it.
pub fn run_proxy<T>(work: impl Future<Output = T>) -> io::Result<T> {
    enter(Access::Caddy, || Ok(((), Vec::new())), |()| work)
}

/// `run` for the discovery module, which may ask the helper (see `helper`) what only root can read: its
/// connection is made first, as none can be made once shut in. The helper answers no other user.
pub fn run_discovery<T, W: Future<Output = T>>(work: impl FnOnce(helper::Client) -> W) -> io::Result<T> {
    let connect = || {
        let stream = UnixStream::connect(helper::SOCKET)?;
        stream.set_nonblocking(true)?;
        Ok((stream, Vec::new()))
    };
    // Only a socket that will not register with the runtime can fail here.
    let client = |stream| tokio::net::UnixStream::from_std(stream).map(helper::Client::new);
    enter(Access::ReadHost, connect, |stream| async move { Ok(work(client(stream)?).await) }).and_then(|done| done)
}

/// `run` for the logs module, which may ask the helper for a container's log. `None` where the helper cannot
/// be reached: the journal and the files can be searched all the same.
pub fn run_logs<T, W: Future<Output = T>>(work: impl FnOnce(Option<helper::Client>) -> W) -> io::Result<T> {
    let connect = || {
        let stream = UnixStream::connect(helper::SOCKET)
            .and_then(|stream| stream.set_nonblocking(true).map(|()| stream))
            .map_err(|error| tracing::warn!("no containers' logs: cannot reach the helper: {error}"));
        Ok((stream.ok(), Vec::new()))
    };
    let client = |stream| tokio::net::UnixStream::from_std(stream).map(helper::Client::new);
    enter(Access::Logs, connect, |stream: Option<UnixStream>| async move {
        Ok::<_, io::Error>(work(stream.map(client).transpose()?).await)
    })
    .and_then(|done| done)
}

/// Makes what `connect` makes while that is still allowed, then shuts in and does the work with it. The ports
/// it gives are for `Access::Loopback`.
fn enter<C, T, W: Future<Output = T>>(
    access: Access, connect: impl FnOnce() -> io::Result<(C, Vec<u16>)>, work: impl FnOnce(C) -> W,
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
    let (made, ports) = connect()?;

    env::set_current_dir(&folder)?;
    let runtime = match access {
        Access::Fetch => Some(runtime_folder().ok_or_else(|| missing("no RUNTIME_DIRECTORY"))?),
        _ => None,
    };
    confine_files(&folder, runtime.as_deref(), access, &ports).map_err(io::Error::other)?;
    confine_calls(access).map_err(io::Error::other)?;
    systemd.send(b"READY=1")?;

    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    Ok(runtime.block_on(async { beat(work(made), &systemd).await }))
}

/// The folder in memory that systemd makes for a module with `Access::Fetch`.
pub fn runtime_folder() -> Option<PathBuf> {
    env::var_os("RUNTIME_DIRECTORY").map(PathBuf::from).filter(|path| path.is_absolute())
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
    rules(Access::Loopback).map(drop).map_err(|error| {
        io::Error::other(format!(
            "porthmos-node needs Linux 6.12 or later with Landlock enabled, as in Debian 13 and Ubuntu 26.04: {error}"
        ))
    })
}

/// What `Access::Outbound` reads of the host.
const RESOLVING: [&str; 7] = [
    "/etc/resolv.conf",
    "/run/systemd/resolve",
    "/etc/hosts",
    "/etc/host.conf",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/ssl/certs",
];
/// What `Access::Fetch` reads of it.
const FETCHING: [&str; 8] = {
    let [a, b, c, d, e, f, g] = RESOLVING;
    [a, b, c, d, e, f, g, "/etc/passwd"]
};

/// The file rights the sandbox decides on, truncating included.
const FILES: ABI = ABI::V3;

/// A module reads and writes its own folder, reads and runs what is under `/usr`, and reads what it declared.
fn confine_files(
    folder: &Path, runtime: Option<&Path>, access: Access, ports: &[u16],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let run = read | AccessFs::Execute;
    let own = AccessFs::from_all(FILES)
        & !(AccessFs::Execute | AccessFs::MakeSock | AccessFs::MakeFifo | AccessFs::MakeChar | AccessFs::MakeBlock);
    let host: &[&str] = match access {
        Access::Nothing | Access::Loopback => &[],
        // The journal in memory and on disk, the files listed, and what `journalctl` reads to tell this server
        // and this boot: of `/proc`, that one file.
        Access::Logs => &["/var/log", "/run/log/journal", "/etc/machine-id", "/proc/sys/kernel/random/boot_id"],
        // The folder, as the file in it may be replaced.
        Access::Caddy => &["/etc/caddy"],
        // What resolving a name and checking a certificate read. systemd-resolved and `update-ca-certificates`
        // replace their files, so their folders are named.
        // shortcut: a replaced /etc/hosts or nsswitch.conf is not read again until the module restarts.
        Access::Outbound => &RESOLVING,
        // And the user names, which `ssh` insists on. `useradd` replaces that file, and the rule is for the one
        // there was: repo ends itself then, and the next one is granted the new one.
        Access::Fetch => &FETCHING,
        // The two KVM modules for `nested` alone; one that is not loaded is left out.
        Access::ReadHost => {
            &["/proc", "/sys/class/net", "/sys/devices", "/sys/module/kvm_intel", "/sys/module/kvm_amd"]
        }
    };
    let mut rules = rules(access)?;
    if access == Access::Loopback {
        for port in ports {
            rules = rules.add_rule(NetPort::new(*port, AccessNet::ConnectTcp))?;
        }
    }
    if access == Access::Caddy {
        // Where it replaces the routes file. Skipped while the blueprint has not made it.
        let replace = read | AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate;
        rules = rules.add_rules(path_beneath_rules(["/var/lib/porthmos-caddy"], replace))?;
    }
    if let Some(runtime) = runtime {
        rules = rules.add_rule(PathBeneath::new(PathFd::new(runtime)?, own))?;
    }
    rules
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

/// What a module is held to; a kernel that cannot do all of it gets an error.
fn rules(access: Access) -> Result<RulesetCreated, RulesetError> {
    let mut rules = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(FILES))?
        // A module signals neither the Node nor another module. This is what needs Linux 6.12.
        .scope(Scope::Signal)?;
    // Nothing and ReadHost can make no socket at all.
    match access {
        Access::Loopback => rules = rules.handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)?,
        // Its sockets are files; the ones without a file stay out of reach.
        Access::Caddy => rules = rules.scope(Scope::AbstractUnixSocket)?,
        // It may connect anywhere, but takes no port; nor, sharing the host's network namespace, does it
        // reach the host's abstract Unix sockets.
        Access::Outbound | Access::Fetch => {
            rules = rules.handle_access(AccessNet::BindTcp)?.scope(Scope::AbstractUnixSocket)?
        }
        Access::Nothing | Access::ReadHost | Access::Logs => {}
    }
    rules.create()
}

/// Refuses what Landlock does not cover.
fn confine_calls(access: Access) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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
    if access == Access::Loopback {
        // It may make a TCP socket and connect it: any other kind, and listening, stay refused. The socket to
        // systemd could now be turned towards another local one; Landlock and seccomp cannot tell them apart.
        rules.remove(&libc::SYS_connect);
        rules.insert(libc::SYS_listen, Vec::new());
        rules.insert(libc::SYS_socket, all_but_tcp()?);
    }
    if access == Access::Caddy {
        // A Unix stream socket, to connect: which one, only its unit can say. The socket to systemd could now be
        // turned towards another local datagram socket.
        rules.remove(&libc::SYS_connect);
        rules.insert(libc::SYS_socket, all_but_unix_stream()?);
    }
    if matches!(access, Access::Outbound | Access::Fetch) {
        // TCP, and UDP for names; nothing listens. No new Unix datagram socket, to turn towards another.
        // shortcut: resolving a name needs `connect` and `sendmmsg`, which would also turn the socket to systemd
        // towards another local datagram socket; refuse them by descriptor if that ever matters.
        rules.remove(&libc::SYS_connect);
        rules.remove(&libc::SYS_sendmmsg);
        rules.insert(libc::SYS_bind, Vec::new());
        rules.insert(libc::SYS_listen, Vec::new());
        // A stream pair, which the runtime makes, cannot be turned elsewhere; a datagram pair could.
        let other =
            SeccompCondition::new(1, SeccompCmpArgLen::Dword, SeccompCmpOp::MaskedEq(0xf), libc::SOCK_DGRAM as u64)?;
        rules.insert(libc::SYS_socketpair, vec![SeccompRule::new(vec![other])?]);
        rules.insert(libc::SYS_socket, all_but_internet()?);
    }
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

/// When to refuse `socket(family, type, protocol)`: unless it is a Unix stream socket.
fn all_but_unix_stream() -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
    let is = |argument, op, value: i32| SeccompCondition::new(argument, SeccompCmpArgLen::Dword, op, value as u64);
    let mut rules = vec![SeccompRule::new(vec![is(0, SeccompCmpOp::Ne, libc::AF_UNIX)?])?];
    for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW, libc::SOCK_SEQPACKET] {
        rules.push(SeccompRule::new(vec![is(1, SeccompCmpOp::MaskedEq(0xf), kind)?])?);
    }
    Ok(rules)
}

/// When to refuse `socket(family, type, protocol)`: unless it is an internet socket of TCP or UDP.
fn all_but_internet() -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
    let is = |argument, op, value: i32| SeccompCondition::new(argument, SeccompCmpArgLen::Dword, op, value as u64);
    let not = |argument, value| is(argument, SeccompCmpOp::Ne, value);
    let mut rules = vec![
        SeccompRule::new(vec![not(0, libc::AF_INET)?, not(0, libc::AF_INET6)?])?,
        SeccompRule::new(vec![not(2, 0)?, not(2, libc::IPPROTO_TCP)?, not(2, libc::IPPROTO_UDP)?])?,
    ];
    for kind in [libc::SOCK_RAW, libc::SOCK_RDM, libc::SOCK_SEQPACKET, libc::SOCK_DCCP] {
        rules.push(SeccompRule::new(vec![is(1, SeccompCmpOp::MaskedEq(0xf), kind)?])?);
    }
    Ok(rules)
}

/// When to refuse `socket(family, type, protocol)`: unless it is an internet stream socket of TCP. MPTCP and
/// SCTP are refused because Landlock's port rules do not cover them.
fn all_but_tcp() -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
    let is = |argument, op, value: i32| SeccompCondition::new(argument, SeccompCmpArgLen::Dword, op, value as u64);
    let not = |argument, value| is(argument, SeccompCmpOp::Ne, value);
    let mut rules = vec![
        SeccompRule::new(vec![not(0, libc::AF_INET)?, not(0, libc::AF_INET6)?])?,
        SeccompRule::new(vec![not(2, 0)?, not(2, libc::IPPROTO_TCP)?])?,
    ];
    // The type's low bits; the rest are flags.
    for kind in [libc::SOCK_DGRAM, libc::SOCK_RAW, libc::SOCK_RDM, libc::SOCK_SEQPACKET, libc::SOCK_DCCP] {
        rules.push(SeccompRule::new(vec![is(1, SeccompCmpOp::MaskedEq(0xf), kind)?])?);
    }
    Ok(rules)
}
