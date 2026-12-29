//! Starts a module where it cannot reach what the Node can, though it runs as the same user: Landlock for
//! files and other processes, seccomp for the rest. Neither needs a privilege, and a module's children
//! inherit both for good.
//!
//! A module reads and writes its own folder and reads and runs what is under `/usr`. It has no socket at
//! all: it reaches others only through the pipes the supervisor gave it. A module that needs a connection
//! has to be granted it here, when there is one.

use std::{collections::BTreeMap, io, path::Path, thread};

use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetError, Scope, path_beneath_rules,
};
use nix::libc;
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
use tokio::{
    process::{Child, Command},
    runtime::Handle,
};

/// Fails where no module could be confined, so an older kernel is refused at start rather than sandboxed
/// less. Asks the kernel what it can do, not its version, and restricts nothing.
pub fn check_kernel() -> io::Result<()> {
    rules().map(drop).map_err(|error| {
        io::Error::other(format!(
            "porthmos-node needs Linux 6.12 or later with Landlock enabled, as in Debian 13 and Ubuntu 26.04: {error}"
        ))
    })
}

/// Spawns `command` confined to `folder`, or not at all.
pub(crate) fn spawn(command: &mut Command, folder: &Path) -> io::Result<Child> {
    let runtime = Handle::current();
    // Both restrictions hold for one thread and what it starts, so a thread is given up to each start.
    thread::scope(|scope| {
        let confined = scope.spawn(|| {
            let _runtime = runtime.enter();
            confine_files(command.as_std().get_program().as_ref(), folder).map_err(io::Error::other)?;
            confine_calls().map_err(io::Error::other)?;
            command.current_dir(folder).spawn()
        });
        confined.join().unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// The file rights the sandbox decides on, truncating included.
const FILES: ABI = ABI::V3;

fn confine_files(program: &Path, folder: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let run = read | AccessFs::Execute;
    let own = AccessFs::from_all(FILES)
        & !(AccessFs::Execute | AccessFs::MakeSock | AccessFs::MakeFifo | AccessFs::MakeChar | AccessFs::MakeBlock);
    // A bare name is looked up on PATH, and has to be under /usr.
    let program = program.is_absolute().then_some(program);
    rules()?
        .set_compatibility(CompatLevel::BestEffort)
        .add_rule(PathBeneath::new(PathFd::new(folder)?, own))?
        // These skip a path that is not there.
        .add_rules(path_beneath_rules(["/usr"].map(Path::new).into_iter().chain(program), run))?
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
        // Channels between modules that run as one user.
        libc::SYS_msgget,
        libc::SYS_semget,
        libc::SYS_shmget,
        libc::SYS_mq_open,
        // Modes and ACLs: the module owns the Node's files as much as the Node does.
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
    let filter: BpfProgram = SeccompFilter::new(
        refused.into_iter().map(|call| (call, Vec::new())).collect::<BTreeMap<_, _>>(),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        std::env::consts::ARCH.try_into()?,
    )?
    .try_into()?;
    seccompiler::apply_filter(&filter)?;
    Ok(())
}
