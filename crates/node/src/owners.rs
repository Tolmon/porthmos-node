//! Owner recovery. The Node compares the owners with those it saw last, once a minute, and audits and alerts on
//! every change, however it was made. `recover-owner` is the command for whoever has root; it gives the Node
//! no new right.
//!
//! A hostile root can still stop the Node or edit what it keeps: this tells of changes, it does not prevent them.

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    io::{self, Write},
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use nix::unistd::{Group, Uid, User};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_ops::{Subject, SubjectKind};
use serde_json::json;
use tokio::time::sleep;

use crate::{
    bus::{Bus, Event},
    control, handler,
    roles::{Gate, Groups, Role},
};

const LOOK: Duration = Duration::from_secs(60);
const DATABASE: &str = "/var/lib/porthmos-node/node.db";
/// Beside the database: the owners as last seen, and the recoveries not yet alerted.
const SEEN: &str = "owners.json";
const RECOVERED: &str = "recovered";

/// The accounts the Node would treat as owners now.
///
/// shortcut: candidates are the owner group's listed members and the local accounts whose main group it is; a
/// network account that has it as its main group is missed until the directory can be listed.
fn owners(groups: &Groups) -> Result<BTreeSet<String>, Error> {
    let Some(group) = Group::from_name(&groups.owner).map_err(failed)? else { return Ok(BTreeSet::new()) };
    let gid = group.gid.as_raw().to_string();
    let passwd = fs::read_to_string("/etc/passwd").map_err(failed)?;
    let local = passwd.lines().filter(|line| line.split(':').nth(3) == Some(&gid));
    let candidates = group.mem.into_iter().chain(local.filter_map(|line| line.split(':').next().map(str::to_owned)));
    let mut owners = BTreeSet::new();
    for name in candidates {
        let Some(user) = User::from_name(&name).map_err(failed)? else { continue };
        if groups.role(&user)? == Some(Role::Owner) {
            owners.insert(name);
        }
    }
    Ok(owners)
}

/// Watches the owners for as long as the Node runs.
pub async fn run(gate: Gate, groups: Groups, directory: PathBuf, bus: Bus) {
    loop {
        let now = {
            let groups = groups.clone();
            gate.look_up(move || owners(&groups)).await
        };
        // A lookup that fails says nothing about who the owners are.
        match now.and_then(|now| now) {
            Ok(now) => {
                if let Err(error) = compare(&directory, &gate.log, &bus, &now) {
                    tracing::warn!("cannot record the owners: {error}");
                }
            }
            Err(error) => tracing::warn!("cannot look up the owners: {}", error.code),
        }
        if let Err(error) = recovered(&directory, &bus) {
            tracing::warn!("cannot tell of a recovery: {}", error.kind());
        }
        sleep(LOOK).await;
    }
}

fn tell(bus: &Bus, kind: &str, account: &str) {
    // Nobody listening is not a failure.
    drop(bus.send(Event { source: "node".into(), kind: kind.into(), about: account.into() }));
}

/// Audits and alerts on what differs from the owners last seen, then keeps `now`. The first look only records.
fn compare(directory: &Path, log: &AuditLog, bus: &Bus, now: &BTreeSet<String>) -> Result<(), Error> {
    let file = directory.join(SEEN);
    let before: Option<BTreeSet<String>> = match fs::read(&file) {
        // One that cannot be read as a list counts as empty: better to tell of every owner than of none.
        Ok(bytes) => Some(serde_json::from_slice(&bytes).unwrap_or_default()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(failed(error)),
    };
    if before.as_ref() == Some(now) {
        return Ok(());
    }
    let node = Subject::new(SubjectKind::System, "porthmos-node");
    let audit = |action, payload| handler::append(log, &node, action, Outcome::Ok, payload);
    let mut changes = Vec::new();
    match &before {
        None => audit("node.owners_seen", json!({ "subject": node.label(), "owners": now }))?,
        Some(before) => {
            let added = now.difference(before).map(|name| ("node.owner_added", "owner.added", name));
            let removed = before.difference(now).map(|name| ("node.owner_removed", "owner.removed", name));
            for (action, kind, name) in added.chain(removed) {
                audit(action, json!({ "subject": node.label(), "resource": format!("user:{name}") }))?;
                changes.push((kind, name));
            }
        }
    }
    changes.into_iter().for_each(|(kind, name)| tell(bus, kind, name));
    let new = file.with_extension("new");
    let bytes = serde_json::to_vec(now).map_err(failed)?;
    fs::write(&new, bytes).and_then(|()| fs::rename(&new, &file)).map_err(failed)
}

/// Alerts on each run of `recover-owner` since the last look, also one that changed no group.
fn recovered(directory: &Path, bus: &Bus) -> io::Result<()> {
    let taken = directory.join("recovered.taken");
    // One left by a Node that stopped half way is told first.
    if !taken.exists() {
        match fs::rename(directory.join(RECOVERED), &taken) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            done => done?,
        }
    }
    fs::read_to_string(&taken)?.lines().for_each(|account| tell(bus, "owner.recovered", account));
    fs::remove_file(taken)
}

/// `porthmos-node recover-owner <account>`, run as root: makes the account an owner. It only adds groups.
/// Audited before and after, and alerted by the running Node, or by the next one to start.
pub fn recover(args: Vec<OsString>) -> Result<String, Error> {
    if !Uid::effective().is_root() {
        return Err(refused("only root may recover an owner"));
    }
    let usage = || refused("usage: recover-owner <account>");
    let [account] = <[OsString; 1]>::try_from(args).map_err(|_| usage())?;
    let account = account.into_string().map_err(|_| usage())?;
    if User::from_name(&account).map_err(failed)?.is_none() {
        return Err(refused("no such account"));
    }
    let groups = Groups::default();
    // Not audited, not done.
    record_as_node(&account, "requested")?;
    let added = Command::new("/usr/sbin/usermod")
        .args(["-aG", &format!("{},{}", groups.viewer, groups.owner), "--", &account])
        .status();
    if !added.is_ok_and(|status| status.success()) {
        record_as_node(&account, "failed")?;
        return Err(refused("usermod could not add the groups"));
    }
    record_as_node(&account, "ok")?;
    Ok(format!("{account} is an owner; the Node alerts the notify channels within a minute of running"))
}

/// The Node's files are written as the Node's user: root must not follow what that user could have put there.
fn record_as_node(account: &str, outcome: &str) -> Result<(), Error> {
    let node = User::from_name("porthmos").map_err(failed)?.ok_or_else(|| refused("no porthmos user"))?;
    let mut command = Command::new(std::env::current_exe().map_err(failed)?);
    command.args(["recovery-record", DATABASE, account, outcome]).uid(node.uid.as_raw()).gid(node.gid.as_raw());
    if std::env::var_os("SUDO_USER").is_none() {
        command.env("SUDO_USER", "root");
    }
    let status = command.status().map_err(failed)?;
    status.success().then_some(()).ok_or_else(|| refused("the recovery cannot be audited, so it stops here"))
}

/// `porthmos-node recovery-record <database> <account> <outcome>`, the half of `recover` run as the Node's user.
pub fn record(args: Vec<OsString>) -> Result<(), Error> {
    let usage = || refused("usage: recovery-record <database> <account> <requested|ok|failed>");
    let [database, account, outcome] = <[OsString; 3]>::try_from(args).map_err(|_| usage())?;
    let account = account.into_string().map_err(|_| usage())?;
    let outcome = match outcome.to_str() {
        Some("requested") => Outcome::Requested,
        Some("ok") => Outcome::Ok,
        Some("failed") => Outcome::Failed,
        _ => return Err(usage()),
    };
    if Uid::effective().is_root() {
        return Err(refused("not as root"));
    }
    let database = Path::new(&database);
    let by = control::operator()?;
    let payload = json!({ "subject": by.label(), "resource": format!("user:{account}") });
    handler::append(&control::audit(database)?, &by, "node.owner_recover", outcome, payload)?;
    if matches!(outcome, Outcome::Ok) {
        let file = database.with_file_name(RECOVERED);
        let mut file = fs::OpenOptions::new().append(true).create(true).mode(0o600).open(file).map_err(failed)?;
        writeln!(file, "{account}").map_err(failed)?;
    }
    Ok(())
}

fn refused(why: &str) -> Error {
    Error::new("node.recover_refused").cause(why)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.owners_failed").cause(error)
}

#[cfg(test)]
mod tests {
    use crate::bus;

    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn every_change_of_owners_and_every_recovery_is_audited_and_told_once() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let bus = bus::new();
        let mut events = bus.subscribe();
        let mut look = |now: &[&str]| {
            compare(dir.path(), &log, &bus, &set(now)).unwrap();
            recovered(dir.path(), &bus).unwrap();
            std::iter::from_fn(|| events.try_recv().ok())
                .map(|event| format!("{} {} {}", event.source, event.kind, event.about))
                .collect::<Vec<_>>()
        };
        assert!(look(&["anna"]).is_empty(), "the first look only records");
        assert!(look(&["anna"]).is_empty());
        assert_eq!(look(&["anna", "bob"]), ["node owner.added bob"]);
        assert_eq!(look(&["bob"]), ["node owner.removed anna"]);
        fs::write(dir.path().join(RECOVERED), "bob\n").unwrap();
        assert_eq!(look(&["bob"]), ["node owner.recovered bob"]);
        assert!(look(&["bob"]).is_empty());
        fs::write(dir.path().join(SEEN), "not a list").unwrap();
        assert_eq!(look(&["bob"]), ["node owner.added bob"]);
        let audit = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        for action in ["node.owners_seen", "node.owner_added", "node.owner_removed"] {
            assert!(audit.contains(action), "{action}");
        }
    }

    #[test]
    fn recovery_is_refused_without_root() {
        if Uid::effective().is_root() {
            return;
        }
        assert_eq!(recover(vec!["root".into()]).unwrap_err().code, "node.recover_refused");
    }
}
