//! Who may do what over the socket. A role is a Linux group of the peer's account, which root assigns with
//! `usermod -aG`; the account is looked up at each connection, so a removal takes effect at the next one.

use std::{
    collections::{HashMap, VecDeque},
    ffi::CString,
    sync::{Arc, Mutex},
    time::Duration,
};

use nix::unistd::{Group, User, getgrouplist};
use porthmos_audit::AuditLog;
use porthmos_error::Error;
use tokio::{sync::Semaphore, task::spawn_blocking, time::Instant};

use crate::{refusals::Refusals, secrets::Secrets};

/// Each may do what the ones before it may.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    Operator,
    Owner,
}

impl Role {
    pub fn word(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Owner => "owner",
        }
    }

    /// The code of a refusal for want of this role, so the peer can tell which group is missing.
    pub(crate) fn missing(self) -> Error {
        Error::new(match self {
            Self::Viewer => "node.no_role",
            Self::Operator => "node.needs_operator",
            Self::Owner => "node.needs_owner",
        })
    }
}

/// The group that gives each role.
#[derive(Clone, Debug)]
pub struct Groups {
    pub viewer: String,
    pub operator: String,
    pub owner: String,
}

impl Default for Groups {
    fn default() -> Self {
        Self { viewer: "porthmos".into(), operator: "porthmos-operator".into(), owner: "porthmos-owner".into() }
    }
}

impl Groups {
    /// The highest role of `user`, or `None`. Every role needs the viewer's group, so leaving it takes them all
    /// away. A group that does not exist gives nothing; a failed lookup is an error.
    pub(crate) fn role(&self, user: &User) -> Result<Option<Role>, Error> {
        let failed = |error: nix::Error| Error::new("node.role_unknown").cause(error);
        let name = CString::new(user.name.as_str()).map_err(|_| Error::new("node.role_unknown"))?;
        let member = getgrouplist(&name, user.gid).map_err(failed)?;
        let is_in = |group: &str| {
            let group = Group::from_name(group).map_err(failed)?;
            Ok::<_, Error>(group.is_some_and(|group| member.contains(&group.gid)))
        };
        if !is_in(&self.viewer)? {
            return Ok(None);
        }
        Ok(Some(if is_in(&self.owner)? {
            Role::Owner
        } else if is_in(&self.operator)? {
            Role::Operator
        } else {
            Role::Viewer
        }))
    }
}

/// The most writes of one user in `WINDOW`, so that one account cannot rotate older entries out of the audit log.
pub const MAX_WRITES: usize = 60;
const WINDOW: Duration = Duration::from_secs(60 * 60);
/// The most log searches of one user in `WINDOW`, a page each, counted apart from writes: every one is audited.
pub const MAX_SEARCHES: usize = 300;

/// Account lookups running at once. One that hangs keeps its thread after its connection has gone, so they are
/// counted apart from connections, well within the unit's `TasksMax`.
const MAX_LOOKUPS: usize = 4;

type Taken = HashMap<u32, VecDeque<Instant>>;

/// Takes one of the `most` that `uid` has in `WINDOW`.
fn take(taken: &Mutex<Taken>, uid: u32, most: usize, code: &'static str) -> Result<(), Error> {
    let mut all = taken.lock().expect("no holder of the lock panics");
    let taken = all.entry(uid).or_default();
    while taken.front().is_some_and(|at| at.elapsed() >= WINDOW) {
        taken.pop_front();
    }
    if taken.len() >= most {
        return Err(Error::new(code));
    }
    taken.push_back(Instant::now());
    Ok(())
}

/// What the socket needs to judge a peer. Clones share the allowances.
///
/// shortcut: the write counts are kept in memory, so a restart (only root's to do) forgets them.
#[derive(Clone)]
pub struct Gate {
    groups: Groups,
    pub(crate) log: AuditLog,
    pub(crate) refusals: Refusals,
    writes: Arc<Mutex<Taken>>,
    searches: Arc<Mutex<Taken>>,
    /// One search at a time, for all: the module works on one.
    pub(crate) searching: Arc<Semaphore>,
    lookups: Arc<Semaphore>,
    secrets: Option<Arc<Secrets>>,
}

impl Gate {
    pub fn new(log: AuditLog, groups: Groups) -> Self {
        let (writes, searches, searching) = (Arc::default(), Arc::default(), Arc::new(Semaphore::new(1)));
        let lookups = Arc::new(Semaphore::new(MAX_LOOKUPS));
        Self { groups, refusals: Refusals::new(log.clone()), log, writes, searches, searching, lookups, secrets: None }
    }

    /// Lets owners change `secrets`, which must hold the database the socket is served from.
    pub fn with_secrets(self, secrets: Arc<Secrets>) -> Self {
        Self { secrets: Some(secrets), ..self }
    }

    pub(crate) fn secrets(&self) -> Option<&Secrets> {
        self.secrets.as_deref()
    }

    pub(crate) async fn role(&self, user: User) -> Result<Option<Role>, Error> {
        let groups = self.groups.clone();
        self.look_up(move || groups.role(&user)).await?
    }

    /// Runs an account lookup, which can wait on the network, off the runtime's thread. Only for reads: a
    /// connection that times out stops waiting while the work goes on.
    pub(crate) async fn look_up<T: Send + 'static>(
        &self, work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Error> {
        let slot = self.lookups.clone().acquire_owned().await.expect("the semaphore is never closed");
        let done = spawn_blocking(move || {
            let _slot = slot;
            work()
        });
        done.await.map_err(|error| Error::new("node.role_unknown").cause(error))
    }

    /// Takes one of `uid`'s writes, or refuses when the last hour used them all.
    pub(crate) fn take_write(&self, uid: u32) -> Result<(), Error> {
        take(&self.writes, uid, MAX_WRITES, "node.write_limit")
    }

    /// As `take_write`, for a log search.
    pub(crate) fn take_search(&self, uid: u32) -> Result<(), Error> {
        take(&self.searches, uid, MAX_SEARCHES, "node.search_limit")
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use tokio::time::timeout;

    use super::*;

    #[tokio::test]
    async fn hung_lookups_hold_their_places_and_not_the_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
        let gate = Gate::new(log, Groups::default());
        let wait = Duration::from_millis(50);
        let mut hung = Vec::new();
        for _ in 0..MAX_LOOKUPS {
            let (release, held) = mpsc::channel::<()>();
            // The caller gives up, as a connection does at its limit; the lookup goes on.
            assert!(timeout(wait, gate.look_up(move || held.recv())).await.is_err());
            hung.push(release);
        }
        assert!(timeout(wait, gate.look_up(|| ())).await.is_err());
        drop(hung);
        gate.look_up(|| ()).await.unwrap();
    }
}
