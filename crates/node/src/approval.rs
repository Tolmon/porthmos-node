//! What root has approved. `sudo porthmos-node approve <plan>` writes one record per project, which
//! `porthmos-deploy` and `porthmos-blueprints` read before they run anything. The Node cannot write it, so a
//! compromised Node can get nothing run that root has not seen.
//!
//! The plan comes from the Node and is not trusted: root is shown exactly what will be stored, in printable
//! ASCII only, and says yes or no.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::PathBuf,
    process::{Command, Stdio},
};

use nix::unistd::{Uid, User};
use porthmos_audit::{AuditLog, Outcome};
use porthmos_error::Error;
use porthmos_module_repo::App;
use porthmos_ops::{Subject, SubjectKind};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{blueprints, handler};

pub const DIR: &str = "/var/lib/porthmos-approvals";
const DATABASE: &str = "/var/lib/porthmos-node/node.db";
/// The most of a record, or of what the Node says one is.
const BYTES: u64 = 1 << 20;

/// All that the two services may run for one project.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub project: String,
    pub environment: String,
    pub plan: String,
    /// Set by root, so that approving the same plan again gives another record.
    #[serde(default)]
    pub approved_at: String,
    /// To be run, as name to version.
    pub blueprints: BTreeMap<String, u32>,
    /// Every app of the environment.
    pub apps: BTreeMap<String, Approved>,
    /// To be taken away, as `<environment>/<app>`.
    pub remove: BTreeSet<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approved {
    pub app: App,
    /// The version of each variable that is a secret reference. The values are not bound.
    #[serde(default)]
    pub secrets: BTreeMap<String, u64>,
}

/// Lower case, digits and `-`, as the names of projects and environments are.
fn plain(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The records, which only `owner` may have written.
#[derive(Clone)]
pub struct Store {
    pub dir: PathBuf,
    /// Root, but for tests.
    pub owner: u32,
}

impl Default for Store {
    fn default() -> Self {
        Self { dir: DIR.into(), owner: 0 }
    }
}

impl Store {
    /// The owner's and closed to everyone else.
    fn closed(&self, found: &fs::Metadata) -> bool {
        found.uid() == self.owner && found.mode() & 0o077 == 0
    }

    fn read(&self, project: &str) -> Result<Vec<u8>, &'static str> {
        const UNTRUSTED: &str = "approval.untrusted";
        let missing = |error: io::Error| match error.kind() {
            io::ErrorKind::NotFound => "approval.missing",
            _ => UNTRUSTED,
        };
        if !plain(project) {
            return Err("approval.missing");
        }
        let dir = fs::symlink_metadata(&self.dir).map_err(missing)?;
        if !dir.is_dir() || !self.closed(&dir) {
            return Err(UNTRUSTED);
        }
        let path = self.dir.join(format!("{project}.json"));
        let flags = nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK;
        let file = OpenOptions::new().read(true).custom_flags(flags).open(path).map_err(missing)?;
        let found = file.metadata().map_err(missing)?;
        if !found.is_file() || !self.closed(&found) || found.len() > BYTES {
            return Err(UNTRUSTED);
        }
        let mut bytes = Vec::new();
        file.take(BYTES).read_to_end(&mut bytes).map_err(missing)?;
        Ok(bytes)
    }

    /// The record of `project`, and what tells it from every other. An error is a code.
    pub fn load(&self, project: &str) -> Result<(Record, String), &'static str> {
        let bytes = self.read(project)?;
        let record: Record = serde_json::from_slice(&bytes).map_err(|_| "approval.untrusted")?;
        if record.project != project {
            return Err("approval.untrusted");
        }
        Ok((record, Sha256::digest(&bytes).iter().map(|byte| format!("{byte:02x}")).collect()))
    }

    /// Replaces the record of `project` whole, or takes it away.
    fn write(&self, project: &str, bytes: Option<&[u8]>) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(&self.dir) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let dir = fs::symlink_metadata(&self.dir)?;
        if !plain(project) || !dir.is_dir() || !self.closed(&dir) {
            return Err(io::Error::other(format!("{} is not closed to others", self.dir.display())));
        }
        let path = self.dir.join(format!("{project}.json"));
        match bytes {
            Some(bytes) => {
                let new = self.dir.join(format!(".{project}.new"));
                // One left by a run that was cut off.
                let _ = fs::remove_file(&new);
                let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
                file.write_all(bytes)?;
                file.sync_all()?;
                fs::rename(&new, path)?;
            }
            None => fs::remove_file(path)?,
        }
        File::open(&self.dir)?.sync_all()
    }
}

/// `text` with everything outside printable ASCII written as JSON's `\u` escapes, so that a terminal shows all
/// of it. For JSON as serde writes it, where such a character can only stand in a string: it reads back the same.
fn visible(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for one in text.chars() {
        if matches!(one, ' '..='~' | '\n') {
            shown.push(one);
        } else {
            one.encode_utf16(&mut [0; 2]).iter().for_each(|unit| shown.push_str(&format!("\\u{unit:04x}")));
        }
    }
    shown
}

/// What the Node says the plan `plan` is, as the record to store.
fn judged(said: &[u8], plan: &str, now: String) -> Result<(Record, String), Error> {
    let mut record: Record =
        serde_json::from_slice(said).map_err(|_| refused("what the Node gave is not a plan's record"))?;
    let named = |key: &String| key.split_once('/').is_some_and(|(environment, app)| plain(environment) && plain(app));
    let known = record
        .blueprints
        .iter()
        .all(|(name, version)| blueprints::builtin(name).is_some_and(|(_, one)| one.version() == *version));
    let named = record.remove.iter().all(named) && record.apps.keys().all(|name| plain(name));
    if record.plan != plan || !plain(&record.project) || !plain(&record.environment) || !named || !known {
        return Err(refused("what the Node gave does not fit the plan asked for"));
    }
    record.approved_at = now;
    let text = visible(&serde_json::to_string_pretty(&record).map_err(failed)?);
    if text.len() as u64 >= BYTES {
        return Err(refused("the plan is too large to approve"));
    }
    Ok((record, text + "\n"))
}

/// Runs this program as the Node's user and gives what it printed. Its database is the Node's to fill, so
/// nothing of it is trusted, and it gets no terminal: it could type into root's.
fn as_node(words: &[&str]) -> Result<Vec<u8>, Error> {
    let node = User::from_name("porthmos").map_err(failed)?.ok_or_else(|| refused("no porthmos user"))?;
    let mut command = Command::new(std::env::current_exe().map_err(failed)?);
    command.args(["control", DATABASE]).args(words).uid(node.uid.as_raw()).gid(node.gid.as_raw());
    command.env_clear().env("SUDO_USER", std::env::var_os("SUDO_USER").unwrap_or_else(|| "root".into()));
    command.current_dir("/").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // SAFETY: `setsid` is safe to call after a fork.
    unsafe { command.pre_exec(|| nix::unistd::setsid().map(drop).map_err(io::Error::from)) };
    let mut child = command.spawn().map_err(failed)?;
    let mut said = Vec::new();
    let stdout = child.stdout.take().expect("stdout is piped");
    stdout.take(BYTES).read_to_end(&mut said).map_err(failed)?;
    let output = child.wait_with_output().map_err(failed)?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(refused(&visible(why.trim_end())));
    }
    Ok(said)
}

/// `porthmos-node approve <plan>`, run as root: shows the plan, and on `yes` records it and approves it.
pub fn approve(args: Vec<OsString>) -> Result<String, Error> {
    if !Uid::effective().is_root() {
        return Err(refused("only root may approve a plan"));
    }
    let usage = || refused("usage: approve <plan id>");
    let [plan] = <[OsString; 1]>::try_from(args).map_err(|_| usage())?;
    let plan = plan.into_string().map_err(|_| usage())?;
    if !plan.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(usage());
    }
    let said = as_node(&["statement", &plan])?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
    let (record, text) = judged(&said, &plan, now)?;
    println!("{text}");
    print!("This is all that will be allowed to run for {}. Type yes to approve: ", record.project);
    io::stdout().flush().map_err(failed)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(failed)?;
    if answer.trim_end() != "yes" {
        return Err(refused("not approved"));
    }
    let store = Store::default();
    let before = match store.read(&record.project) {
        Ok(bytes) => Some(bytes),
        Err("approval.missing") => None,
        Err(code) => return Err(refused(code)),
    };
    // Before the Node knows it is approved, as the Node asks for it at once.
    store.write(&record.project, Some(text.as_bytes())).map_err(failed)?;
    let done = record_audit(&store, &record).and_then(|()| as_node(&["approve", &plan]));
    match done {
        Ok(said) => Ok(String::from_utf8_lossy(&said).trim_end().to_owned()),
        Err(error) => {
            match before {
                Some(before) => store.write(&record.project, Some(&before)),
                None => store.write(&record.project, None),
            }
            .map_err(failed)?;
            Err(error)
        }
    }
}

/// Root's own note of who approved what, which the Node cannot rewrite.
fn record_audit(store: &Store, record: &Record) -> Result<(), Error> {
    let log = AuditLog::open(&store.dir.join("audit.jsonl"), chrono::Utc::now).map_err(failed)?;
    let by = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
    let by = Subject::new(SubjectKind::User, by);
    let payload = json!({ "subject": by.label(), "resource": record.project, "plan": record.plan });
    handler::append(&log, &by, "approval.record", Outcome::Requested, payload)
}

fn refused(why: &str) -> Error {
    Error::new("node.approve_refused").cause(why)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::new("node.approve_failed").cause(error)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;

    fn store(dir: &tempfile::TempDir) -> Store {
        Store { dir: dir.path().join("approvals"), owner: Uid::effective().as_raw() }
    }

    fn said(project: &str, image: &str) -> Vec<u8> {
        let plan = "a".repeat(64);
        serde_json::to_vec(&json!({
            "project": project, "environment": "prod", "plan": plan, "blueprints": {},
            "apps": { "web": { "app": { "image": image } } }, "remove": [],
        }))
        .unwrap()
    }

    #[test]
    fn only_a_record_the_owner_alone_can_write_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir);
        assert_eq!(store.load("shop").unwrap_err(), "approval.missing");
        let (_, text) = judged(&said("shop", "nginx"), &"a".repeat(64), "now".into()).unwrap();
        store.write("shop", Some(text.as_bytes())).unwrap();
        assert_eq!(store.load("shop").unwrap().0.apps["web"].app.image, "nginx");
        let path = store.dir.join("shop.json");
        let mode = |path: &PathBuf, mode| fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        for (file, directory) in [(0o620, 0o700), (0o602, 0o700), (0o644, 0o700), (0o600, 0o770), (0o600, 0o755)] {
            mode(&path, file);
            mode(&store.dir, directory);
            assert_eq!(store.load("shop").unwrap_err(), "approval.untrusted", "{file:o} {directory:o}");
        }
        assert!(store.write("shop", Some(b"x")).is_err(), "not written into an open directory");
        mode(&store.dir, 0o700);
        // Another's.
        let other = Store { owner: store.owner + 1, ..store.clone() };
        assert_eq!(other.load("shop").unwrap_err(), "approval.untrusted");
        // A link, even to a good one, and another project's record under this name.
        fs::rename(&path, store.dir.join("real")).unwrap();
        symlink(store.dir.join("real"), &path).unwrap();
        assert_eq!(store.load("shop").unwrap_err(), "approval.untrusted");
        fs::remove_file(&path).unwrap();
        fs::rename(store.dir.join("real"), store.dir.join("blog.json")).unwrap();
        assert_eq!(store.load("blog").unwrap_err(), "approval.untrusted");
    }

    #[test]
    fn a_hostile_plan_is_refused_or_shown_whole() {
        let plan = "a".repeat(64);
        for bad in ["../../etc/cron.d/x", "a/b", "", "a.b"] {
            assert!(judged(&said(bad, "nginx"), &plan, String::new()).is_err(), "{bad}");
        }
        assert!(judged(&said("shop", "nginx"), &"b".repeat(64), String::new()).is_err(), "another plan");
        let extra = String::from_utf8(said("shop", "nginx")).unwrap().replacen('{', r#"{"command":"id","#, 1);
        assert!(judged(extra.as_bytes(), &plan, String::new()).is_err());
        // Escape sequences, and characters that a terminal hides or reorders.
        let image = "nginx\u{1b}[2K\r\u{7f}\u{9b}\u{202e}\u{e0041}";
        let (_, text) = judged(&said("shop", image), &plan, String::new()).unwrap();
        assert!(text.bytes().all(|b| b == b'\n' || (b' '..=b'~').contains(&b)), "{text}");
        let read: Record = serde_json::from_str(&text).unwrap();
        assert_eq!(read.apps["web"].app.image, image);
    }
}
