//! One fetch: `git` in a folder made for it, the manifest's files out of the commit, then the checkout.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::{interval, timeout},
};
use zeroize::Zeroizing;

use crate::{CHECKOUTS, Named};

#[derive(Clone, Copy)]
pub struct Limits {
    /// For all of one fetch.
    pub time: Duration,
    /// What the fetched repository may take on disk. The unit limits each file to half of it (`LimitFSIZE`).
    pub disk: u64,
}

pub const LIMITS: Limits = Limits { time: Duration::from_secs(120), disk: 64 << 20 };

/// The largest `ls-tree` answer read, and so the most manifest files.
const MAX_LISTING: usize = 128 * 1024;
/// All the manifest's files together.
const MAX_MANIFEST: u64 = 8 << 20;
/// Of what `git` and `ssh` print on stderr, to tell what went wrong. None of it is repeated.
const MAX_STDERR: usize = 8 * 1024;

pub struct Fetcher {
    /// The module's own folder.
    pub folder: PathBuf,
    /// A folder in memory, for the key while it is used.
    pub runtime: PathBuf,
    pub ssh: PathBuf,
    pub limits: Limits,
    pub users: Users,
}

/// `/etc/passwd` as it was at the start: the sandbox grants that file, not whatever replaces it.
pub struct Users {
    path: PathBuf,
    file: Option<u64>,
}

impl Users {
    pub fn new(path: PathBuf) -> Self {
        let file = fs::metadata(&path).ok().map(|metadata| metadata.ino());
        Self { path, file }
    }

    pub(crate) fn replaced(&self) -> bool {
        Self::new(self.path.clone()).file != self.file
    }
}

/// A failure is its code, such as `repo.auth`.
type Result<T> = std::result::Result<T, &'static str>;

struct File {
    path: String,
    object: String,
    size: u64,
}

/// Removed when dropped.
struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0).or_else(|_| fs::remove_dir_all(&self.0));
    }
}

fn local(_: io::Error) -> &'static str {
    "repo.local"
}

impl Fetcher {
    pub(crate) fn checkout(&self, name: &Path) -> PathBuf {
        self.folder.join(CHECKOUTS).join(name)
    }

    pub(crate) fn record(&self, name: &str) -> PathBuf {
        self.folder.join(format!("commit-{name}"))
    }

    /// Returns the commit whose manifest is now the checkout. On an error the last one stays.
    pub async fn fetch(&self, named: &Named) -> Result<String> {
        let Some(key) = &named.key else { return Err("repo.no_key") };
        timeout(self.limits.time, self.read(named, key)).await.unwrap_or(Err("repo.timeout"))
    }

    /// The commit the branch is at now, without fetching it.
    pub async fn tip(&self, named: &Named) -> Result<String> {
        let Some(key) = &named.key else { return Err("repo.no_key") };
        let ask = async {
            let repository = self.scratch()?;
            let branch = format!("refs/heads/{}", named.repo.branch);
            let arguments = ["ls-remote", "--quiet", "--", &named.repo.url, &branch];
            let said = self.remote(&repository.0, named, key, &arguments).await?;
            let said = String::from_utf8_lossy(&said);
            // The pattern also matches the end of a longer name.
            let tip = said.lines().filter_map(|line| line.split_once('\t')).find(|(_, name)| *name == branch);
            tip.map_or(Err("repo.no_branch"), |(commit, _)| hex(commit))
        };
        timeout(self.limits.time, ask).await.unwrap_or(Err("repo.timeout"))
    }

    /// An empty bare repository, made anew.
    fn scratch(&self) -> Result<Temporary> {
        let repository = Temporary(self.folder.join("fetch"));
        // Left over from a fetch that was cut off.
        let _ = fs::remove_dir_all(&repository.0);
        // Made by hand: `git init` wants to `chmod`, which a module may not.
        make(&repository.0.join("objects")).map_err(local)?;
        make(&repository.0.join("refs")).map_err(local)?;
        write_new(&repository.0.join("HEAD"), b"ref: refs/heads/none\n").map_err(local)?;
        Ok(repository)
    }

    /// Runs a `git` command that reaches the server, with the key in a file for only as long.
    async fn remote(&self, repository: &Path, named: &Named, key: &str, arguments: &[&str]) -> Result<Vec<u8>> {
        let repo = &named.repo;
        let private = Temporary(self.runtime.join("key"));
        let known = Temporary(self.runtime.join("known_hosts"));
        let _ = fs::remove_file(&private.0);
        let _ = fs::remove_file(&known.0);
        // `secret set` drops the final line break, which OpenSSH wants in a key.
        let key = Zeroizing::new([key.trim_end(), "\n"].concat());
        write_new(&private.0, key.as_bytes()).map_err(local)?;
        write_new(&known.0, format!("porthmos-repo {}\n", repo.host_key).as_bytes()).map_err(local)?;
        let ssh = self.ssh_command(&private.0, &known.0, &repo.host_key);
        self.git(repository, Some(&ssh), arguments, 4096).await
    }

    async fn read(&self, named: &Named, key: &str) -> Result<String> {
        let repository = self.scratch()?;
        let staging = Temporary(self.folder.join("staging"));
        let _ = fs::remove_dir_all(&staging.0);

        let repo = &named.repo;
        let refspec = format!("+refs/heads/{}:refs/heads/fetched", repo.branch);
        let fetch = ["fetch", "--quiet", "--depth=1", "--no-tags", "--no-recurse-submodules", "--"];
        let arguments = [&fetch[..], &[&repo.url, &refspec]].concat();
        self.remote(&repository.0, named, key, &arguments).await?;

        let commit = self.git(&repository.0, None, &["rev-parse", "--verify", "refs/heads/fetched^{commit}"], 128);
        let commit = hex(&String::from_utf8_lossy(&commit.await?))?;
        let files = self.files(&repository.0, &commit).await?;
        make(&staging.0).map_err(local)?;
        for file in &files {
            let blob = self.git(&repository.0, None, &["cat-file", "blob", &file.object], file.size as usize).await?;
            let path = staging.0.join(&file.path);
            make(path.parent().unwrap_or(&staging.0)).map_err(local)?;
            write_new(&path, &blob).map_err(local)?;
        }
        // The manifest's own words can repeat the repository's, so only the first code is logged.
        let manifest = porthmos_manifest::load(&staging.0).map_err(|errors| {
            if let Some(error) = errors.first() {
                tracing::warn!("repo {}: {}", named.name, error.code);
            }
            "repo.invalid"
        })?;
        if manifest.name != named.name {
            return Err("repo.other_project");
        }

        make(&self.folder.join(CHECKOUTS)).map_err(local)?;
        let checkout = self.checkout(Path::new(&named.name));
        let old = Temporary(self.folder.join("old"));
        let _ = fs::remove_dir_all(&old.0);
        // Gone first: cut off in between, the checkout is of no known commit.
        let _ = fs::remove_file(self.record(&named.name));
        if checkout.exists() {
            fs::rename(&checkout, &old.0).map_err(local)?;
        }
        fs::rename(&staging.0, &checkout).map_err(local)?;
        let record = format!("{commit} {} {} {}", repo.url, repo.branch, crate::digest(named));
        fs::write(self.record(&named.name), record).map_err(local)?;
        Ok(commit)
    }

    /// What `porthmos_manifest::load` reads: `project.toml`, `env/*.toml` and `blueprints/*.toml`.
    async fn files(&self, repository: &Path, commit: &str) -> Result<Vec<File>> {
        let list = ["ls-tree", "-z", "-l", "--full-tree", commit, "--"];
        let top = [&list[..], &["project.toml", "env", "blueprints"]].concat();
        let top = self.git(repository, None, &top, MAX_LISTING).await?;
        let mut files = Vec::new();
        let mut folders = Vec::new();
        for (mode, object, size, path) in entries(&top)? {
            match (path, mode) {
                ("project.toml", "100644" | "100755") => files.push(file(path, object, size)?),
                ("env", "040000") => folders.push("env/"),
                ("blueprints", "040000") => folders.push("blueprints/"),
                // A symbolic link or a submodule, or a file where a folder goes.
                _ => return Err("repo.unsafe_file"),
            }
        }
        if !folders.is_empty() {
            let inside = [&list[..], &folders].concat();
            let inside = self.git(repository, None, &inside, MAX_LISTING).await?;
            for (mode, object, size, path) in entries(&inside)? {
                let name = path.split_once('/').map_or("", |(_, name)| name);
                if !name.ends_with(".toml") {
                    continue;
                }
                // A name the manifest would take, and no other, becomes a path here.
                let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
                if !matches!(mode, "100644" | "100755") || !name.bytes().all(plain) {
                    return Err("repo.unsafe_file");
                }
                files.push(file(path, object, size)?);
            }
        }
        if files.iter().map(|file| file.size).sum::<u64>() > MAX_MANIFEST {
            return Err("repo.too_large");
        }
        Ok(files)
    }

    /// `git` runs `GIT_SSH_COMMAND` through a shell: every word here is ours or has passed `Repo::validate`.
    fn ssh_command(&self, key: &Path, known: &Path, host_key: &str) -> String {
        let kind = match host_key.split(' ').next() {
            Some("ssh-rsa") => "rsa-sha2-512,rsa-sha2-256",
            kind => kind.unwrap_or_default(),
        };
        let options = [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "PreferredAuthentications=publickey",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "HostKeyAlias=porthmos-repo",
            "CheckHostIP=no",
            "UpdateHostKeys=no",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "ConnectTimeout=20",
            "ServerAliveInterval=15",
        ];
        let mut command = format!("'{}' -F /dev/null", self.ssh.display());
        for option in options {
            command.push_str(&format!(" -o {option}"));
        }
        command
            + &format!(
                " -o HostKeyAlgorithms={kind} -o 'UserKnownHostsFile=\"{}\"' -o 'IdentityFile=\"{}\"'",
                known.display(),
                key.display()
            )
    }

    /// Runs `git` on `repository` with no configuration but what is given here, and returns at most `most` bytes
    /// of what it prints. It and what it starts are killed if it prints more, outgrows the disk limit, or this
    /// is dropped.
    async fn git(&self, repository: &Path, ssh: Option<&str>, arguments: &[&str], most: usize) -> Result<Vec<u8>> {
        let mut command = Command::new("/usr/bin/git");
        command.env_clear().envs([
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/nonexistent"),
            ("LC_ALL", "C"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_ALLOW_PROTOCOL", "ssh"),
            ("GIT_TERMINAL_PROMPT", "0"),
            ("GIT_SSH_VARIANT", "ssh"),
            ("OPENSSL_CONF", "/dev/null"),
        ]);
        if let Some(ssh) = ssh {
            command.env("GIT_SSH_COMMAND", ssh);
        }
        command.arg("--git-dir").arg(repository);
        // Small enough for the module's memory limit, and the objects in one pack, which `LimitFSIZE` bounds.
        for setting in [
            "core.hooksPath=/dev/null",
            "core.bigFileThreshold=1m",
            "core.deltaBaseCacheLimit=4m",
            "core.packedGitWindowSize=1m",
            "core.packedGitLimit=16m",
            "pack.threads=1",
            "gc.auto=0",
            "maintenance.auto=false",
            "fetch.unpackLimit=1",
            "fetch.fsckObjects=true",
        ] {
            command.args(["-c", setting]);
        }
        command.args(arguments).current_dir(repository).env("TMPDIR", repository);
        command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command.process_group(0).kill_on_drop(true);
        let mut child = command.spawn().map_err(local)?;
        let mut group = Group(child.id().and_then(|id| i32::try_from(id).ok()));
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let output = async { tokio::join!(head(stdout, most + 1), head(stderr, MAX_STDERR), child.wait()) };
        tokio::pin!(output);
        let mut watch = interval(Duration::from_millis(100));
        let (stdout, stderr, status) = loop {
            tokio::select! {
                done = &mut output => break done,
                _ = watch.tick() => {
                    if size(repository) > self.limits.disk {
                        return Err("repo.too_large");
                    }
                }
            }
        };
        // Reaped: its number may be another's by now.
        group.0 = None;
        if stdout.len() > most {
            return Err("repo.too_large");
        }
        if status.map_err(local)?.success() {
            return Ok(stdout);
        }
        Err(why(&String::from_utf8_lossy(&stderr), ssh.is_some()))
    }
}

/// Kills the process group, `git`'s `ssh` and `index-pack` with it, unless disarmed.
struct Group(Option<i32>);

impl Drop for Group {
    fn drop(&mut self) {
        if let Some(group) = self.0 {
            let _ = killpg(Pid::from_raw(group), Signal::SIGKILL);
        }
    }
}

/// A code for what `git` or `ssh` said.
fn why(said: &str, fetching: bool) -> &'static str {
    let has = |words: &[&str]| words.iter().any(|word| said.contains(word));
    if has(&["Host key verification failed", "no matching host key type"]) {
        "repo.host_key"
    } else if has(&["Permission denied (", "error in libcrypto", "invalid format"]) {
        "repo.auth"
    } else if has(&["couldn't find remote ref"]) {
        "repo.no_branch"
    } else if has(&["File too large", "died of signal 25", "File size limit"]) {
        "repo.too_large"
    } else if fetching {
        "repo.unreachable"
    } else {
        "repo.broken"
    }
}

/// The first `keep` bytes; the rest is read and dropped, so that the writer is not stopped.
async fn head(from: Option<impl AsyncRead + Unpin>, keep: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(mut from) = from else { return kept };
    let mut chunk = [0; 4096];
    while let Ok(read @ 1..) = from.read(&mut chunk).await {
        let room = keep.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..read.min(room)]);
    }
    kept
}

/// What a folder's files take, without following links.
fn size(folder: &Path) -> u64 {
    let entries = fs::read_dir(folder).into_iter().flatten().flatten();
    entries
        .map(|entry| match entry.metadata() {
            Ok(metadata) if metadata.is_dir() => size(&entry.path()),
            Ok(metadata) => metadata.blocks() * 512,
            Err(_) => 0,
        })
        .sum()
}

/// `mode type object size<TAB>path` entries, each ending in a zero byte.
fn entries(listing: &[u8]) -> Result<Vec<(&str, &str, &str, &str)>> {
    let listing = std::str::from_utf8(listing).map_err(|_| "repo.unsafe_file")?;
    listing
        .split_terminator('\0')
        .map(|line| {
            let (about, path) = line.split_once('\t')?;
            let mut about = about.split_ascii_whitespace();
            let (mode, _, object, size) = (about.next()?, about.next()?, about.next()?, about.next()?);
            Some((mode, object, size, path))
        })
        .collect::<Option<_>>()
        .ok_or("repo.broken")
}

fn file(path: &str, object: &str, size: &str) -> Result<File> {
    let size: u64 = size.parse().map_err(|_| "repo.broken")?;
    if size > porthmos_manifest::MAX_FILE_BYTES as u64 {
        return Err("repo.too_large");
    }
    Ok(File { path: path.into(), object: hex(object)?, size })
}

fn hex(object: &str) -> Result<String> {
    let object = object.trim();
    let valid = matches!(object.len(), 40 | 64) && object.bytes().all(|b| b.is_ascii_hexdigit());
    valid.then(|| object.to_owned()).ok_or("repo.broken")
}

fn make(folder: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)
}

/// A new file only its owner can read; an existing one is not written through.
fn write_new(path: &Path, value: &[u8]) -> io::Result<()> {
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(value)
}
