#[cfg(feature = "http")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    fmt, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::Duration,
};

use semver::Version;

#[cfg(feature = "http")]
use crate::fetch::Fetcher;
use crate::{
    FetchError, Product, Staged, UpdateDir, UpdateInfo, find_staged, sha256_hex_of_file,
    staged::{is_another_process_at_work, record_staged},
    unpack::{extract_binary_named, health_check},
};

/// Why an update was not staged.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StageError {
    /// The archive could not be downloaded or does not match the manifest.
    Download(FetchError),
    /// The program could not be taken out of the archive.
    Unpack(String),
    /// The unpacked program does not run or reports another version.
    HealthCheck(String),
    /// The update folder could not be written.
    Disk(String),
    /// The caller cancelled.
    Cancelled,
}

impl fmt::Display for StageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StageError::Download(error) => write!(f, "couldn't download the update: {error}"),
            StageError::Unpack(text) => write!(f, "couldn't unpack the update: {text}"),
            StageError::HealthCheck(text) => write!(f, "the downloaded update does not run: {text}"),
            StageError::Disk(text) => write!(f, "couldn't store the update: {text}"),
            StageError::Cancelled => f.write_str("staging the update was cancelled"),
        }
    }
}

impl std::error::Error for StageError {}

#[cfg(feature = "http")]
const ARCHIVE_TIMEOUT: Duration = Duration::from_secs(20 * 60);
const MAX_BINARY_BYTES: u64 = 256 * 1024 * 1024;
const HEALTH_TIMEOUT: Duration = Duration::from_secs(10);
const ARCHIVE_FILE: &str = "archive";

/// Downloads and stages updates of one product.
#[cfg(feature = "http")]
pub struct Stager {
    product: Product,
    fetcher: Fetcher,
    dir: UpdateDir,
}

fn disk(error: impl fmt::Display) -> StageError {
    StageError::Disk(error.to_string())
}

fn remove_folder(path: &Path) {
    let _ = fs::remove_dir_all(path);
}

fn scratch_folder(dir: &UpdateDir) -> PathBuf {
    dir.path().join(format!("download.{}", std::process::id()))
}

fn already_staged(dir: &UpdateDir, update: &UpdateInfo) -> Option<Staged> {
    find_staged(dir, &Version::new(0, 0, 0)).filter(|staged| staged.version == update.version)
}

/// Stages an archive you downloaded yourself. Its size and checksum must match the manifest; the file is not changed.
pub fn stage_archive(
    product: Product, dir: &UpdateDir, update: &UpdateInfo, archive: &Path,
) -> Result<Staged, StageError> {
    if let Some(staged) = already_staged(dir, update) {
        return Ok(staged);
    }
    let scratch = scratch_folder(dir);
    let outcome =
        copy_matching(archive, &scratch, update).and_then(|copy| unpack_and_record(product, dir, update, &copy));
    remove_folder(&scratch);
    outcome
}

/// Checks a private copy, so the file cannot change between the check and the unpacking.
fn copy_matching(archive: &Path, scratch: &Path, update: &UpdateInfo) -> Result<PathBuf, StageError> {
    fs::create_dir_all(scratch).map_err(disk)?;
    let copy = scratch.join(ARCHIVE_FILE);
    let expected = update.artifact.size;
    let mut source = fs::File::open(archive).map_err(disk)?.take(expected.saturating_add(1));
    let actual = fs::File::create(&copy).and_then(|mut file| io::copy(&mut source, &mut file)).map_err(disk)?;
    if actual != expected {
        return Err(StageError::Download(FetchError::SizeMismatch { expected, actual }));
    }
    if sha256_hex_of_file(&copy).map_err(disk)? != update.artifact.sha256 {
        return Err(StageError::Download(FetchError::HashMismatch));
    }
    Ok(copy)
}

fn unpack_and_record(
    product: Product, dir: &UpdateDir, update: &UpdateInfo, archive: &Path,
) -> Result<Staged, StageError> {
    let staging = dir.path().join(format!("{}.staging-{}", update.version, std::process::id()));
    remove_folder(&staging);
    let outcome = unpack_into(product, dir, update, archive, &staging);
    remove_folder(&staging);
    outcome
}

fn unpack_into(
    product: Product, dir: &UpdateDir, update: &UpdateInfo, archive: &Path, staging: &Path,
) -> Result<Staged, StageError> {
    fs::create_dir_all(staging).map_err(disk)?;
    let program_file = product.program_file();
    let binary = staging.join(&program_file);
    extract_binary_named(archive, &binary, MAX_BINARY_BYTES, &program_file)
        .map_err(|error| StageError::Unpack(format!("{error:#}")))?;
    health_check(&binary, &update.version, HEALTH_TIMEOUT, product.program())
        .map_err(|error| StageError::HealthCheck(format!("{error:#}")))?;

    let sha256 = sha256_hex_of_file(&binary).map_err(disk)?;
    let size = fs::metadata(&binary).map_err(disk)?.len();
    let folder = dir.path().join(update.version.to_string());
    remove_folder(&folder);
    fs::rename(staging, &folder).map_err(disk)?;
    let staged = Staged { version: update.version.clone(), binary: folder.join(&program_file), sha256, size };
    record_staged(dir, &staged).map_err(disk)?;
    forget_other_versions(dir, &folder);
    Ok(staged)
}

fn forget_other_versions(dir: &UpdateDir, keep: &Path) {
    let Ok(entries) = fs::read_dir(dir.path()) else { return };
    for entry in entries.flatten() {
        if entry.path() != keep
            && entry.file_type().is_ok_and(|kind| kind.is_dir())
            && !is_another_process_at_work(&entry.path())
        {
            remove_folder(&entry.path());
        }
    }
}

#[cfg(feature = "http")]
impl Stager {
    /// Stages under `update_root/<product id>`.
    pub fn new(product: Product, update_root: impl Into<PathBuf>, user_agent: &str) -> Result<Stager, FetchError> {
        Stager::with_policy(product, UpdateDir::for_product(update_root, product), user_agent, true)
    }

    fn with_policy(product: Product, dir: UpdateDir, user_agent: &str, https_only: bool) -> Result<Stager, FetchError> {
        Ok(Stager { product, fetcher: Fetcher::new(user_agent, ARCHIVE_TIMEOUT, https_only)?, dir })
    }

    /// Downloads, checks and unpacks `update`; installs nothing.
    pub async fn stage(
        &self, update: &UpdateInfo, cancel: &AtomicBool, progress: &mut (dyn FnMut(u64, u64) + Send),
    ) -> Result<Staged, StageError> {
        if let Some(staged) = already_staged(&self.dir, update) {
            return Ok(staged);
        }
        let scratch = scratch_folder(&self.dir);
        let outcome = self.download_and_unpack(update, cancel, progress, &scratch).await;
        remove_folder(&scratch);
        outcome
    }

    async fn download_and_unpack(
        &self, update: &UpdateInfo, cancel: &AtomicBool, progress: &mut (dyn FnMut(u64, u64) + Send), scratch: &Path,
    ) -> Result<Staged, StageError> {
        fs::create_dir_all(scratch).map_err(disk)?;
        let archive = scratch.join(ARCHIVE_FILE);
        let artifact = &update.artifact;
        self.fetcher
            .get_to_file(&artifact.url, &archive, artifact.size, &artifact.sha256, cancel, progress)
            .await
            .map_err(|error| match error {
                FetchError::Cancelled => StageError::Cancelled,
                other => StageError::Download(other),
            })?;
        if cancel.load(Ordering::Relaxed) {
            return Err(StageError::Cancelled);
        }
        let (product, dir, update) = (self.product, self.dir.clone(), update.clone());
        tokio::task::spawn_blocking(move || unpack_and_record(product, &dir, &update, &archive))
            .await
            .map_err(|error| StageError::Unpack(error.to_string()))?
    }
}

#[cfg(test)]
mod tests;
