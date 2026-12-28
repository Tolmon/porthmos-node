use std::{collections::BTreeMap, fmt};

use chrono::{DateTime, Utc};
use semver::Version;
use serde::{Deserialize, Serialize};

/// The download for one target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// Where to fetch it; HTTPS.
    pub url: String,
    /// Its SHA-256, in lowercase hex.
    pub sha256: String,
    /// Its size in bytes.
    pub size: u64,
}

/// The contents of `latest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// The version announced.
    pub version: Version,
    /// When it was released.
    pub released: DateTime<Utc>,
    /// What changed.
    pub notes: String,
    /// What the manifest is for; a checker refuses one signed for another product or channel.
    pub product: String,
    /// The channel, as [`Channel::id`](crate::Channel::id) writes it.
    pub channel: String,
    /// A checker refuses the manifest from this time on, so an old one cannot be served forever.
    pub expires: DateTime<Utc>,
    /// The downloads by target triple.
    pub targets: BTreeMap<String, Artifact>,
}

/// Why a manifest was not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ManifestError {
    /// Not the JSON of a manifest.
    Json(String),
    /// There is no download.
    NoTargets,
    /// A download address is not HTTPS.
    InsecureUrl {
        /// Its target.
        target: String,
    },
    /// A checksum is not 64 lowercase hex characters.
    BadSha256 {
        /// Its target.
        target: String,
    },
    /// A download of no bytes.
    ZeroSize {
        /// Its target.
        target: String,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ManifestError::Json(reason) => f.write_str(reason),
            ManifestError::NoTargets => f.write_str("the manifest lists no targets"),
            ManifestError::InsecureUrl { target } => write!(f, "target \"{target}\": url must start with https://"),
            ManifestError::BadSha256 { target } => {
                write!(f, "target \"{target}\": sha256 must be 64 lowercase hex characters")
            }
            ManifestError::ZeroSize { target } => write!(f, "target \"{target}\": size must be greater than zero"),
        }
    }
}

impl std::error::Error for ManifestError {}

fn json_error(error: serde_json::Error) -> ManifestError {
    ManifestError::Json(error.to_string())
}

fn is_lowercase_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl Artifact {
    fn validate(&self, target: &str) -> Result<(), ManifestError> {
        let target = || target.to_string();
        if !self.url.starts_with("https://") {
            return Err(ManifestError::InsecureUrl { target: target() });
        }
        if !is_lowercase_sha256(&self.sha256) {
            return Err(ManifestError::BadSha256 { target: target() });
        }
        if self.size == 0 {
            return Err(ManifestError::ZeroSize { target: target() });
        }
        Ok(())
    }
}

impl Manifest {
    /// Reads and validates a manifest. This does not check the signature; see [`Expected::check`](crate::Expected::check).
    pub fn parse(bytes: &[u8]) -> Result<Manifest, ManifestError> {
        let manifest: Manifest = serde_json::from_slice(bytes).map_err(json_error)?;
        if manifest.targets.is_empty() {
            return Err(ManifestError::NoTargets);
        }
        for (target, artifact) in &manifest.targets {
            artifact.validate(target)?;
        }
        Ok(manifest)
    }

    /// The download for `target`.
    pub fn artifact_for(&self, target: &str) -> Option<&Artifact> {
        self.targets.get(target)
    }

    /// Whether this release should be offered to `current`.
    pub fn supersedes(&self, current: &Version) -> bool {
        self.version > *current && (self.version.pre.is_empty() || !current.pre.is_empty())
    }

    /// The bytes to publish and sign.
    pub fn to_json(&self) -> Result<Vec<u8>, ManifestError> {
        let mut json = serde_json::to_vec_pretty(self).map_err(json_error)?;
        json.push(b'\n');
        Ok(json)
    }
}

#[cfg(test)]
mod tests;
