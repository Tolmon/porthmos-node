use std::fmt;
#[cfg(feature = "http")]
use std::time::Duration;

use chrono::{DateTime, Utc};
use semver::Version;

#[cfg(feature = "http")]
use crate::fetch::Fetcher;
use crate::{Artifact, FetchError, Manifest, ManifestError, PublicKey, VerifyError, verify};

#[cfg(feature = "http")]
const MANIFEST_LIMIT: usize = 262_144;
#[cfg(feature = "http")]
const SIGNATURE_LIMIT: usize = 1024;
#[cfg(feature = "http")]
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// A release newer than the running program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateInfo {
    /// Its version.
    pub version: Version,
    /// When it was released.
    pub released: DateTime<Utc>,
    /// What changed, as written by the publisher.
    pub notes: String,
    /// The download for this target.
    pub artifact: Artifact,
}

/// The answer of a check that succeeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Nothing newer is offered.
    UpToDate,
    /// A newer version has a build for this target.
    Available(UpdateInfo),
}

/// Why a check gave no answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckError {
    /// The manifest or its signature could not be fetched.
    Fetch(FetchError),
    /// The signature does not verify.
    Signature(VerifyError),
    /// The signed manifest is not valid.
    Manifest(ManifestError),
    /// The manifest was signed for something else.
    WrongFeed {
        /// The product it names.
        product: String,
        /// The channel it names.
        channel: String,
    },
    /// The manifest is too old to trust.
    Expired {
        /// When it expired.
        expires: DateTime<Utc>,
    },
    /// A newer version exists, but not for this target.
    NoBuildForTarget {
        /// That version.
        version: Version,
        /// The target asked for.
        target: String,
    },
}

impl fmt::Display for CheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Fetch(error) => write!(f, "couldn't check for updates: {error}"),
            CheckError::Signature(error) => write!(f, "the update information is not signed by a trusted key: {error}"),
            CheckError::Manifest(error) => write!(f, "the update information is not valid: {error}"),
            CheckError::WrongFeed { product, channel } => {
                write!(f, "the update information is for {product} ({channel}), not for this program")
            }
            CheckError::Expired { expires } => {
                write!(f, "the update information expired on {}", expires.format("%Y-%m-%d"))
            }
            CheckError::NoBuildForTarget { version, target } => {
                write!(f, "version {version} has no build for {target}")
            }
        }
    }
}

impl std::error::Error for CheckError {}

/// What a manifest must be signed for. Use it to check a manifest your own client fetched.
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    /// Keys allowed to sign the manifest.
    pub trusted: &'a [PublicKey],
    /// The product id the manifest must name.
    pub product: &'a str,
    /// The channel the manifest must name.
    pub channel: &'a str,
    /// The target triple to pick the download for.
    pub target: &'a str,
}

impl Expected<'_> {
    /// `signature` is the text of `latest.json.sig`.
    pub fn check(&self, manifest: &[u8], signature: &str, current: &Version) -> Result<Outcome, CheckError> {
        verify(self.trusted, manifest, signature).map_err(CheckError::Signature)?;
        let manifest = Manifest::parse(manifest).map_err(CheckError::Manifest)?;
        if manifest.product != self.product || manifest.channel != self.channel {
            return Err(CheckError::WrongFeed { product: manifest.product, channel: manifest.channel });
        }
        // Before the version: a replayed old manifest must not read as "up to date".
        if manifest.expires <= Utc::now() {
            return Err(CheckError::Expired { expires: manifest.expires });
        }
        if !manifest.supersedes(current) {
            return Ok(Outcome::UpToDate);
        }
        let artifact = manifest.artifact_for(self.target).cloned().ok_or_else(|| CheckError::NoBuildForTarget {
            version: manifest.version.clone(),
            target: self.target.to_string(),
        })?;
        Ok(Outcome::Available(UpdateInfo {
            version: manifest.version,
            released: manifest.released,
            notes: manifest.notes,
            artifact,
        }))
    }
}

/// Fetches `latest.json` and `latest.json.sig` and checks them.
#[cfg(feature = "http")]
pub struct Checker {
    fetcher: Fetcher,
    manifest_url: String,
    trusted: Vec<PublicKey>,
    product: String,
    channel: String,
    target: String,
}

#[cfg(feature = "http")]
impl Checker {
    /// Accepts only a manifest signed for `product` and `channel`.
    pub fn new(
        manifest_url: &str, trusted: Vec<PublicKey>, product: &str, channel: &str, target: &str, user_agent: &str,
    ) -> Result<Checker, FetchError> {
        Checker::with_policy(manifest_url, trusted, product, channel, target, user_agent, true)
    }

    fn with_policy(
        manifest_url: &str, trusted: Vec<PublicKey>, product: &str, channel: &str, target: &str, user_agent: &str,
        https_only: bool,
    ) -> Result<Checker, FetchError> {
        Ok(Checker {
            fetcher: Fetcher::new(user_agent, REQUEST_TIMEOUT, https_only)?,
            manifest_url: manifest_url.to_string(),
            trusted,
            product: product.to_string(),
            channel: channel.to_string(),
            target: target.to_string(),
        })
    }

    /// Offers a version only if it is newer than `current`; a pre-release is not offered to a stable version.
    pub async fn check(&self, current: &Version) -> Result<Outcome, CheckError> {
        let manifest_bytes = self.fetcher.get(&self.manifest_url, MANIFEST_LIMIT).await.map_err(CheckError::Fetch)?;
        let signature_url = format!("{}.sig", self.manifest_url);
        let signature_bytes = self.fetcher.get(&signature_url, SIGNATURE_LIMIT).await.map_err(CheckError::Fetch)?;
        let signature =
            String::from_utf8(signature_bytes).map_err(|_| CheckError::Signature(VerifyError::BadEncoding))?;
        let expected =
            Expected { trusted: &self.trusted, product: &self.product, channel: &self.channel, target: &self.target };
        expected.check(&manifest_bytes, &signature, current)
    }
}

#[cfg(test)]
mod tests;
