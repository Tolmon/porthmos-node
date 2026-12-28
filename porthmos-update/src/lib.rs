//! Self-update for a program that ships as one executable, from a signed release manifest.
//!
//! A publisher signs `latest.json` with an Ed25519 key and ships the public key inside the program. The program
//! fetches and verifies the manifest (`Checker`), downloads and checks the build for its target (`Stager`) and swaps
//! it in place of itself ([`install`]).
//!
//! Checking a manifest, here without any network:
//!
//! ```
//! use porthmos_update::{Expected, Outcome, Version, generate_key_pair, parse_public_key, sign};
//!
//! let keys = generate_key_pair()?;
//! let manifest = br#"{
//!     "version": "1.4.0", "released": "2026-01-10T12:00:00Z", "notes": "Faster",
//!     "product": "myapp", "channel": "stable", "expires": "9999-01-01T00:00:00Z",
//!     "targets": {"x86_64-unknown-linux-gnu": {
//!         "url": "https://example.com/myapp.tar.gz",
//!         "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
//!         "size": 4821337}}}"#;
//! let signature = sign(&keys.private, manifest)?;
//!
//! let trusted = [parse_public_key(&keys.public)?];
//! let expected =
//!     Expected { trusted: &trusted, product: "myapp", channel: "stable", target: "x86_64-unknown-linux-gnu" };
//! let outcome = expected.check(manifest, &signature, &Version::new(1, 3, 0))?;
//! assert!(matches!(outcome, Outcome::Available(update) if update.version == Version::new(1, 4, 0)));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Features:
//!
//! - `http` (default): `Checker` and `Stager`, which fetch with reqwest on tokio. Without it, fetch the files with
//!   your own client and use [`Expected::check`] and [`stage_archive`].
//! - `pinned`: download another program at a version and checksum fixed in your source.
#![warn(missing_docs)]
mod check;
mod digest;
#[cfg(feature = "http")]
mod fetch;
mod fetch_error;
mod install;
mod manifest;
#[cfg(feature = "pinned")]
mod pinned;
mod product;
mod signature;
mod stage;
mod staged;
mod target;
#[cfg(test)]
mod testing;
mod unpack;

#[cfg(feature = "http")]
pub use check::Checker;
pub use check::{CheckError, Expected, Outcome, UpdateInfo};
pub use digest::{sha256_hex, sha256_hex_of_file};
pub use fetch_error::FetchError;
pub use install::{InstallError, InstallPlace, Installed, forget_previous_version, install, install_place};
pub use manifest::{Artifact, Manifest, ManifestError};
#[cfg(feature = "pinned")]
pub use pinned::{
    Pinned, PinnedError, install as install_pinned, installed as pinned_program, remove as remove_pinned,
};
pub use product::{Channel, Product, feed_release};
pub use semver::Version;
pub use signature::{KeyError, KeyPair, PublicKey, VerifyError, generate_key_pair, parse_public_key, sign, verify};
#[cfg(feature = "http")]
pub use stage::Stager;
pub use stage::{StageError, stage_archive};
pub use staged::{Staged, UpdateDir, discard_staged, find_staged, record_staged, remove_legacy_layout};
pub use target::running_target;
