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
