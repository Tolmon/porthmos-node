//! The keys Porthmos releases are signed with. The desktop app trusts the same list.

use porthmos_update::{PublicKey, parse_public_key};

pub const TRUSTED_PUBLIC_KEYS: &[&str] = &["TmaQh9bUDCWVWseAmj/o7R0lMySIZVLspnTXEwD2l84="];

pub fn trusted_keys() -> Vec<PublicKey> {
    TRUSTED_PUBLIC_KEYS.iter().map(|key| parse_public_key(key).expect("an embedded public key is invalid")).collect()
}

#[cfg(test)]
mod tests;
