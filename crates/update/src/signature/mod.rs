use std::fmt;

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

const KEY_LENGTH: usize = 32;
const SIGNATURE_LENGTH: usize = 64;

/// A new Ed25519 key pair, in base64.
pub struct KeyPair {
    /// The signing key. Keep it secret.
    pub private: String,
    /// The key to build into the program.
    pub public: String,
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPair").field("private", &"<redacted>").field("public", &self.public).finish()
    }
}

/// A parsed Ed25519 public key.
#[derive(Debug, Clone)]
pub struct PublicKey(VerifyingKey);

/// Why a key could not be used or made. The text names which key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    /// The text is not base64.
    NotBase64(&'static str),
    /// The key is not 32 bytes.
    WrongLength(&'static str),
    /// The bytes are not an Ed25519 public key.
    NotEd25519,
    /// The system gave no random bytes.
    NoRandomness(String),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyError::NotBase64(what) => write!(f, "the {what} is not valid base64"),
            KeyError::WrongLength(what) => write!(f, "the {what} must be {KEY_LENGTH} bytes"),
            KeyError::NotEd25519 => f.write_str("the public key is not a valid Ed25519 key"),
            KeyError::NoRandomness(reason) => write!(f, "no random numbers available: {reason}"),
        }
    }
}

impl std::error::Error for KeyError {}

/// Why a signature was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// No key was given to check against.
    NoTrustedKeys,
    /// The signature is not base64 of 64 bytes.
    BadEncoding,
    /// No trusted key made this signature over this message.
    Mismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyError::NoTrustedKeys => "no trusted signing keys are available",
            VerifyError::BadEncoding => "the signature is not valid base64 of 64 bytes",
            VerifyError::Mismatch => "the signature does not match",
        })
    }
}

impl std::error::Error for VerifyError {}

fn decode_key(text: &str, what: &'static str) -> Result<[u8; KEY_LENGTH], KeyError> {
    let bytes = STANDARD.decode(text.trim()).map_err(|_| KeyError::NotBase64(what))?;
    bytes.try_into().map_err(|_| KeyError::WrongLength(what))
}

/// Makes a new key pair.
pub fn generate_key_pair() -> Result<KeyPair, KeyError> {
    let mut seed = [0u8; KEY_LENGTH];
    getrandom::fill(&mut seed).map_err(|err| KeyError::NoRandomness(err.to_string()))?;
    let key = SigningKey::from_bytes(&seed);
    Ok(KeyPair { private: STANDARD.encode(seed), public: STANDARD.encode(key.verifying_key().to_bytes()) })
}

/// Signs `message`, returning the text of the `.sig` file.
pub fn sign(private_key: &str, message: &[u8]) -> Result<String, KeyError> {
    let key = SigningKey::from_bytes(&decode_key(private_key, "private key")?);
    Ok(STANDARD.encode(key.sign(message).to_bytes()))
}

/// Reads a public key from base64.
pub fn parse_public_key(base64: &str) -> Result<PublicKey, KeyError> {
    let bytes = decode_key(base64, "public key")?;
    VerifyingKey::from_bytes(&bytes).map(PublicKey).map_err(|_| KeyError::NotEd25519)
}

/// Accepts `signature` if any trusted key made it over `message`.
pub fn verify(trusted: &[PublicKey], message: &[u8], signature: &str) -> Result<(), VerifyError> {
    if trusted.is_empty() {
        return Err(VerifyError::NoTrustedKeys);
    }
    let bytes = STANDARD.decode(signature.trim()).map_err(|_| VerifyError::BadEncoding)?;
    let bytes: [u8; SIGNATURE_LENGTH] = bytes.try_into().map_err(|_| VerifyError::BadEncoding)?;
    let signature = Signature::from_bytes(&bytes);
    if trusted.iter().any(|key| key.0.verify_strict(message, &signature).is_ok()) {
        Ok(())
    } else {
        Err(VerifyError::Mismatch)
    }
}

#[cfg(test)]
mod tests;
