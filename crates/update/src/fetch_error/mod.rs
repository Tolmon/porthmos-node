use std::fmt;

/// Why a download failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchError {
    /// The address is not HTTPS.
    NotHttps,
    /// The server answered with this status.
    Status(u16),
    /// The answer is larger than allowed.
    TooLarge {
        /// The most bytes accepted.
        limit: usize,
    },
    /// The download does not have the size the manifest names.
    SizeMismatch {
        /// The size named.
        expected: u64,
        /// The size seen.
        actual: u64,
    },
    /// The download does not match its checksum.
    HashMismatch,
    /// The caller cancelled.
    Cancelled,
    /// The download could not be written.
    Disk(String),
    /// The request did not complete.
    Network(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::NotHttps => f.write_str("the address does not start with https://"),
            FetchError::Status(code) => write!(f, "the server answered {code}"),
            FetchError::TooLarge { limit } => write!(f, "the answer is larger than {limit} bytes"),
            FetchError::SizeMismatch { expected, actual } => {
                write!(f, "the download is {actual} bytes but {expected} were expected")
            }
            FetchError::HashMismatch => f.write_str("the download does not match its checksum"),
            FetchError::Cancelled => f.write_str("the download was cancelled"),
            FetchError::Disk(text) => write!(f, "couldn't write the download: {text}"),
            FetchError::Network(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for FetchError {}
