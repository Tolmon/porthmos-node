use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FetchError {
    NotHttps,
    Status(u16),
    TooLarge { limit: usize },
    SizeMismatch { expected: u64, actual: u64 },
    HashMismatch,
    Cancelled,
    Disk(String),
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
