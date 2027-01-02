use porthmos_error::Error;

use crate::{CommandError, LogSourceError};

impl From<CommandError> for Error {
    fn from(error: CommandError) -> Self {
        Error::new(match error {
            CommandError::PidNotAllowed => "monitor.pid_not_allowed",
        })
    }
}

impl From<LogSourceError> for Error {
    fn from(error: LogSourceError) -> Self {
        Error::new(match error {
            LogSourceError::EmptyPath => "logs.empty_path",
            LogSourceError::PathTooLong => "logs.path_too_long",
            LogSourceError::BadCharacter => "logs.bad_character",
        })
    }
}

#[cfg(test)]
mod tests;
