use porthmos_error::Error;

use crate::{CommandError, LogSourceError};

#[test]
fn command_and_log_source_errors_have_codes() {
    assert_eq!(Error::from(CommandError::PidNotAllowed).code, "monitor.pid_not_allowed");
    assert_eq!(Error::from(LogSourceError::EmptyPath).code, "logs.empty_path");
    assert_eq!(Error::from(LogSourceError::PathTooLong).code, "logs.path_too_long");
    assert_eq!(Error::from(LogSourceError::BadCharacter).code, "logs.bad_character");
}
