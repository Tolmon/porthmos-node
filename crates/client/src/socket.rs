use std::{io, path::PathBuf};

use async_trait::async_trait;
use porthmos_api::MAX_MESSAGE_BYTES;
use porthmos_exec::{CommandOutput, ExecError, ExecErrorCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

use crate::{NOT_FOUND, Transport};

/// Where the packaged service listens.
pub const SOCKET: &str = "/run/porthmos-node/node.sock";
/// The most read on one connection: far past the longest answer in several messages.
const MAX_REPLY_BYTES: usize = 256 * MAX_MESSAGE_BYTES;

/// The Node's socket on this machine. Questions claim the account of this process.
#[derive(Debug, Clone)]
pub struct Socket(pub PathBuf);

impl Default for Socket {
    fn default() -> Self {
        Self(SOCKET.into())
    }
}

#[async_trait]
impl Transport for Socket {
    async fn exchange(&self, input: &[u8]) -> Result<CommandOutput, ExecError> {
        let mut node = match UnixStream::connect(&self.0).await {
            Ok(node) => node,
            // Said as the bridge would say it, so that both ways are told apart the same.
            Err(error) => {
                let status = if error.kind() == io::ErrorKind::NotFound { NOT_FOUND } else { 1 };
                let stderr = error.to_string().into_bytes();
                return Ok(CommandOutput { stdout: Vec::new(), stderr, status: Some(status) });
            }
        };
        // The Node may have closed already; what it said is still read.
        let _ = node.write_all(input).await;
        let _ = node.shutdown().await;
        let mut stdout = Vec::new();
        match (&mut node).take(MAX_REPLY_BYTES as u64 + 1).read_to_end(&mut stdout).await {
            Ok(_) => {}
            // How a close looks when the Node had not read all we sent.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => return Err(ExecError::new(ExecErrorCode::IoFailed.as_str()).cause(error)),
        }
        if stdout.len() > MAX_REPLY_BYTES {
            return Err(ExecError::new(ExecErrorCode::OutputTooLarge.as_str()));
        }
        Ok(CommandOutput { stdout, stderr: Vec::new(), status: Some(0) })
    }
}
