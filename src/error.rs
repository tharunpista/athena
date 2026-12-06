//! Application errors and their process exit codes.

use std::fmt;
use std::io;
use std::process::ExitCode;

#[derive(Debug)]
// Variants are raised by later steps; this step only defines the contract.
pub enum AppError {
    BrokenPipe,
    Runtime(String),
    /// A provider failure that keeps its HTTP status, so a caller can judge it.
    Provider(crate::provider::ProviderError),
    Io(io::Error),
    Usage(String),
    Config(String),
    ExhaustedTurns,
    ApprovalBlocked(String),
    Cancelled,
}

impl AppError {
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(match self {
            Self::BrokenPipe => 0,
            Self::Runtime(_) | Self::Provider(_) | Self::Io(_) => 1,
            Self::Usage(_) | Self::Config(_) => 2,
            Self::ExhaustedTurns => 3,
            Self::ApprovalBlocked(_) => 5,
            Self::Cancelled => 130,
        })
    }
}

impl From<io::Error> for AppError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::BrokenPipe {
            Self::BrokenPipe
        } else {
            Self::Io(err)
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BrokenPipe => f.write_str("output pipe closed"),
            Self::Runtime(msg) | Self::Usage(msg) | Self::Config(msg) => f.write_str(msg),
            Self::Provider(err) => err.fmt(f),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::ExhaustedTurns => f.write_str("turn limit reached before the task finished"),
            Self::ApprovalBlocked(msg) => write!(f, "approval required: {msg}"),
            Self::Cancelled => f.write_str("cancelled"),
        }
    }
}

#[cfg(test)]
mod tests;
