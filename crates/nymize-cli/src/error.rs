//! Errors and exit codes.

use std::fmt;
use std::process::ExitCode;

/// Exit codes (see `nymize --help`).
pub mod code {
    pub const FINDINGS: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const CONFIG: u8 = 3;
    pub const IO: u8 = 4;
    pub const VAULT: u8 = 5;
}

/// An error that ends the run with a specific exit code.
#[derive(Debug)]
pub struct CliError {
    pub code: u8,
    pub message: String,
}

impl CliError {
    pub fn new(code: u8, message: impl fmt::Display) -> Self {
        CliError {
            code,
            message: message.to_string(),
        }
    }

    pub fn usage(m: impl fmt::Display) -> Self {
        Self::new(code::USAGE, m)
    }

    pub fn config(m: impl fmt::Display) -> Self {
        Self::new(code::CONFIG, m)
    }

    pub fn io(m: impl fmt::Display) -> Self {
        Self::new(code::IO, m)
    }

    pub fn vault(m: impl fmt::Display) -> Self {
        Self::new(code::VAULT, m)
    }

    /// I/O error on `what` (a path or "stdin"/"stdout").
    pub fn io_on(what: impl fmt::Display, e: std::io::Error) -> Self {
        Self::io(format!("{what}: {e}"))
    }

    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.code)
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<nymize_platform::LoadError> for CliError {
    fn from(e: nymize_platform::LoadError) -> Self {
        match e {
            nymize_platform::LoadError::Io { .. } => CliError::io(e),
            _ => CliError::config(e),
        }
    }
}

impl From<nymize_core::ConfigError> for CliError {
    fn from(e: nymize_core::ConfigError) -> Self {
        CliError::config(e)
    }
}

impl From<nymize_platform::VaultIoError> for CliError {
    fn from(e: nymize_platform::VaultIoError) -> Self {
        CliError::vault(e)
    }
}

impl From<nymize_platform::keys::KeyError> for CliError {
    fn from(e: nymize_platform::keys::KeyError) -> Self {
        CliError::vault(format!("vault key: {e}"))
    }
}

impl From<nymize_platform::clipboard::ClipboardError> for CliError {
    fn from(e: nymize_platform::clipboard::ClipboardError) -> Self {
        CliError::io(format!("clipboard: {e}"))
    }
}

pub type Result<T, E = CliError> = std::result::Result<T, E>;
