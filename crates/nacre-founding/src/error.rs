use std::{fmt, io, path::PathBuf};

/// A refusal. Every refusal names the input or check that failed.
#[derive(Debug)]
pub enum Error {
    /// The command line is incomplete or malformed.
    Usage(String),
    /// An input is missing, out of range or differs from a derivation.
    Refused(String),
    /// A file system operation failed on the named path.
    Io { path: PathBuf, error: io::Error },
}

impl Error {
    pub(crate) fn usage(message: impl Into<String>) -> Self {
        Self::Usage(message.into())
    }

    pub(crate) fn refused(message: impl Into<String>) -> Self {
        Self::Refused(message.into())
    }

    pub(crate) fn io(path: impl Into<PathBuf>, error: io::Error) -> Self {
        Self::Io {
            path: path.into(),
            error,
        }
    }

    /// The process exit status for this refusal.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Refused(_) | Self::Io { .. } => 1,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(out, "usage: {message}"),
            Self::Refused(message) => write!(out, "refused: {message}"),
            Self::Io { path, error } => write!(out, "refused: {}: {error}", path.display()),
        }
    }
}

impl std::error::Error for Error {}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::refused(error.to_string())
    }
}

impl From<nacre_rules::GenesisError> for Error {
    fn from(error: nacre_rules::GenesisError) -> Self {
        Self::refused(error.to_string())
    }
}

impl From<nacre_store::Error> for Error {
    fn from(error: nacre_store::Error) -> Self {
        Self::refused(error.to_string())
    }
}

impl From<nacre_exam::Error> for Error {
    fn from(error: nacre_exam::Error) -> Self {
        Self::refused(format!("catalog: {error}"))
    }
}

impl From<nacre_text::Error> for Error {
    fn from(error: nacre_text::Error) -> Self {
        Self::refused(format!("tokenizer: {error}"))
    }
}
