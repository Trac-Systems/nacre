//! The independently provisioned safety reporter.
//!
//! The reporter is an external transaction sender with its own standing
//! authority, Master key and funded account. It scans the checked public
//! branch with the private offline scanner, signs only its own sole,
//! self-paid Tx 3 actions 58 then 59, and publishes them as pending signed
//! items. It takes no trigger or signing input from chat, MCP, the trainer,
//! the dashboard or a remote checker. The restriction to 58 and 59 is local:
//! a compromised Master key exposes the whole reporter account.

pub mod accounting;
pub mod cycle;
pub mod filing;
pub mod journal;
pub mod runner;
pub mod scan;
pub mod settings;
pub mod signer;
pub mod spool;
pub mod status;
pub mod store;

use std::{fmt, io};

pub type Hash = [u8; 32];

/// Every refusal names its reason. None carries key or proof material.
#[derive(Debug)]
pub enum Error {
    /// A protected file, lock or journal could not be used.
    Storage(io::Error),
    /// A setting, grant field or stored record is malformed.
    Invalid(&'static str),
    /// The standing authority does not cover the request.
    Unauthorized(&'static str),
    /// A reporting or common allowance cannot cover the reservation.
    Limit(&'static str),
    /// The service stop control is set.
    Stopped,
    /// A request outside the sole self-paid 58 and 59 pair.
    Refused(&'static str),
    /// The outcome of an earlier signature or send is unknown.
    Uncertain(&'static str),
    /// The checked chain view refused the read.
    Chain(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "storage: {error}"),
            Self::Invalid(what) => write!(f, "invalid: {what}"),
            Self::Unauthorized(what) => write!(f, "unauthorized: {what}"),
            Self::Limit(what) => write!(f, "limit: {what}"),
            Self::Stopped => f.write_str("stopped"),
            Self::Refused(what) => write!(f, "refused: {what}"),
            Self::Uncertain(what) => write!(f, "uncertain: {what}"),
            Self::Chain(what) => write!(f, "chain: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Lowercase hex of a public identifier, for status records only.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}
