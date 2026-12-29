//! Offline founding definition tools for an operator account.
//!
//! `generate` derives the canonical genesis pins and the `{version,data}`
//! definition record that the offline operator commands read. `export`
//! writes exactly the public import bundle and a separate inventory.
//! `verify` recomputes every pin and the genesis ID from that bundle and
//! inventory alone. None of these chooses a time, difficulty or amount: each
//! value comes from an input, and a missing or out-of-range input refuses.
//!
//! The tool is not part of the node executable or its interface inventory.

pub mod bundle;
pub mod derive;
mod error;
pub mod export;
mod files;
pub mod generate;
pub mod hex;
pub mod verify;

pub use error::Error;

/// The result type of every command.
pub type Result<T> = std::result::Result<T, Error>;
