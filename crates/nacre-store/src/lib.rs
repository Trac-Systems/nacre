//! Canonical fp32 chunk storage, model manifests and version installation (02).
#![forbid(unsafe_code)]

mod capacity;
mod chunk;
mod disk;
mod manifest;
mod patch;
mod region;
mod structure;
mod wire;

pub use capacity::*;
pub use chunk::*;
pub use disk::*;
pub use manifest::*;
pub use nacre_codec::Hash;
pub use nacre_model::Block;
pub use patch::*;
pub use region::*;
pub use structure::*;
pub use wire::Input as WireReader;

pub const FORMAT: u16 = 1;
pub const MANIFEST_DEFINITION: u16 = 5;

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    Allocation(&'static str),
    CapacityUnknown,
    Capacity {
        required: u128,
        available: u128,
    },
    Encoding(nacre_codec::Error),
    Model(nacre_model::Error),
    Io(std::io::Error),
    /// A locally missing file or corrupt content must be recovered by digest.
    Unavailable(Hash),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid store object: {s}"),
            Self::Limit(s) => write!(f, "store limit exceeded: {s}"),
            Self::Allocation(s) => write!(f, "store allocation failed: {s}"),
            Self::CapacityUnknown => write!(f, "available filesystem capacity is unknown"),
            Self::Capacity {
                required,
                available,
            } => write!(
                f,
                "insufficient space: {required} bytes required, {available} available"
            ),
            Self::Encoding(e) => e.fmt(f),
            Self::Model(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
            Self::Unavailable(digest) => {
                write!(f, "missing or corrupt local content: {digest:02x?}")
            }
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        #[cfg(windows)]
        let e = nacre_host::windows::files::sharing_as_would_block(e);
        Self::Io(e)
    }
}
impl From<nacre_codec::Error> for Error {
    fn from(e: nacre_codec::Error) -> Self {
        Self::Encoding(e)
    }
}
impl From<nacre_model::Error> for Error {
    fn from(e: nacre_model::Error) -> Self {
        Self::Model(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

fn add(a: u128, b: u128) -> Result<u128> {
    a.checked_add(b).ok_or(Error::Limit("sum"))
}
fn mul(a: u128, b: u128) -> Result<u128> {
    a.checked_mul(b).ok_or(Error::Limit("product"))
}
fn host(n: u128) -> Result<usize> {
    usize::try_from(n).map_err(|_| Error::Limit("host index"))
}
fn reserve<T>(v: &mut Vec<T>, n: usize) -> Result<()> {
    v.try_reserve(n).map_err(|_| Error::Allocation("buffer"))
}
