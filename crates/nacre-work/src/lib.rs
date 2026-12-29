//! CPU-only approximate tensor workbench for declared model regions.
//!
//! This crate supports local, bounded builder-side objectives over captured
//! activations and frozen data. It has no consensus scoring or publishing
//! path. The exact integer scorer judges all resulting ordinary edits.
#![forbid(unsafe_code)]

mod import;
mod region;
mod replay;
mod run_log;

pub use candle_core::{DType, Device, Tensor};
pub use import::model;
pub use import::{
    ScriptAllowance, ScriptObject, ScriptObjectKind, ScriptOrigin, ScriptOutput, ScriptRecord,
    ScriptStep, VerifiedScript, archive_script_recipe, script_log_extent, verify_script_artifact,
};
pub use region::{ApproximateGradient, ApproximateRegion, ApproximateReplacement, StepContext};
pub use replay::{
    APPROXIMATE_OPTIMIZER, Limits, ReplayMetadata, StepRandom, replay_edit_footprint,
    replay_edit_footprint_sized,
};

pub use run_log::{
    RunEvidence, commit_model_run_log, commit_run_log, read_run_log, verify_run_log,
};

#[derive(Debug)]
pub enum Error {
    Invalid(&'static str),
    Limit(&'static str),
    NonFinite(&'static str),
    Store(nacre_store::Error),
    Encoding(nacre_codec::Error),
    Tensor(candle_core::Error),
    Edit(nacre_edit::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(s) => write!(f, "invalid approximate workbench input: {s}"),
            Self::Limit(s) => write!(f, "approximate workbench limit exceeded: {s}"),
            Self::NonFinite(s) => write!(f, "nonfinite approximate workbench {s}"),
            Self::Store(e) => e.fmt(f),
            Self::Encoding(e) => e.fmt(f),
            Self::Tensor(e) => e.fmt(f),
            Self::Edit(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<nacre_store::Error> for Error {
    fn from(value: nacre_store::Error) -> Self {
        Self::Store(value)
    }
}
impl From<nacre_codec::Error> for Error {
    fn from(value: nacre_codec::Error) -> Self {
        Self::Encoding(value)
    }
}
impl From<candle_core::Error> for Error {
    fn from(value: candle_core::Error) -> Self {
        Self::Tensor(value)
    }
}

impl From<nacre_edit::Error> for Error {
    fn from(value: nacre_edit::Error) -> Self {
        Self::Edit(value)
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
