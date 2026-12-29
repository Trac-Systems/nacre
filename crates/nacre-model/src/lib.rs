//! Nacre's model tensor layout and approximate scalar CPU fp32 workbench (spec 01).

mod config;
mod forward;
mod growth;
mod layout;
mod tensor;
mod weights;

pub use config::{
    AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward, GrowthAxis, LayerConfig,
    MAX_DIMENSION, ParameterCounts, Profile, SELECTED_EXPERTS,
};
pub use forward::{Activation, ActivationValues, ForwardOutput, HiddenStates};
pub use growth::GrowMap;
pub use layout::{
    CHUNK_ELEMENTS, LayoutStats, MAX_CHUNK_REFS, MAX_MANIFEST_BYTES, MAX_NAME_BYTES, MAX_TENSORS,
    tensor_chunk_count,
};
pub use tensor::{PackedAxis, TensorSpec, export_name};
pub use weights::{Block, Weights};

pub const MODEL_DEFINITION: u16 = 3;

use std::fmt;

/// Errors from validation, checkpoint I/O or workbench evaluation.
#[derive(Debug)]
pub enum Error {
    InvalidConfig(String),
    InvalidWeights(String),
    InvalidInput(String),
    NonFinite(&'static str),
    Capacity(&'static str),
    /// A valid layout could not be allocated on this host.
    Allocation(&'static str),
    Io(std::io::Error),
    Safetensors(safetensors::SafeTensorError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => write!(f, "invalid model config: {message}"),
            Self::InvalidWeights(message) => write!(f, "invalid weights: {message}"),
            Self::InvalidInput(message) => write!(f, "invalid input: {message}"),
            Self::NonFinite(operation) => write!(f, "nonfinite value in {operation}"),
            Self::Capacity(operation) => write!(f, "capacity exceeded in {operation}"),
            Self::Allocation(operation) => write!(f, "allocation failed in {operation}"),
            Self::Io(error) => error.fmt(f),
            Self::Safetensors(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<safetensors::SafeTensorError> for Error {
    fn from(error: safetensors::SafeTensorError) -> Self {
        Self::Safetensors(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
