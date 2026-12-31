//! CPU integer reference primitives and scorer (spec 03).
//!
//! The production [`GroupProjector`] implements the exact quantized dot rule.
//! All arithmetic uses integer rounding, independent of the host float environment.
#![forbid(unsafe_code)]

pub mod allowance;
pub mod arithmetic;
mod bundle;
pub mod cost;
pub mod delivery;
pub mod estimate;
pub mod finish;
pub mod forward;
pub mod jobs;
pub mod kda;
pub mod mixing;
pub mod nonlinear;
pub mod routing;
pub mod sparse;
pub mod vector;
pub mod weights;

pub use arithmetic::{
    A, F, L, M, P, SaturationCounter, SignedMagnitude, ceilroot, gate, mul, rn, sat, tz,
};
pub use bundle::{
    COEFFICIENTS_HASH, INVERSE_ROOT_HASH, PRODUCTION_INVERSE_ROOT_HASH, PRODUCTION_SCORER_ID,
    SCORER_ID, ScorerBundle,
};
pub use forward::{DraftSession, SaturationCounts, ScoredLoss, Scorer, Session};
pub use jobs::{
    ChoiceJob, Choices, Generation, Mode, Reason, Sequence, choices, generate, token_loss,
    validate_choice_batch, verify_generation,
};
pub use vector::{Answer, Case, Failure, Probe, Vector};
pub use weights::lanes::{Crew, SplitProjector};
pub use weights::{
    ChunkLayout, GroupBlock, GroupBlockKey, GroupProjector, GroupSegment, ProjectionOutput,
    ProjectionWeights, Projector, QuantizationMeasurement, QuantizedMatrix, QuantizedWeights,
    ScorerDefinitions, quantize_activations,
};

pub(crate) const MAX_AXIS: usize = nacre_model::MAX_DIMENSION;

pub const V: usize = 154_880;
pub const T: usize = 1_048_576;
pub const MAX_JOBS: usize = 65_536;
pub const MAX_INPUT_IDS: usize = 4_194_304;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidInput(&'static str),
    InvalidWeight(&'static str),
    Shape(&'static str),
    Domain(&'static str),
    Overflow(&'static str),
    Allocation(&'static str),
    Projection(&'static str),
    Resource(allowance::Resource),
    /// A rejected fixture definition or mismatch during verification.
    Fixture(&'static str),
    ProbeMismatch {
        index: usize,
    },
    Encoding(nacre_codec::Error),
}

impl Error {
    /// A local resource or backend failure carries no evidence against a
    /// candidate or block.
    pub fn is_local_failure(&self) -> bool {
        matches!(
            self,
            Self::Allocation(_)
                | Self::Projection(_)
                | Self::Resource(_)
                | Self::Encoding(nacre_codec::Error::AllocationFailed)
        )
    }

    /// A deterministic failure code for evaluation of a decoded score job.
    /// NBE decoding errors are parser failures outside the Vector grammar.
    /// Portable fixture verification also checks model binding and defect
    /// isolation via `Vector::verify` or `Vector::verify_from_store`.
    pub fn vector_failure(&self) -> Option<Failure> {
        match self {
            Self::InvalidInput(_) => Some(Failure::MalformedInput),
            Self::InvalidWeight(_) => Some(Failure::InvalidWeight),
            Self::Shape(_) | Self::Domain(_) | Self::Overflow(_) => {
                Some(Failure::ArithmeticOrShape)
            }
            Self::Allocation(_)
            | Self::Projection(_)
            | Self::Resource(_)
            | Self::Fixture(_)
            | Self::ProbeMismatch { .. }
            | Self::Encoding(_) => None,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidInput(message) => write!(f, "invalid input: {message}"),
            Self::InvalidWeight(message) => write!(f, "invalid weight: {message}"),
            Self::Shape(message) => write!(f, "invalid shape: {message}"),
            Self::Domain(message) => write!(f, "arithmetic domain: {message}"),
            Self::Overflow(message) => write!(f, "arithmetic overflow: {message}"),
            Self::Allocation(message) => write!(f, "allocation failed: {message}"),
            Self::Projection(message) => write!(f, "projection backend: {message}"),
            Self::Resource(resource) => write!(f, "scoring resource: {resource:?}"),
            Self::Fixture(message) => write!(f, "score fixture: {message}"),
            Self::ProbeMismatch { index } => {
                write!(f, "score fixture: probe {index} missing or mismatched")
            }
            Self::Encoding(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for Error {}
impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Encoding(error)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) use allowance::buffer;
