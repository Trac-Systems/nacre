//! Authenticated policy-0 exam catalogs and deterministic draws (05, 10 §2.1).
//!
//! Stage the genesis [`Catalog`] and keep an [`ExamHistory`] alongside each
//! ledger branch. At the draw height, pass the ledger's agreed opening Tx
//! IDs and their archived preimages to [`ExamHistory::record_view`]. Use
//! [`TrialView::draw`] for every regular comparison and dispute in the trial.
//! Migration uses [`Catalog::migration_draw`] on the predecessor base.
#![forbid(unsafe_code)]

mod catalog;
mod draw;
pub mod families;
mod graded;
mod guard;
pub mod offline;
mod opening;
mod records;
pub mod safety;
mod view;

#[cfg(any(test, feature = "fixture-replay"))]
pub use catalog::Fixture;
pub use catalog::{
    Catalog, CatalogCompletion, CatalogCopy, CatalogPins, CatalogReadBudget, CatalogSource,
    CatalogStream, IndexedEntry, LossDocument, Member, Policy1, Public, StageUsage, StagedObject,
};
pub use draw::{
    Draw, DrawItem, DrawKey, DrawReceipt, LossWindow, Row, SafetyDrawReceipt, Turn, pick,
};
pub use graded::{Abstention, Action, Cell, Choice, Graded, Node, Scenario, ScenarioOutput, State};
pub use guard::{
    Call, Check, Field, GenerationFailure, Guard, GuardDiagnostics, Object, Reference, Target,
    ToolChecks, ToolTask, Transition, TurnNode, Value,
};
pub use opening::{DerivedEntry, Opening};
pub use records::{
    Blob, Body, Bucket, Document, Entry, ObjectKey, ObjectKind, Pool, Problem, SafetyPool, Shard,
    Source, Suites, TextPool,
};
pub use view::{ExamHistory, ExamTrial, TrialView, View};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ItemDiagnostics {
    Graded(Vec<ScenarioOutput>),
    Guard(GuardDiagnostics),
}

/// Local report over one complete comparison, with baseline then child.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComparisonDiagnostics {
    pub items: Vec<(u16, [ItemDiagnostics; 2])>,
    pub abstention: [Abstention; 2],
}

use nacre_codec::{Decode, Reader};
use std::fmt;

pub use nacre_codec::exam::{DRAW_BYTES, DRAW_ROWS, QUOTAS};
pub const LOSS_TARGETS: usize = 128000;

#[derive(Debug)]
pub enum Error {
    Codec(nacre_codec::Error),
    Text(nacre_text::Error),
    Missing(ObjectKey),
    WrongCopy(ObjectKey),
    MissingOpening(nacre_codec::Hash),
    WrongOpening(nacre_codec::Hash),
    Invalid(&'static str),
    UnsupportedSuiteRecipe {
        actual: u16,
    },
    /// Storage/transport failure; retry after recovering the data source.
    Storage(String),
    /// An authenticated closure exceeds its cumulative staging limits.
    Limit(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => error.fmt(f),
            Self::Text(error) => error.fmt(f),
            Self::Missing(key) => write!(f, "missing exam object {key:?}"),
            Self::WrongCopy(key) => write!(f, "incorrect bytes for exam object {key:?}"),
            Self::MissingOpening(id) => write!(f, "missing exam opening {id:?}"),
            Self::WrongOpening(id) => write!(f, "incorrect bytes for exam opening {id:?}"),
            Self::Invalid(field) => write!(f, "invalid exam {field}"),
            Self::UnsupportedSuiteRecipe { actual } => {
                write!(
                    f,
                    "unsupported suite recipe version {actual}. Prepare the catalog again"
                )
            }
            Self::Storage(message) => f.write_str(message),
            Self::Limit(limit) => write!(f, "exam limit exceeded: {limit}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Codec(error)
    }
}
impl From<nacre_text::Error> for Error {
    fn from(error: nacre_text::Error) -> Self {
        Self::Text(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

fn require(condition: bool, field: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(Error::Invalid(field))
    }
}

fn version(reader: &mut Reader<'_>, expected: u16) -> std::result::Result<(), nacre_codec::Error> {
    let actual = u16::decode(reader)?;
    if actual != expected {
        return Err(nacre_codec::Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

fn valid_ids(ids: &[u32]) -> Result<()> {
    require(
        ids.iter().all(|&id| id < nacre_text::VOCAB_SIZE),
        "token ID",
    )
}

fn window_shape(kind: u8) -> Option<(u32, u32)> {
    match kind {
        0..=5 => Some((160, 32)),
        6 => Some((2048, 1920)),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
