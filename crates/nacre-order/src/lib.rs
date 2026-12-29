//! Block work headers, checked branches, finality and block-height trials (06).
//!
//! Use [`node::Coordinator`] for replay, selection and finality. Header
//! staging alone cannot promote a block or change a selected snapshot.
#![cfg_attr(not(test), forbid(unsafe_code))]

mod clock;
mod delay;
mod log;
pub mod node;
#[path = "node/policy1/outcome_settlement.rs"]
pub mod outcome_settlement;
pub mod proofs;
mod split;
pub use split::Rejection;
mod parameters;
#[path = "node/policy1/shape.rs"]
mod shape;
mod wire;
mod work;

pub use clock::{TrialHeights, improvement_target, median_time, next_work};
pub use delay::{DelayProof, DrawInput, SeedInput};
pub use log::{
    ActiveRules, BlockHistory, CheckedBlock, Conflict, StagedHeader, Switch, Trial, TrialProof,
};
pub use parameters::OrderParameters;
pub use shape::ComparisonShape;
pub use wire::{
    BlockHeader, BlockVersion, Checkpoint, HEADER_PREFIX_BYTES, HeaderEnvelope, ScoreAuthority,
    founding,
};
pub use work::{
    BackedWork, BackedWorkTemplate, BackingRefusal, CheckedWorkHit, CheckedWorkRequest,
    CheckedWorkTemplate, FullRowlessSearch, WORK_UNAVAILABLE, WorkDatasetKey, WorkSearchBudget,
    verify_work_bytes, work_hash, work_key_height,
};

use nacre_codec::{Decode, Error, Reader};

fn require_version(reader: &mut Reader<'_>, expected: u16) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != expected {
        return Err(Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

const ARITHMETIC: Error = Error::InvalidValue("order arithmetic");

fn narrow(value: u128) -> Result<u64, Error> {
    u64::try_from(value).map_err(|_| ARITHMETIC)
}

#[cfg(test)]
extern crate self as nacre_order;
#[cfg(test)]
#[path = "../tests/components/consensus.rs"]
mod consensus;
#[cfg(test)]
#[path = "../tests/components/traces.rs"]
mod traces;

#[cfg(test)]
use log::CheckedBody;
