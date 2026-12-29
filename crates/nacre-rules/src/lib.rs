//! The format-1 rule registry, commitments and genesis (specs 06 and 10).
#![forbid(unsafe_code)]

use nacre_codec::{Decode, Error, Reader};

fn require_version(reader: &mut Reader<'_>, expected: u16) -> Result<(), Error> {
    let actual = u16::decode(reader)?;
    if actual != expected {
        return Err(Error::UnsupportedVersion { expected, actual });
    }
    Ok(())
}

// Standalone records with a fixed u16 version and plain NBE fields.
macro_rules! impl_versioned_struct {
    ($version:literal, $name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        impl nacre_codec::Encode for $name {
            fn encode(&self, out: &mut Vec<u8>) {
                <u16 as nacre_codec::Encode>::encode(&$version, out);
                $(<$ty as nacre_codec::Encode>::encode(&self.$field, out);)*
            }
        }
        impl nacre_codec::Decode for $name {
            const MIN_ENCODED_LEN: usize = 2 $(+ <$ty as nacre_codec::Decode>::MIN_ENCODED_LEN)*;
            fn decode(reader: &mut nacre_codec::Reader<'_>) -> Result<Self, nacre_codec::Error> {
                crate::require_version(reader, $version)?;
                Ok(Self { $($field: <$ty as nacre_codec::Decode>::decode(reader)?),* })
            }
        }
    };
}

pub mod admission;
pub mod capacity;
pub mod grants;
pub mod outcome;
pub mod trials;

mod commitments;
mod genesis;
mod inventory;
mod parameters;
mod pool;
mod proposal;
mod work;

pub use commitments::{
    DEFINITION_FILES, DEFINITION_PATHS, FORMAT_VERSIONS, Format, Formats, GenesisDocuments,
    MAX_DOCUMENT_BYTES, PLEDGED_VERSION, PledgedCore, PledgedOffsets, ProposalState,
    ProposalStatus, Retirement, RuleSet, SOURCE_REVISION, Transition, TransitionOutcome,
    UpgradeState, pledged_reveal_wire,
};
pub use genesis::{
    FOUNDING_FORMAT_VERSION, FOUNDING_TYPED_INPUTS, FoundingBundle, FoundingDocuments,
    FoundingPool, FoundingProfile, GENESIS_BYTES, Genesis, GenesisBundle, GenesisError,
    STATE_BYTES, State, founding, founding_policy, genesis_scorer, is_founding_document_name,
    verify_founding,
};
pub use inventory::{
    FOUNDING_ADDITIONS, FOUNDING_VERSION, MONEY_RANGES, PARAMETER_DEFINITIONS, ParameterDefinition,
};
pub use nacre_scorer::{COEFFICIENTS_HASH, INVERSE_ROOT_HASH, SCORER_ID, ScorerBundle};
pub use nacre_text::{ARTIFACTS, Artifact, TOKENIZER_ID, TokenizerBundle, tokenizer_preimage};
pub use parameters::{
    FoundingTerms, MAX_LABEL_BYTES, MAX_ROWS, MAX_TABLE_BYTES, ParameterRow, ParameterTable,
    SafetyMoney,
};
pub use pool::PoolCommitments;
pub use proposal::{
    Migration, PROPOSAL_PRINCIPAL, Proposal, ProposalKind, SAFETY_STANDALONE_UNITS, UPGRADE_WINDOW,
    UpgradeTerms, check_founding_rules, check_founding_successor,
};
pub use work::{
    WORK_LIGHT_CACHE_BYTES, WORK_LIGHT_VM_BYTES, WORK_UNAVAILABLE, WorkKeyObservation,
    WorkProofSample, WorkTiming, WorkVmObservation, WorkVmSample, WorkVmState, check_work_digest,
    preparation_height, prepare_work, prepare_work_keys, prepared_key_height, verify_work_bytes,
    verify_work_bytes_while, work_hash, work_hash_while, work_key_height, work_key_observation,
    work_light_charged_bytes, work_proof_sample, work_threshold, work_vm_sample,
};

/// Verify the exact immutable 07 RewardTable 2 approved by the predecessor.
pub fn verify_reward_table(raw: &[u8]) -> Result<(), Error> {
    nacre_rewards::RewardTable::decode_verified(raw)
        .map(|_| ())
        .map_err(|_| Error::InvalidValue("immutable reward table"))
}
