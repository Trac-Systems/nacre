//! Typed ledger keys, leaves and paired postings from 08 §2.
#![forbid(unsafe_code)]

mod allocation;
mod auth;
mod bounty;
pub mod evidence;
mod exam;
pub use bounty::{
    BountyFact, BountyPayee, BountyRecord, BountySequence, BountyTag, BountyTerms, BountyTest,
};
pub use exam::{
    EXAM_DELAY, EXAM_POST_BYTES, EXAM_POSTS, ExamChecks, ExamOpen, ExamSeal, SealEscrow,
};
pub const TX_UNITS: u64 = 8_000_000;
mod key;
mod leaf;
mod ledger;
mod objects;
mod obligations;
mod settlement;

pub use allocation::{CreationCounter, ObjectSpace};
#[cfg(test)]
pub use auth::verify_score;
pub use auth::{
    ANNOUNCE_RENEWAL, AccountSigningContext, AssetLimit, AuthRule, AuthorityAction, AuthorityCaps,
    AuthorityContent, AuthorityPolicy, CallRule, ESCROW_REFUND, FOUNDING_SESSION_ACTIONS,
    NAME_RENEW, PendingRecovery, Proof, ResolvedSigningKey, Ring, RingSlot, SAFETY_SESSION_ACTIONS,
    SAFETY_SIGNED_TX_BYTES, SCORE_CLAIM, SESSION_ACTIONS, STAKE_WITHDRAW, ScoreAttestation,
    ScoreTemplate, SessionEntry, SessionGrant, SessionKeys, SignedTx, SignedTxFrame, Signer,
    SigningContext, TAB_REDEEM, TRAINING_PLEDGE, TrainingAttempt, TrainingDelegationScope,
    TransactionAuthority, TransactionRequest, TxParticipant, TxSender, UnsignedTx,
    VerifiedCommitment, WeightedKey, apply_authority_action, decode_tx, training_delegation_core,
    verify_commitment, verify_mining_score, verify_pledged_commitment, verify_reveal,
};
pub use auth::{
    BACKED_HEADER_BYTES, MINING_PROOF_BYTES, SCORE_CORE_BYTES, SCORE_PREFIX_BYTES,
    score_signing_message, verify_mining_score_rows,
};
pub use auth::{CompactFiling, read_item_dispute, read_provider_dispute};
pub use key::{DueSubject, LedgerKey};
pub use leaf::{
    AcceptedCommit, Account, AuthorLot, Behavior, BlockFact, Clearing, CollectionFact,
    CoverageTest, DueEvent, History, ImmatureCredit, LedgerLeaf, Order, Pledge, ProposalEntry,
    Queue, Reservation, SafetyTarget,
};
pub use ledger::{
    ActiveProvider, Ledger, MiningGrantEntry, RESERVATION_EXPIRY, RoleCounts, SAFETY_GENERATOR,
    SafetyIndices,
};
pub use nacre_rewards::{
    MIN_ACCOUNT_BALANCE, NEW_ACCOUNT_WORK, SafetyTerms, VEST_PARTS, VestingPart, WORK_DIVISOR,
    base_fee, deposit_rate as first_use_deposit_rate, fee_rate,
};
pub use objects::*;
pub use obligations::{Expiry, Obligation};
pub use settlement::{
    AcceptedAward, AnnouncementView, BlockContext, BlockKind, CHALLENGE_ESCROW, ClosedHeight,
    DisputeChecks, DisputeFilingPlan, DisputeFilingPreview, DisputePreflightError, DisputeView,
    FREEZE_BLOCKS, FilingTerms, HeightClose, HeightJournal, MinedSibling, MiningEffect, Outcome,
    OwnershipChange, OwnershipReview, PostVerdict, ProposalClose, Receipt, ServiceBlock,
    ServiceHistory, SettledLedger, SettlementError, SettlementParameters, SettlementState,
    TransactionQuote, TransactionRoots, WalletEvent, WalletKind, announcement_view,
    check_dispute_preflight, check_dispute_receipt, dispute_view, historical_job_work,
    read_announcement, read_service_request, read_service_response, read_signed_total,
    service_cost, service_purchase_work, verify_balance_proof,
};
pub use settlement::{ClearingInput, LedgerChange, SafetyDelta, SafetyOutcome, VerifiedVerdict};

pub use nacre_crypto::PublicKey;

#[cfg(test)]
extern crate self as nacre_ledger;
#[cfg(test)]
#[path = "../tests/journal/blocks.rs"]
mod blocks;
#[cfg(test)]
#[path = "../tests/fixtures/parameters.rs"]
mod fixture_table;
#[cfg(test)]
#[path = "../tests/journal/grants.rs"]
mod grants;
#[cfg(test)]
#[path = "../tests/journal/traces.rs"]
mod traces;
