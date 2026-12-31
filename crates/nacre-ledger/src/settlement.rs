//! Height-relative monetary settlement over the typed ledger (06, 07, 08).

use nacre_codec::{Decode, Encode, Error, Hash};
use nacre_crypto::Net;
use nacre_rewards::{self as rewards, MonetaryState};
use nacre_rules::{
    grants::{GrantAuthorization, GrantSnapshot, STORED_ROWS, ScoreMode, ScoreRows, lock_score},
    trials::ExamAttempts,
};
use nacre_state::AuthenticatedHeader;
use std::collections::BTreeSet;
use std::fmt;

use crate::{
    AcceptedCommit, AuthorityAction, BlockFact, EXAM_POST_BYTES, EXAM_POSTS, Ledger, LedgerKey,
    LedgerLeaf, ScoreAttestation, ScoreTemplate, TrainingAttempt, TransactionAuthority,
    TransactionRequest, apply_authority_action, auth::NativeAction,
};

#[cfg(test)]
use crate::{Account, AuthorityPolicy};
mod bounty;
mod ownership;
pub use ownership::{OwnershipChange, OwnershipReview};
mod wallet;
pub use wallet::{WalletEvent, WalletKind};

mod dispatch;
mod native;
mod objects;
mod provider;
mod quote;
pub use provider::{
    AnnouncementView, CHALLENGE_ESCROW, DisputeFilingPlan, DisputeFilingPreview,
    DisputePreflightError, DisputeView, FREEZE_BLOCKS, ServiceBlock, ServiceHistory,
    announcement_view, check_dispute_preflight, check_dispute_receipt, dispute_view,
    historical_job_work, read_announcement, read_service_request, read_service_response,
    read_signed_total, service_cost, service_purchase_work,
};
pub use quote::TransactionQuote;
mod parameters;
pub use parameters::SettlementParameters;
mod receipts;
mod safety;
mod state;
mod training;
pub use native::{DisputeChecks, FilingTerms, MinedSibling};
pub use receipts::{Outcome, PostVerdict, Receipt, TransactionRoots};
pub use safety::{ClearingInput, LedgerChange, SafetyDelta, SafetyOutcome, VerifiedVerdict};
pub use state::SettlementState;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SettlementError {
    UnsupportedValidSemantics { tag: u8 },
    BlockFeeLimitExceeded,
    Ledger(Error),
    Rewards(rewards::Error),
}

impl fmt::Display for SettlementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedValidSemantics { tag } => {
                write!(f, "unsupported valid semantics for action tag {tag}")
            }
            Self::BlockFeeLimitExceeded => f.write_str("block fee limit exceeded"),
            Self::Ledger(error) => error.fmt(f),
            Self::Rewards(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for SettlementError {}

impl From<Error> for SettlementError {
    fn from(error: Error) -> Self {
        Self::Ledger(error)
    }
}

impl From<rewards::Error> for SettlementError {
    fn from(error: rewards::Error) -> Self {
        Self::Rewards(error)
    }
}

/// Resolved by 06 from the checked ancestry. The start root is the
/// registration snapshot after the events and proposal starts at a.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlockKind {
    Ordinary(TrainingAttempt),
    Improvement {
        attempt: TrainingAttempt,
        start_root: Hash,
    },
    StandaloneRepair {
        attempt: TrainingAttempt,
        start_root: Hash,
    },
    Activation {
        migration: bool,
    },
}

impl BlockKind {
    fn trial(self) -> Option<TrainingAttempt> {
        match self {
            Self::Ordinary(attempt)
            | Self::Improvement { attempt, .. }
            | Self::StandaloneRepair { attempt, .. } => Some(attempt),
            Self::Activation { .. } => None,
        }
    }
    fn improvement(self) -> bool {
        matches!(self, Self::Improvement { .. })
    }
    fn landing(self) -> bool {
        matches!(
            self,
            Self::Improvement { .. } | Self::StandaloneRepair { .. }
        )
    }
    fn scored(self) -> bool {
        self.landing() || matches!(self, Self::Activation { migration: true })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BlockContext {
    pub net: Net,
    pub genesis: Hash,
    pub parent: Hash,
    pub pool: Hash,
    pub kind: BlockKind,
}

/// Keep the immutable parent for rollback. The ledger snapshot includes the
/// derived seal index reconstructed from authenticated branch history.
#[derive(Clone, Debug)]
pub struct SettledLedger {
    height: u64,
    improvements: u64,
    state: SettlementState,
    ledger: Ledger,
    behavior: crate::Behavior,
    // Derived from the association posted at this height during checked replay.
    finding_target: Option<u64>,
}

impl SettledLedger {
    pub fn from_state(
        height: u64,
        improvements: u64,
        state: SettlementState,
        ledger: Ledger,
    ) -> Result<Self, SettlementError> {
        if state.ledger != ledger.root() {
            return Err(Error::InvalidValue("settlement ledger root").into());
        }
        ledger.validate_due_index(height)?;
        if ledger.outstanding()? != state.supply {
            return Err(Error::InvalidValue("settlement supply reconciliation").into());
        }
        if improvements > height
            || (improvements <= rewards::RAMP && (state.tail || state.epoch_supply != 0))
            || (height == 0 && (state.ledger != [0; 32] || state.supply != 0))
        {
            return Err(rewards::Error::InvalidMonetaryState.into());
        }
        let behavior = ledger.behavior()?;
        Ok(Self {
            height,
            improvements,
            state,
            ledger,
            behavior,
            finding_target: None,
        })
    }

    /// The genesis of a disposable test definition whose initial ledger
    /// holds an allocation. Test fixtures only: a network genesis holds no
    /// balance, which [`Self::from_state`] requires.
    #[cfg(feature = "fixture-replay")]
    pub fn fixture_genesis(
        state: SettlementState,
        ledger: Ledger,
    ) -> Result<Self, SettlementError> {
        if state.ledger != ledger.root() {
            return Err(Error::InvalidValue("settlement ledger root").into());
        }
        ledger.validate_due_index(0)?;
        if ledger.outstanding()? != state.supply {
            return Err(Error::InvalidValue("settlement supply reconciliation").into());
        }
        if state.tail || state.epoch_supply != 0 {
            return Err(rewards::Error::InvalidMonetaryState.into());
        }
        let behavior = ledger.behavior()?;
        Ok(Self {
            height: 0,
            improvements: 0,
            state,
            ledger,
            behavior,
            finding_target: None,
        })
    }

    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn improvements(&self) -> u64 {
        self.improvements
    }
    pub fn state(&self) -> &SettlementState {
        &self.state
    }
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// End-of-height roster count and outstanding behavior.
    pub fn behavior(&self) -> crate::Behavior {
        self.behavior
    }

    /// Target height of the association written by this height's sole filing.
    pub fn finding_target(&self) -> Option<u64> {
        self.finding_target
    }

    pub fn next_improvement_subsidy(&self) -> Result<u128, SettlementError> {
        self.issuance(true).map(|(_, subsidy, _, _)| subsidy)
    }

    /// Reward pool for a sole ordinary author before the child's events.
    pub fn next_author_award(&self) -> Result<u128, SettlementError> {
        let reward = self.next_improvement_subsidy()?;
        let pool = rewards::block_awards(reward, 0)?.authors;
        let fund = self
            .ledger
            .safety_terms()
            .map(|terms| rewards::bp(reward, terms.fund_bps))
            .transpose()?
            .unwrap_or(0);
        pool.checked_sub(fund)
            .ok_or(rewards::Error::Arithmetic.into())
    }

    fn issuance(&self, carrying: bool) -> Result<(u64, u128, u128, bool), SettlementError> {
        if !carrying {
            return Ok((
                self.improvements,
                0,
                self.state.epoch_supply,
                self.state.tail,
            ));
        }
        let ordinal = self
            .improvements
            .checked_add(1)
            .ok_or(rewards::Error::Arithmetic)?;
        let (reward, opening, tail) = rewards::reward(
            ordinal,
            MonetaryState {
                supply: self.state.supply,
                epoch_supply: self.state.epoch_supply,
                tail: u8::from(self.state.tail),
            },
        )?;
        Ok((ordinal, reward, opening, tail != 0))
    }

    pub fn begin_height(
        &self,
        parameters: &SettlementParameters,
        block: BlockContext,
    ) -> Result<HeightJournal<'_>, SettlementError> {
        self.begin_height_with_upgrades(parameters, block, None, &[])
    }

    pub fn begin_staggered_height(
        &self,
        parameters: &SettlementParameters,
        block: BlockContext,
        opening: Option<TrainingAttempt>,
    ) -> Result<HeightJournal<'_>, SettlementError> {
        self.begin_staggered_height_with_upgrades(parameters, block, opening, None, &[])
    }

    /// The branch verifier resolves the activation and the terminal rows
    /// awaiting this height's final payment before opening the journal.
    pub fn begin_height_with_upgrades(
        &self,
        parameters: &SettlementParameters,
        block: BlockContext,
        activation: Option<Hash>,
        retiring: &[Hash],
    ) -> Result<HeightJournal<'_>, SettlementError> {
        self.begin_staggered_height_with_upgrades(
            parameters,
            block,
            block.kind.trial(),
            activation,
            retiring,
        )
    }

    pub fn begin_staggered_height_with_upgrades(
        &self,
        parameters: &SettlementParameters,
        block: BlockContext,
        opening: Option<TrainingAttempt>,
        activation: Option<Hash>,
        retiring: &[Hash],
    ) -> Result<HeightJournal<'_>, SettlementError> {
        if activation.is_some() && !matches!(block.kind, BlockKind::Activation { .. }) {
            return Err(Error::InvalidValue("proposal activation phase").into());
        }
        let height = self
            .height
            .checked_add(1)
            .ok_or(rewards::Error::Arithmetic)?;
        // First-use deposits follow the parent rate for the whole height.
        let terms = parameters.at_base_rate(self.state.base_rate)?;
        if matches!(block.kind, BlockKind::StandaloneRepair { .. }) {
            terms.require_safety()?;
        }
        terms.fees.validate_rate(self.state.base_rate)?;
        let trial = if let Some(attempt) = block.kind.trial() {
            let end = attempt
                .start
                .checked_add(terms.trial_blocks - 1)
                .ok_or(rewards::Error::Arithmetic)?;
            if let Some(safety) = terms.safety()
                && attempt.start == height
            {
                safety.check_trial_headroom(end, terms.commitment.maturity)?;
            }
            if attempt.net != block.net
                || attempt.start == 0
                || !(attempt.start..=end).contains(&height)
                || (attempt.start == height && attempt.anchor != block.parent)
                || (block.kind.landing() && height != end)
            {
                return Err(Error::InvalidValue("trial context").into());
            }
            Some((attempt, end))
        } else {
            None
        };
        // Freeze the epoch opening before height-start forfeitures.
        let (improvements, subsidy, epoch_supply, tail) =
            self.issuance(block.kind.improvement())?;
        let mut wallet_events = self.ledger.wallet_grant_returns(height)?;
        let (mut ledger, forfeited) =
            self.opening_ledger_with(height, terms.safety, activation, retiring, |event| {
                wallet_events.extend((event.amount != 0).then_some(event));
            })?;
        let mining_effects = self.ledger.due_grant_closes(&ledger, height)?;
        let exam = if let Some(attempt) = opening {
            let end = attempt
                .start
                .checked_add(terms.trial_blocks - 1)
                .ok_or(rewards::Error::Arithmetic)?;
            if attempt.net != block.net
                || attempt.start > height
                || (attempt.start == height && attempt.anchor != block.parent)
            {
                return Err(Error::InvalidValue("exam opening context").into());
            }
            Some((attempt, end))
        } else {
            trial
        };
        let burned = ledger
            .seals
            .begin(height, block.pool, exam)?
            .checked_add(forfeited)
            .ok_or(rewards::Error::Arithmetic)?;
        Ok(HeightJournal {
            parent: self,
            height,
            terms,
            block,
            improvements,
            effective_parent: ledger.clone(),
            ledger,
            subsidy,
            epoch_supply,
            tail,
            burned,
            billed_work: 0,
            tips: 0,
            opened: Vec::new(),
            charged_transactions: BTreeSet::new(),
            reservation: None,
            action_cursor: None,
            last_tx: None,
            exam_attempts: ExamAttempts::default(),
            proposal_closing: Vec::new(),
            receipts: Vec::new(),
            witnesses: Vec::new(),
            filed_against: None,
            mining_effects,
            wallet_events,
            clearing: None,
            covering: false,
            migrated: false,
            safety_outcomes: Vec::new(),
            pending_safety: None,
            finding_target: None,
            safety_attempts: Default::default(),
        })
    }

    fn opening_ledger(
        &self,
        height: u64,
        activation: Option<Hash>,
        retiring: &[Hash],
        record: impl FnMut(WalletEvent),
    ) -> Result<(Ledger, u128), Error> {
        let safety = self.ledger.safety_terms().copied();
        self.opening_ledger_with(height, safety, activation, retiring, record)
    }

    /// Bind the branch's founding money terms, then run height-start events.
    fn opening_ledger_with(
        &self,
        height: u64,
        safety: Option<rewards::SafetyTerms>,
        activation: Option<Hash>,
        retiring: &[Hash],
        mut record: impl FnMut(WalletEvent),
    ) -> Result<(Ledger, u128), Error> {
        let mut ledger = self.ledger.clone();
        ledger.bind_safety(safety)?;
        if let Some(id) = activation {
            record(ledger.release_proposal(id)?);
        }
        let burned = ledger.process_due_with_proposals(height, retiring, record)?;
        Ok((ledger, burned))
    }
}

/// A verified accepted edit, in admitted order. The complete signed commitment
/// ID is used for the permanent fact; the author receives its subsidy share.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AcceptedAward {
    pub commit: Hash,
    pub author: Hash,
    pub gain: u64,
    pub bounty: Option<Hash>,
}

/// Authenticated native effects needed to reconstruct branch-local mining exposure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MiningEffect {
    Opened {
        payout: Hash,
        grant: Hash,
        limit: u128,
        epoch: u64,
    },
    Revoked {
        payout: Hash,
        grant: Hash,
    },
    Closed {
        payout: Hash,
        grant: Hash,
        returned: u128,
    },
    Collected {
        payout: Hash,
        grant: Hash,
        amount: u128,
    },
}

/// Verified non-monetary closing inputs from consensus and upgrade processing.
#[derive(Clone, Copy, Debug)]
pub struct HeightClose<'a> {
    pub accepted: &'a [AcceptedAward],
    pub gain: u64,
    pub model: Hash,
    pub minimum: u128,
    pub upgrade: Hash,
    pub producer: Hash,
}

#[derive(Debug)]
pub struct ClosedHeight {
    pub mining_effects: Vec<MiningEffect>,
    pub wallet_events: Vec<WalletEvent>,
    pub settled: SettledLedger,
    /// Gross improvement issuance, before the producer cut.
    pub subsidy: u128,
    /// Full minted amount and the producer and author pools for this height.
    pub awards: rewards::BlockAwards,
    /// The safety fund share d accrued at this height.
    pub fund: u128,
    pub payouts: Vec<u128>,
    pub tips: u128,
    pub receipts: Vec<Receipt>,
    /// The receipt root leaves in execution order, from
    /// `HeightJournal::receipt_leaves`.
    pub receipt_bytes: Vec<Vec<u8>>,
    /// Receipt.safety per receipt, present only on a completed 59.
    pub safety_outcomes: Vec<Option<SafetyOutcome>>,
    pub bond: u128,
    pub burned: u128,
    pub billed_work: u64,
}

#[derive(Clone, Debug)]
struct WorkReservation {
    transaction: Hash,
    payer: Hash,
    unit_limit: u64,
    tip: u128,
    amount: u128,
    authority: TransactionAuthority,
    close_recipient: Option<Hash>,
    #[cfg(test)]
    effects_work: Option<u64>,
}

impl WorkReservation {
    /// Before installing any metered action effects, check the exact later
    /// refund against the recipient's resulting spendable balance. This also
    /// covers coincident sponsor/recipient roles and the final close sweep.
    fn check_refund(
        &self,
        ledger: &Ledger,
        recipient: Hash,
        base: u128,
        work: u64,
    ) -> Result<(), SettlementError> {
        let dispatch = 1000 * self.authority.action_tags().len() as u64;
        if work < self.authority.intrinsic + dispatch || work > self.unit_limit {
            return Err(rewards::Error::InvalidBilledWork.into());
        }
        let fee = rewards::base_fee(base, work)?
            .checked_add(self.tip)
            .ok_or(rewards::Error::Arithmetic)?;
        let returned = self
            .amount
            .checked_sub(fee)
            .ok_or(rewards::Error::Arithmetic)?;
        ledger
            .spendable(recipient)?
            .checked_add(returned)
            .ok_or(rewards::Error::Arithmetic)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ProposalClose {
    Schedule { id: Hash, refund: bool },
    Release(Hash),
}

/// Private ledger changes for a single prospective block. Dropping this
/// journal abandons every event, fee debit and award. Closing consumes it and
/// returns a new settled snapshot only after supply reconciliation succeeds.
#[derive(Clone, Debug)]
pub struct HeightJournal<'a> {
    parent: &'a SettledLedger,
    height: u64,
    terms: SettlementParameters,
    effective_parent: Ledger,
    block: BlockContext,
    improvements: u64,
    ledger: Ledger,
    subsidy: u128,
    epoch_supply: u128,
    tail: bool,

    burned: u128,
    billed_work: u64,
    tips: u128,
    opened: Vec<(Hash, Hash, Option<Hash>)>,
    charged_transactions: BTreeSet<Hash>,
    reservation: Option<WorkReservation>,
    action_cursor: Option<dispatch::ActionCursor>,
    last_tx: Option<(Hash, u16, u64, Hash)>,
    exam_attempts: ExamAttempts,
    proposal_closing: Vec<ProposalClose>,
    receipts: Vec<Receipt>,
    witnesses: Vec<Hash>,
    filed_against: Option<Hash>,
    mining_effects: Vec<MiningEffect>,
    wallet_events: Vec<WalletEvent>,
    clearing: Option<ClearingInput>,
    /// Set once a checked prefix or clearance is recorded after Tx.
    covering: bool,
    /// Set once a measured migration is installed, before Tx.
    migrated: bool,
    /// Receipt.safety of each receipt in order; set only on a completed 59.
    safety_outcomes: Vec<Option<SafetyOutcome>>,
    pending_safety: Option<SafetyOutcome>,
    finding_target: Option<u64>,
    /// 58 and 59 attempts included at this height, including reverts.
    safety_attempts: nacre_rules::admission::SafetyAttempts,
}

impl HeightJournal<'_> {
    pub fn height(&self) -> u64 {
        self.height
    }

    pub fn subsidy(&self) -> u128 {
        self.subsidy
    }

    /// After height-start events, before admission or transaction debits.
    pub fn effective_parent(&self) -> &Ledger {
        &self.effective_parent
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    fn total_burn(&self, amount: u128) -> Result<u128, SettlementError> {
        let burned = self
            .burned
            .checked_add(amount)
            .ok_or(rewards::Error::Arithmetic)?;
        if burned > self.parent.state.supply {
            return Err(rewards::Error::Arithmetic.into());
        }
        Ok(burned)
    }

    /// Install already-validated supply-neutral account effects atomically,
    /// including nonce, authorization or transfer changes. The caller owns
    /// the action's permission, gross funding and execution checks, and
    /// supplies each account's final body once.
    #[cfg(test)]
    pub(crate) fn apply_account_changes(
        &mut self,
        changes: impl IntoIterator<Item = (Hash, Account)>,
    ) -> Result<(), SettlementError> {
        if self.reservation.is_some() {
            return Err(Error::InvalidValue("unsettled fee reservation").into());
        }
        let before = self.ledger.holdings()?;
        let mut updated = self.ledger.clone();
        let mut accounts = BTreeSet::new();
        for (account, body) in changes {
            if !accounts.insert(account) {
                return Err(Error::InvalidValue("duplicate account change").into());
            }
            if updated.account(account)?.is_some() {
                updated.update_account(account, body)?;
            } else {
                updated.insert(
                    LedgerKey::Account(account),
                    LedgerLeaf::Account(Box::new(body)),
                )?;
            }
        }
        if updated.holdings()? != before {
            return Err(Error::InvalidValue("unaccounted action supply change").into());
        }
        self.ledger = updated;
        Ok(())
    }

    pub fn score_bond(&self, _producer: Hash) -> Result<u128, SettlementError> {
        if self.reservation.is_some() {
            return Err(Error::InvalidValue("unsettled fee reservation").into());
        }
        if !self.block.kind.scored() {
            return Ok(0);
        }
        let terms = self.terms.mining;
        Ok(rewards::required_score_bond(
            rewards::BondParameters {
                score_bond: terms.floor,
                bond_factor: terms.bond_factor,
            },
            self.subsidy,
            self.tips,
        )?)
    }

    pub fn score_exposure(&self) -> (u128, u128) {
        (self.subsidy, self.tips)
    }

    /// Debit an authorized NACRE burn from spendable funds. No supply changes
    /// are installed on the parent until the complete height settles.
    #[cfg(test)]
    pub(crate) fn burn_spendable(
        &mut self,
        payer: Hash,
        amount: u128,
    ) -> Result<(), SettlementError> {
        if self.reservation.is_some() {
            return Err(Error::InvalidValue("unsettled fee reservation").into());
        }
        let burned = self.total_burn(amount)?;
        self.ledger.debit(payer, amount)?;
        self.burned = burned;
        Ok(())
    }

    /// Check order, capacity, authority and funds before publishing any
    /// inclusion effects. Even a failed dispatch uses its per-block slot.
    pub fn include_transaction(
        &mut self,
        request: &TransactionRequest<'_>,
    ) -> Result<TransactionAuthority, SettlementError> {
        if request.net != self.block.net
            || request.base_rate != self.parent.state.base_rate
            || self.reservation.is_some()
            || self.covering
            || self.receipts.len() as u64 >= self.terms.block_tx
        {
            return Err(Error::InvalidValue("transaction context or block count").into());
        }
        let (mut ledger, authority) =
            request.prepare_inclusion(&self.ledger, self.height, self.terms.authority_policy())?;
        if self.charged_transactions.contains(&authority.id()) {
            return Err(Error::InvalidValue("duplicate transaction").into());
        }
        let key = (
            authority.sender(),
            authority.lane,
            authority.nonce,
            authority.id(),
        );
        let filing = matches!(authority.native, Some(NativeAction::Dispute(_)));
        if (filing && !self.receipts.is_empty()) || self.last_tx.is_some_and(|last| last >= key) {
            return Err(Error::InvalidValue("transaction order").into());
        }
        if matches!(authority.native, Some(NativeAction::Seal(_)))
            && ledger.next_trial_seals() >= EXAM_POSTS * crate::EXAM_DELAY
        {
            return Err(Error::InvalidValue("full exam trial").into());
        }
        let exam_action = match &authority.native {
            Some(NativeAction::Seal(_)) => Some((56, 82)),
            Some(NativeAction::Open(open)) => Some((57, open.length as u64)),
            _ => None,
        };
        let attempts = match exam_action {
            Some((tag, bytes)) => self
                .exam_attempts
                .include(
                    tag,
                    bytes,
                    EXAM_POSTS as u64,
                    EXAM_POST_BYTES as u64,
                    (EXAM_POSTS * EXAM_POST_BYTES) as u64,
                )
                .map_err(|_| Error::InvalidValue("block exam cap"))?,
            None => self.exam_attempts,
        };
        // At most four 58 and one 59 attempts per block, counting reverts.
        // An excess is invalid inclusion.
        let safety_attempts = self
            .safety_attempts
            .include(authority.action_tags())
            .map_err(|_| Error::InvalidValue("block safety attempts"))?;
        ledger.debit(authority.payer(), authority.fee_reserve())?;
        let mut deposits = Vec::new();
        wallet::deposits(
            &self.ledger,
            &ledger,
            &[
                LedgerKey::Account(authority.sender()),
                LedgerKey::Account(authority.payer()),
            ],
            authority.id(),
            &mut deposits,
        )?;
        self.wallet_events.extend(deposits);
        self.ledger = ledger;
        self.exam_attempts = attempts;
        self.safety_attempts = safety_attempts;
        if !filing {
            self.last_tx = Some(key);
        }
        self.reservation = Some(WorkReservation {
            transaction: authority.id(),
            payer: authority.payer(),
            unit_limit: authority.unit_limit(),
            tip: authority.tip(),
            amount: authority.fee_reserve(),
            authority: authority.clone(),
            close_recipient: None,
            #[cfg(test)]
            effects_work: None,
        });
        Ok(authority)
    }

    /// Apply a complete, metered supply-neutral action list on a private copy.
    /// On failure the authorized inclusion and fee reservation survive.
    #[cfg(test)]
    pub(crate) fn apply_transaction_effects(
        &mut self,
        work: u64,
        apply: impl FnOnce(&mut Ledger, &TransactionAuthority, AuthorityPolicy) -> Result<(), Error>,
    ) -> Result<(), SettlementError> {
        let reservation = self
            .reservation
            .as_mut()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        if reservation.effects_work.is_some() {
            return Err(Error::InvalidValue("transaction effects already applied").into());
        }
        let authority = &reservation.authority;
        if authority.native.is_some() {
            return Err(Error::InvalidValue("native dispatch required").into());
        }
        if authority.authority_action().is_some() {
            return Err(
                Error::InvalidValue("sole authority action requires authority dispatch").into(),
            );
        }
        let before = self.ledger.holdings()?;
        let mut scratch = self.ledger.clone();
        apply(&mut scratch, authority, self.terms.authority_policy())?;
        if scratch.seals != self.ledger.seals || scratch.holdings()? != before {
            return Err(Error::InvalidValue("unaccounted action supply change").into());
        }
        reservation.check_refund(
            &scratch,
            reservation.payer,
            self.parent.state.base_rate,
            work,
        )?;
        reservation.effects_work = Some(work);
        self.ledger = scratch;
        Ok(())
    }

    /// Dispatch an authorized sole authority action after the caller has
    /// metered the exact write set. The closing recipient receives the fee
    /// reserve refund only on successful CloseAccount.
    #[cfg(test)]
    pub(crate) fn execute_authority_action(&mut self, work: u64) -> Result<(), SettlementError> {
        let reservation = self
            .reservation
            .as_mut()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        if reservation.effects_work.is_some() {
            return Err(Error::InvalidValue("transaction effects already applied").into());
        }
        let authority = &reservation.authority;
        if authority.native.is_some() {
            return Err(Error::InvalidValue("native dispatch required").into());
        }
        let before = self.ledger.holdings()?;
        let mut scratch = self.ledger.clone();
        apply_authority_action(&mut scratch, authority, self.terms.authority_policy())?;
        if scratch.holdings()? != before {
            return Err(Error::InvalidValue("unaccounted authority action supply change").into());
        }
        let close_recipient = match authority.authority_action() {
            Some(AuthorityAction::CloseAccount { to })
                if authority.sender() == authority.payer() =>
            {
                Some(*to)
            }
            _ => None,
        };
        reservation.check_refund(
            &scratch,
            close_recipient.unwrap_or(reservation.payer),
            self.parent.state.base_rate,
            work,
        )?;
        reservation.close_recipient = close_recipient;
        reservation.effects_work = Some(work);
        self.ledger = scratch;
        Ok(())
    }

    /// Finish an ordinary inclusion. A discarded action copy defaults to
    /// failure at action zero. Use fail_work to specify the failing action.
    #[cfg(test)]
    pub(crate) fn finish_work(&mut self, work: u64) -> Result<(), SettlementError> {
        let reservation = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        if reservation.authority.native.is_some() {
            return Err(Error::InvalidValue("native dispatch required").into());
        }
        let outcome = match reservation.effects_work {
            Some(metered) if metered == work => Outcome::Success,
            Some(_) => {
                return Err(
                    Error::InvalidValue("settlement work differs from metered action").into(),
                );
            }
            None => Outcome::Reverted(0),
        };
        self.complete(work, outcome, self.ledger.clone(), 0)
    }

    #[cfg(test)]
    pub(crate) fn fail_work(
        &mut self,
        work: u64,
        index: u16,
        exhausted: bool,
    ) -> Result<(), SettlementError> {
        let r = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        if r.authority.native.is_some()
            || r.effects_work.is_some()
            || usize::from(index) >= r.authority.action_tags().len()
            || (exhausted && work != r.unit_limit)
        {
            return Err(Error::InvalidValue("invalid failed action").into());
        }
        let outcome = if exhausted {
            Outcome::Exhausted(index)
        } else {
            Outcome::Reverted(index)
        };
        self.complete(work, outcome, self.ledger.clone(), 0)
    }

    /// The action copy, its burns and its verdict commit together with
    /// the actual fee. No fallible operation follows the first live edit.
    fn complete(
        &mut self,
        work: u64,
        outcome: Outcome,
        mut ledger: Ledger,
        action_burn: u128,
    ) -> Result<(), SettlementError> {
        let r = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        let billed_work = self
            .billed_work
            .checked_add(work)
            .ok_or(rewards::Error::Arithmetic)?;
        let minimum = match outcome {
            Outcome::Exhausted(_) => r.unit_limit,
            Outcome::Reverted(index) => r.authority.intrinsic + 1000 * (u64::from(index) + 1),
            Outcome::Success | Outcome::Opened(_) => {
                r.authority.intrinsic + 1000 * r.authority.action_tags().len() as u64
            }
        };
        if work < minimum || work > r.unit_limit {
            return Err(rewards::Error::InvalidBilledWork.into());
        }
        if billed_work > self.terms.fees.limit {
            return Err(SettlementError::BlockFeeLimitExceeded);
        }
        let fee = self
            .terms
            .fees
            .transaction_fee(self.parent.state.base_rate, work, r.tip)?;
        let burned = self.total_burn(
            action_burn
                .checked_add(fee.burned)
                .ok_or(rewards::Error::Arithmetic)?,
        )?;
        let tips = self
            .tips
            .checked_add(r.tip)
            .ok_or(rewards::Error::Arithmetic)?;
        let returned = r
            .amount
            .checked_sub(fee.total)
            .ok_or(rewards::Error::Arithmetic)?;
        r.authority
            .post_fee(&mut ledger, self.terms.authority_policy(), fee.total)?;
        ledger.credit(r.close_recipient.unwrap_or(r.payer), returned)?;
        self.receipts.push(Receipt {
            tx_id: r.transaction,
            outcome,
            units: work,
            fee_burned: fee.burned,
            tip: r.tip,
        });
        self.safety_outcomes.push(self.pending_safety.take());
        if fee.total > 0 {
            self.wallet_events.push(WalletEvent::native(
                WalletKind::Fee,
                Some(r.transaction),
                r.payer,
                fee.total,
                None,
            ));
        }
        self.witnesses.push(r.authority.witness_id);
        self.charged_transactions.insert(r.transaction);
        self.ledger = ledger;
        self.billed_work = billed_work;
        self.tips = tips;
        self.burned = burned;
        self.reservation = None;
        self.action_cursor = None;
        Ok(())
    }

    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }
    pub fn exam_openings_at(&self, start: u64) -> &[Hash] {
        self.ledger.seals.view_at(start)
    }

    pub fn discard_exam_view(&mut self, start: u64) {
        self.ledger.seals.discard_view(start);
    }
    /// The direct roots; the receipt root is over `receipt_leaves`.
    pub fn transaction_roots(&self) -> TransactionRoots {
        let ids: Vec<_> = self.receipts.iter().map(|r| r.tx_id).collect();
        TransactionRoots::derive(&ids, &self.receipt_leaves(), &self.witnesses)
    }

    /// The receipt root leaves in execution order, which the closed height
    /// carries for the history index and proofs: Receipt 2 with the safety
    /// outcome of a completed 59 under the safety profile, Receipt 1 before.
    pub fn receipt_leaves(&self) -> Vec<Vec<u8>> {
        if self.terms.authority_policy().safety {
            self.safety_receipts()
                .iter()
                .map(Encode::encode_to_vec)
                .collect()
        } else {
            self.receipts.iter().map(Encode::encode_to_vec).collect()
        }
    }

    /// Receipt 2 of each Tx in order, with the safety outcome of a
    /// completed 59.
    pub fn safety_receipts(&self) -> Vec<crate::evidence::SafetyReceipt> {
        self.receipts
            .iter()
            .zip(&self.safety_outcomes)
            .map(|(receipt, safety)| crate::evidence::SafetyReceipt {
                safety: *safety,
                ..crate::evidence::SafetyReceipt::ordinary(receipt.clone())
            })
            .collect()
    }

    /// For a producer building a template. No settlement is returned before
    /// the signed prefix and its final commitment have been checked.
    pub fn preview_state(
        &self,
        input: HeightClose<'_>,
    ) -> Result<SettlementState, SettlementError> {
        self.preview_state_with_mining(input, None)
    }

    pub fn preview_state_with_mining(
        &self,
        input: HeightClose<'_>,
        grant: Option<Hash>,
    ) -> Result<SettlementState, SettlementError> {
        Ok(self.clone().settle(input, grant)?.settled.state)
    }

    /// The 06 block version selected by this height's rules.
    pub fn block_version(&self) -> u16 {
        self.terms.block_version()
    }

    /// The trusted row context of this height: the executed migration, or
    /// the landing's R with the verified openings. Blocks without a landing
    /// and migrations use R=1544.
    pub fn score_rows(&self, rows_per_comparison: u64) -> Result<ScoreRows, SettlementError> {
        let founding = self.terms.safety().is_some();
        let safety = self.block.kind.scored() && founding;
        // The founding Pool policy's width: 1552 rows under policy 2 and
        // 1008 under policy 3.
        let safety_rows = self
            .terms
            .founding_rows()
            .unwrap_or(nacre_codec::exam::SAFETY_ROWS as u64);
        // The founding column keeps the active training rules with the
        // safety flag: exactly its scored blocks use the founding width.
        // Earlier profiles never use 1552 rows outside an answer schedule.
        let refused = if founding {
            safety != (rows_per_comparison == safety_rows)
        } else {
            rows_per_comparison == safety_rows && !self.terms.is_active()
        };
        if refused {
            return Err(Error::InvalidValue("safety rows for scoring profile").into());
        }
        let rows = match self.block.kind {
            BlockKind::Activation { migration: true } if safety => ScoreRows {
                rows_per_comparison: safety_rows,
                ..ScoreRows::MIGRATION
            },
            BlockKind::Activation { migration: true } => ScoreRows::MIGRATION,
            BlockKind::Improvement { .. } | BlockKind::StandaloneRepair { .. } => {
                ScoreRows::regular(
                    rows_per_comparison,
                    u64::try_from(self.opened.len()).map_err(|_| rewards::Error::Arithmetic)?,
                )
            }
            _ => ScoreRows::NONE,
        };
        if rows.rows_per_comparison != rows_per_comparison {
            return Err(Error::InvalidValue("rows per comparison without a landing").into());
        }
        Ok(rows)
    }

    /// Historical v6 close. Policy 0 has R=1544 on every comparison. Active
    /// terms need [`Self::close_with_rows`] with the landing's trusted R.
    pub fn close(
        self,
        input: HeightClose<'_>,
        header: &ScoreTemplate,
        score: Option<&ScoreAttestation>,
        nonce: u128,
    ) -> Result<ClosedHeight, SettlementError> {
        if self.terms.is_active() {
            return Err(Error::InvalidValue("active settlement needs trusted rows").into());
        }
        let rows = match self.terms.founding_rows() {
            Some(rows) if self.block.kind.scored() => rows,
            _ => STORED_ROWS,
        };
        self.close_with_rows(input, header, score, nonce, rows)
    }

    /// Header linkage, work, body, model and private score checks belong
    /// to 06. Check all fields derived here and bind the actual signed bytes,
    /// including the other header fields, to this exact execution. R is the
    /// frozen Plan's rows per comparison for a landing, otherwise 1544.
    /// m and n come from the block kind and the accepted openings, never
    /// from the header.
    pub fn close_with_rows(
        self,
        input: HeightClose<'_>,
        header: &ScoreTemplate,
        score: Option<&ScoreAttestation>,
        nonce: u128,
        rows_per_comparison: u64,
    ) -> Result<ClosedHeight, SettlementError> {
        let roots = self.transaction_roots();
        let rows = self.score_rows(rows_per_comparison)?;
        let version = self.terms.policy_version();
        let pairs = rows
            .check_item_count(version, header.item_count)
            .map_err(|_| Error::InvalidValue("settlement header"))?;
        if input.accepted.len() as u128 != u128::from(rows.regular)
            || header.version != self.terms.block_version()
            || header.network != self.block.net.network_id()
            || header.fork != self.block.net.fork_id()
            || header.genesis != self.block.genesis
            || header.parent != self.block.parent
            || header.parameters != self.terms.hash()
            || header.height != self.height
            || header.pool != self.block.pool
            || header.producer != input.producer
            || header.model != input.model
            || header.gain != input.gain
            || header.improvements != self.improvements
            || header.tx_count != roots.count
            || header.tx_root != roots.transactions
            || header.witness_root != roots.witnesses
            || header.receipt_root != roots.receipts
            || (pairs == 0 && header.item_root != nacre_codec::merkle_root(&[] as &[Hash]))
        {
            return Err(Error::InvalidValue("settlement header").into());
        }
        match score {
            Some(proof)
                if self.block.kind.scored()
                    && pairs > 0
                    && header.bond > 0
                    && proof.grant.is_some()
                    && proof.template() == header
                    && proof.rows_per_comparison == rows_per_comparison
                    && proof.common_root == self.parent.ledger.root()
                    && proof.post_root == self.ledger.root()
                    && proof.policy.at_base_rate(self.parent.state.base_rate)
                        == Ok(self.terms.authority_policy())
                    && self.filed_against != Some(proof.block_id(nonce)) => {}
            None if header.bond == 0 => {}
            _ => return Err(Error::InvalidValue("score settlement snapshot or template").into()),
        }
        let result = self.settle(input, score.and_then(|proof| proof.grant))?;
        if header.bond != result.bond {
            return Err(rewards::Error::InvalidBond.into());
        }
        if header.state != result.settled.state.hash() {
            return Err(Error::InvalidValue("settlement State commitment").into());
        }
        Ok(result)
    }

    fn settle(
        mut self,
        input: HeightClose<'_>,
        grant: Option<Hash>,
    ) -> Result<ClosedHeight, SettlementError> {
        if input.minimum > self.parent.state.minimum
            || (!self.block.kind.scored() && input.minimum != self.parent.state.minimum)
        {
            return Err(Error::InvalidValue("historical minimum").into());
        }
        let required = self.score_bond(input.producer)?;
        let bond = if grant.is_some() { required } else { 0 };
        let safety = self.terms.safety().copied();
        let repair = matches!(self.block.kind, BlockKind::StandaloneRepair { .. });
        let mut awards = rewards::block_awards(self.subsidy, self.tips)?;
        let mut fund = 0;
        let payouts = if let Some(safety) = safety {
            if input.accepted.len() as u64 > self.terms.edits
                || (!self.block.kind.landing() && !input.accepted.is_empty())
            {
                return Err(rewards::Error::InvalidGain.into());
            }
            if !self.opened.iter().copied().eq(input
                .accepted
                .iter()
                .map(|award| (award.commit, award.author, award.bounty)))
            {
                return Err(Error::InvalidValue("awards differ from verified openings").into());
            }
            if repair {
                let [award] = input.accepted else {
                    return Err(rewards::Error::InvalidGain.into());
                };
                if input.gain != 0
                    || award.gain != 0
                    || award.bounty.is_some()
                    || !self.clearing.is_some_and(|clearing| {
                        clearing.commit == award.commit
                            && clearing.before != clearing.after
                            && clearing.after == input.model
                            && clearing.quality >= 0
                    })
                {
                    return Err(Error::InvalidValue("standalone repair award").into());
                }
            }
            let gains: Vec<_> = input.accepted.iter().map(|award| award.gain).collect();
            let split = safety.split(
                self.subsidy,
                self.tips,
                if repair { &[] } else { &gains },
                input.gain,
                self.terms.edits,
            )?;
            awards.authors = split.authors;
            fund = split.fund;
            if repair { vec![0] } else { split.shares }
        } else if self.block.kind.improvement() {
            if input.accepted.len() as u64 > self.terms.edits {
                return Err(rewards::Error::InvalidGain.into());
            }
            if !self.opened.iter().copied().eq(input
                .accepted
                .iter()
                .map(|award| (award.commit, award.author, award.bounty)))
            {
                return Err(Error::InvalidValue("awards differ from verified openings").into());
            }
            let gains: Vec<_> = input.accepted.iter().map(|award| award.gain).collect();
            rewards::split_reward_with_limit(awards.authors, &gains, input.gain, self.terms.edits)?
        } else {
            if !input.accepted.is_empty() || input.gain != 0 {
                return Err(rewards::Error::InvalidGain.into());
            }
            Vec::new()
        };
        if let Some(grant_id) = grant {
            let producer = input.producer;
            let parent = &self.parent.ledger;
            let initial = parent
                .mining_grant(producer)?
                .ok_or(Error::InvalidValue("parent mining grant"))?;
            let mut current = self
                .ledger
                .mining_grant(producer)?
                .ok_or(Error::InvalidValue("post-Tx mining grant"))?;
            let parent_epoch = parent
                .account(producer)?
                .ok_or(Error::InvalidValue("parent mining owner"))?
                .auth_epoch;
            let owner_epoch = self
                .ledger
                .account(producer)?
                .ok_or(Error::InvalidValue("post-Tx mining owner"))?
                .auth_epoch;
            let (remaining, event) = lock_score(
                self.terms.mining,
                self.height,
                Some(GrantSnapshot {
                    grant: initial.view(producer),
                    owner_epoch: parent_epoch,
                }),
                Some(GrantSnapshot {
                    grant: current.view(producer),
                    owner_epoch,
                }),
                GrantAuthorization {
                    producer,
                    grant_id,
                    verified_key: &initial.key,
                },
                ScoreMode::Backed { amount: bond },
            )
            .map_err(|_| Error::InvalidValue("mining score lock"))?;
            (current.free, current.locked) = (remaining.free, remaining.locked);
            self.ledger.lock_mining_grant(current, event)?;
            self.wallet_events.push(WalletEvent::native(
                WalletKind::GrantLock,
                Some(event.grant_id),
                event.owner,
                event.amount,
                Some(event.due),
            ));
        }
        let unlock = rewards::credit_unlock_height(self.height, self.terms.commitment.maturity)?;
        let mut lots = Vec::new();
        for (position, (award, &amount)) in input.accepted.iter().zip(&payouts).enumerate() {
            if let Some(id) = award.bounty
                && !self.ledger.bounty(id)?.is_some_and(|entry| {
                    entry.tags.as_slice().iter().any(|tag| {
                        tag.height == self.height
                            && tag.position == position as u64
                            && tag.commit == award.commit
                            && tag.author == award.author
                    })
                })
            {
                return Err(Error::InvalidValue("accepted bounty missing tag").into());
            }
            let fact = AcceptedCommit {
                height: self.height,
                accepted_position: u64::try_from(position)
                    .map_err(|_| rewards::Error::Arithmetic)?,
                author: award.author,
                gain: award.gain,
                bounty: award.bounty,
            };
            if repair {
                self.ledger.insert_repair_acceptance(
                    self.clearing
                        .ok_or(Error::InvalidValue("missing repair clearing"))?,
                    fact,
                )?;
            } else {
                self.ledger.insert(
                    LedgerKey::AcceptedCommit(award.commit),
                    LedgerLeaf::AcceptedCommit(fact),
                )?;
            }
            if safety.is_some() {
                // Each award is its own lot, never coalesced; a zero share
                // keeps fact 22 without a lot.
                lots.push((award.commit, award.author, amount));
            } else if amount > 0 {
                self.ledger.schedule_credit(unlock, award.author, amount)?;
                self.wallet_events.push(WalletEvent::native(
                    WalletKind::Author,
                    Some(award.commit),
                    award.author,
                    amount,
                    Some(unlock),
                ));
            }
        }
        self.ledger.insert(
            LedgerKey::BlockFact {
                height: self.height,
            },
            LedgerLeaf::BlockFact(BlockFact {
                gain: input.gain,
                model: input.model,
            }),
        )?;
        self.ledger
            .schedule_credit(unlock, input.producer, awards.producer)?;
        if safety.is_some() {
            self.settle_safety(&lots, fund)?;
        }
        // The producer cut is R div 8, never R minus the net author pool.
        for (kind, amount) in [
            (WalletKind::BlockPay, awards.mint - self.subsidy),
            (
                WalletKind::ProducerCut,
                self.subsidy / u128::from(rewards::PRODUCER_DIVISOR),
            ),
            (WalletKind::Tips, self.tips),
        ] {
            if amount > 0 {
                self.wallet_events.push(WalletEvent::native(
                    kind,
                    None,
                    input.producer,
                    amount,
                    Some(unlock),
                ));
            }
        }
        let receipt_bytes = self.receipt_leaves();
        for effect in self.proposal_closing {
            match effect {
                ProposalClose::Schedule { id, refund } => {
                    let when = self
                        .height
                        .checked_add(1)
                        .ok_or(rewards::Error::Arithmetic)?;
                    self.ledger.schedule_proposal(id, when, refund)?;
                }
                ProposalClose::Release(id) => {
                    let event = self.ledger.release_proposal(id)?;
                    self.wallet_events
                        .extend((event.amount != 0).then_some(event));
                }
            }
        }
        let state = SettlementState {
            ledger: self.ledger.root(),
            minimum: input.minimum,
            supply: rewards::closing_supply(self.parent.state.supply, self.burned, awards.mint)?,
            epoch_supply: self.epoch_supply,
            tail: self.tail,
            base_rate: self
                .terms
                .fees
                .next_base_rate(self.parent.state.base_rate, self.billed_work)?,
            upgrade: input.upgrade,
        };
        let mut settled =
            SettledLedger::from_state(self.height, self.improvements, state, self.ledger)?;
        settled.finding_target = self.finding_target;
        Ok(ClosedHeight {
            settled,
            receipt_bytes,
            subsidy: self.subsidy,
            awards,
            fund,
            payouts,
            tips: self.tips,
            burned: self.burned,
            billed_work: self.billed_work,
            receipts: self.receipts,
            safety_outcomes: self.safety_outcomes,
            bond,
            mining_effects: self.mining_effects,
            wallet_events: self.wallet_events,
        })
    }
}
/// Verify a settled BalanceProof with the actual State and typed leaf codecs.
/// Derive the requested hash even for an absence proof.
pub fn verify_balance_proof(
    encoded: &[u8],
    header: &AuthenticatedHeader,
    requested: &LedgerKey,
) -> Result<Option<LedgerLeaf>, Error> {
    if encoded.starts_with(&2u16.to_le_bytes()) {
        let mut reader = nacre_codec::Reader::new(&encoded[2..]);
        let id = Hash::decode(&mut reader)?;
        let state = SettlementState::decode(&mut reader)?;
        if *header != AuthenticatedHeader::from_checked_block(id, state.hash()) {
            return Err(Error::InvalidValue(
                "balance proof block or State commitment",
            ));
        }
        let proof = nacre_state::LedgerProof::decode_exact(reader.remaining_bytes())?;
        return proof.verify(&state.ledger, &requested.state_key(), |key, reader| {
            LedgerLeaf::decode_proven(requested, key, reader)
        });
    }
    // Existing v1 checkpoints use the original 147-byte State decoder.
    nacre_state::verify_balance_proof(
        encoded,
        header,
        &requested.state_key(),
        |reader| nacre_rules::State::decode(reader).map(|_| ()),
        |key, reader| LedgerLeaf::decode_proven(requested, key, reader),
    )
}

#[cfg(test)]
#[path = "../tests/journal/node_funding.rs"]
mod node_funding;
#[cfg(test)]
mod tests;
