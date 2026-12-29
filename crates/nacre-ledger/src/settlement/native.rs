//! Meter the three sole native actions on private copies. A pending
//! dependency propagates without completing the outstanding inclusion.
use nacre_codec::{Decode, Error, Hash, HashContext, ListProof, Reader, h};
use nacre_rules::grants::{
    FilingContext, FilingTarget, GrantAuthorization, GrantParameters, GrantSnapshot, ItemVerdict,
    STORED_ROWS, prepare_filing,
};

use super::{
    HeightJournal, Outcome, PostVerdict, SettlementError, SettlementParameters, WalletEvent,
    WalletKind, WorkReservation,
};
use crate::{
    CompactFiling, ExamChecks, Ledger, LedgerKey, SCORE_CLAIM, ScoreAttestation, auth::NativeAction,
};

/// Checked 06 inputs for a mined sibling. Verify its score authority against
/// P (pass P as both snapshots to verify_score). Do not execute its Tx list.
/// The resolver supplies the tip fields of the authenticated body in order.
pub struct MinedSibling {
    pub score: ScoreAttestation,
    pub nonce: u128,
    pub tips: Vec<u128>,
    /// The sibling carries improvement issuance. A measured migration and
    /// a standalone repair do not.
    pub improvement: bool,
    /// The named comparison is the measured migration, numbered 0. A
    /// standalone repair has the single regular comparison 1.
    pub migration: bool,
    pub draw: Hash,
    pub before: Hash,
    pub after: Hash,
}

/// Maximum fee units for each completed verdict and the corresponding settlement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilingTerms {
    pub equal_units: u64,
    pub mismatch_units: u64,
    pub deposit: u128,
    pub reporter_credit: u128,
    pub reporter_unlock: Option<u64>,
    pub principal_burn: u128,
    pub grant: Hash,
}

pub(super) struct FilingPreflight {
    pub terms: FilingTerms,
    mismatch: Ledger,
}

/// The chain authenticates the puzzle, body, origin rules, trial and exact
/// comparison endpoints. None means invalid evidence. An error is a missing
/// dependency or block-level failure. Charge and run one pair only after
/// both verdicts fit, including the independent 03/06 budget preflight.
pub trait DisputeChecks {
    fn resolve(&mut self, evidence: &[u8]) -> Result<Option<MinedSibling>, Error>;

    /// Resolve the possible form and row count from the common history before
    /// fetching. Authenticate the actual row against the result and path and
    /// retain its checked context for `mismatch`. The filing contains no row.
    fn resolve_compact(
        &mut self,
        _filing: CompactFiling<'_>,
        _path: &ListProof,
    ) -> Result<Option<MinedSibling>, SettlementError> {
        Err(SettlementError::UnsupportedValidSemantics { tag: 55 })
    }

    fn target_terms(&self) -> Option<SettlementParameters> {
        None
    }
    fn mismatch(&mut self, target: &MinedSibling, evidence: &[u8]) -> Result<bool, Error>;
}

enum FilingEvidence<'a> {
    Prepared {
        block: Hash,
        item: &'a [u8],
        comparison: u64,
        path: ListProof,
    },
    Active {
        filing: CompactFiling<'a>,
        path: ListProof,
    },
}

impl<'a> FilingEvidence<'a> {
    fn read(proof: &'a [u8], active: bool) -> Result<Self, Error> {
        if active {
            let filing = CompactFiling::decode_exact(proof)?;
            let path = ListProof::decode_exact(filing.path)?;
            return Ok(Self::Active { filing, path });
        }
        let mut reader = Reader::new(proof);
        let (block, comparison, position, item, path) =
            crate::auth::read_item_dispute(&mut reader)?;
        let index = comparison
            .saturating_sub(1)
            .checked_mul(STORED_ROWS)
            .and_then(|i| i.checked_add(u64::from(position)));
        if reader.remaining() != 0
            || u64::from(position) >= STORED_ROWS
            || index != Some(path.index())
            || !path.count().is_multiple_of(STORED_ROWS)
            || (comparison == 0 && path.count() != STORED_ROWS)
        {
            return Err(Error::InvalidValue("filing row coordinates"));
        }
        Ok(Self::Prepared {
            block,
            item,
            comparison,
            path,
        })
    }

    fn block(&self) -> Hash {
        match self {
            Self::Prepared { block, .. } => *block,
            Self::Active { filing, .. } => filing.block,
        }
    }

    /// `width` is R of a single comparison under the target's origin
    /// terms: the founding Pool policy's rows for the founding profile
    /// (1552 under policy 2, 1008 under policy 3), 1544 for a historical
    /// migration. A measured migration and a standalone repair each have
    /// exactly one comparison; only an improvement may have several.
    fn matches_target(&self, target: &MinedSibling, width: u64) -> bool {
        if target.migration && target.improvement {
            return false;
        }
        let (id, path) = match self {
            Self::Prepared {
                item,
                comparison,
                path,
                ..
            } => {
                if (*comparison == 0) != target.migration {
                    return false;
                }
                let id = h(
                    HashContext::ExamResult,
                    &[
                        &[2, 0],
                        target.draw.as_slice(),
                        &target.before,
                        &target.after,
                        item,
                    ]
                    .concat(),
                );
                (id, path)
            }
            Self::Active { filing, path } => (filing.result, path),
        };
        let header = target.score.template();
        let rows = target.score.rows_per_comparison();
        // A founding comparison has exactly the founding width, which is
        // narrower than the 1544 stored rows under policy 3.
        (rows >= STORED_ROWS || rows == width)
            && header.item_count.is_multiple_of(rows)
            && (target.improvement || (rows == width && header.item_count == rows))
            && path.verify(
                &id,
                &header.item_root,
                path.index(),
                header.item_count,
                u64::MAX,
            )
    }
}

pub(super) fn account_cost(ledger: &Ledger, id: Hash) -> Result<u64, Error> {
    let account = ledger
        .get(&LedgerKey::Account(id))?
        .ok_or(Error::InvalidValue("missing dispatch account"))?;
    Ok(64 * account.write_len() as u64)
}

// A positive credit and its due event always have these sizes, including
// when coalesced with an existing pair.
pub(super) const CREDIT_COST: u64 = 64 * (32 + 18 + 32 + 51);

impl HeightJournal<'_> {
    fn native(&self) -> Result<(&WorkReservation, &NativeAction, u64), SettlementError> {
        let r = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing native inclusion"))?;
        let action = r
            .authority
            .native
            .as_ref()
            .ok_or(Error::InvalidValue("expected native action"))?;
        Ok((r, action, r.authority.intrinsic + 1000))
    }

    pub(super) fn exhausted(&mut self, limit: u64) -> Result<(), SettlementError> {
        self.complete(limit, Outcome::Exhausted(0), self.ledger.clone(), 0)
    }

    pub(super) fn reverted(&mut self, work: u64) -> Result<(), SettlementError> {
        self.complete(work, Outcome::Reverted(0), self.ledger.clone(), 0)
    }

    pub fn execute_seal(&mut self) -> Result<(), SettlementError> {
        let (r, NativeAction::Seal(seal), dispatch) = self.native()? else {
            return Err(Error::InvalidValue("expected ExamSeal").into());
        };
        if dispatch > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        let sender = r.authority.sender();
        let mut scratch = self.ledger.clone();
        if scratch.spendable(sender)? < seal.deposit
            || !scratch
                .seals
                .insert(r.transaction, sender, *seal, &self.terms, self.height)?
        {
            return self.reverted(dispatch);
        }
        let work = dispatch + account_cost(&scratch, sender)?;
        if work > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        scratch.debit(sender, seal.deposit)?;
        let event = WalletEvent::native(
            WalletKind::PendingSeal,
            Some(r.transaction),
            sender,
            seal.deposit,
            None,
        );
        self.complete(work, Outcome::Success, scratch, 0)?;
        self.wallet_events.push(event);
        Ok(())
    }

    pub fn execute_open(&mut self, checks: &impl ExamChecks) -> Result<(), SettlementError> {
        let (r, NativeAction::Open(open), dispatch) = self.native()? else {
            return Err(Error::InvalidValue("expected ExamOpen").into());
        };
        if dispatch > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        let Some((attempt, _)) = self.ledger.seal(&open.seal).and_then(|seal| seal.assigned) else {
            return self.reverted(dispatch);
        };
        let Some(offset) = self.height.checked_sub(attempt.start) else {
            return self.reverted(dispatch);
        };
        if !(self.terms.register_blocks..self.terms.register_blocks + crate::EXAM_DELAY as u64)
            .contains(&offset)
        {
            return self.reverted(dispatch);
        }
        let Some(seal) = self
            .ledger
            .seals
            .opening(open, r.authority.sender(), attempt, checks)?
        else {
            return self.reverted(dispatch);
        };
        if dispatch + CREDIT_COST > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        let agreed = open.agrees(&seal, checks)?;
        let mut scratch = self.ledger.clone();
        scratch.seals.consume(open, r.transaction, agreed);
        let (work, verdict, burn, returned) = if agreed {
            let (_, end) = seal
                .assigned
                .ok_or(Error::InvalidValue("unassigned opening"))?;
            let unlock = nacre_rewards::credit_unlock_height(end, seal.maturity)?;
            scratch.schedule_credit(unlock, seal.sender, seal.terms.deposit)?;
            let event = WalletEvent::native(
                WalletKind::ExamReturn,
                Some(open.seal),
                seal.sender,
                seal.terms.deposit,
                Some(unlock),
            );
            (
                dispatch + CREDIT_COST,
                PostVerdict::Agreement,
                0,
                Some(event),
            )
        } else {
            (dispatch, PostVerdict::Mismatch, seal.terms.deposit, None)
        };
        self.complete(work, Outcome::Opened(verdict), scratch, burn)?;
        self.wallet_events.extend(returned);
        Ok(())
    }

    /// Check the ledger-owned parts of 08 §6.5 against the common parent,
    /// including the actual signed template, exact liability and item path.
    fn sibling_valid(
        &self,
        target: &MinedSibling,
        evidence: &FilingEvidence<'_>,
        terms: SettlementParameters,
    ) -> bool {
        let header = target.score.template();
        let parent = self.parent.ledger.root();
        let width = terms.founding_rows().unwrap_or(STORED_ROWS);
        evidence.block() == target.score.block_id(target.nonce)
            && header.height == self.height
            && header.parent == self.block.parent
            && header.genesis == self.block.genesis
            && header.network == self.block.net.network_id()
            && header.fork == self.block.net.fork_id()
            && target.score.common_root == parent
            && target.score.post_root == parent
            && header.bond > 0
            && target.tips.len() == header.tx_count as usize
            && u64::from(header.tx_count) <= terms.block_tx
            && evidence.matches_target(target, width)
    }

    pub(super) fn filing_preflight(
        &self,
        ledger: &Ledger,
        sender: Hash,
        dispatch: u64,
        target: &MinedSibling,
        proof: &[u8],
        terms: SettlementParameters,
    ) -> Result<Option<FilingPreflight>, SettlementError> {
        let Ok(evidence) = FilingEvidence::read(proof, self.terms.is_active()) else {
            return Ok(None);
        };
        let header = target.score.template();
        if header.version != terms.block_version()
            || header.parameters != terms.hash()
            || target.score.policy != terms.authority_policy()
            || !self.sibling_valid(target, &evidence, terms)
        {
            return Ok(None);
        }
        let producer = header.producer;
        let parent = &self.parent.ledger;
        let Some(initial) = parent.mining_grant(producer)? else {
            return Ok(None);
        };
        let Some(mut restored) = ledger.mining_grant(producer)? else {
            return Ok(None);
        };
        let (Some(parent_owner), Some(current_owner), Some(grant_id)) = (
            parent.account(producer)?,
            ledger.account(producer)?,
            target.score.grant,
        ) else {
            return Ok(None);
        };
        let Some(tips) = target
            .tips
            .iter()
            .try_fold(0u128, |sum, tip| sum.checked_add(*tip))
        else {
            return Ok(None);
        };
        let (_, reward, _, _) = self.parent.issuance(target.improvement)?;
        let context = FilingContext {
            height: self.height,
            parent: self.block.parent,
            net: (self.block.net.network_id(), self.block.net.fork_id()),
        };
        let mining = GrantParameters {
            maturity: self.terms.mining.maturity,
            score_deposit: self.terms.score_deposit,
            ..terms.mining
        };
        let Ok(prepared) = prepare_filing(
            mining,
            context,
            FilingTarget {
                context,
                bond: header.bond,
                reward,
                tips,
                authorization: GrantAuthorization {
                    producer,
                    grant_id,
                    verified_key: &initial.key,
                },
            },
            Some(GrantSnapshot {
                grant: initial.view(producer),
                owner_epoch: parent_owner.auth_epoch,
            }),
            Some(GrantSnapshot {
                grant: restored.view(producer),
                owner_epoch: current_owner.auth_epoch,
            }),
            ledger.spendable(sender)?,
        ) else {
            return Ok(None);
        };
        let mut unequal = ledger.clone();
        unequal.debit(sender, self.terms.score_deposit)?;
        let correct = dispatch + account_cost(&unequal, sender)?;
        let grant = ledger
            .get(&LedgerKey::MiningGrant(producer))?
            .ok_or(Error::InvalidValue("mining grant write"))?;
        let posting = prepared.settle(ItemVerdict::Mismatch);
        let mismatch = dispatch
            + 64 * grant.write_len() as u64
            + if posting.reporter_credit == 0 {
                0
            } else {
                CREDIT_COST
            };
        let terms = FilingTerms {
            equal_units: correct,
            mismatch_units: mismatch,
            deposit: self.terms.score_deposit,
            reporter_credit: posting.reporter_credit,
            reporter_unlock: posting.reporter_unlock,
            principal_burn: posting.principal_burn,
            grant: grant_id,
        };
        // The refund nets against escrow. Prepare the two possible sets of
        // writes before running the disputed jobs.
        unequal.credit(sender, posting.deposit_return)?;
        restored.free = posting.grant.free;
        unequal.write_mining_grant(producer, restored)?;
        if let Some(unlock) = terms.reporter_unlock {
            unequal.schedule_credit(unlock, sender, terms.reporter_credit)?;
        }
        Ok(Some(FilingPreflight {
            terms,
            mismatch: unequal,
        }))
    }

    /// First-position filing. The reporter always supplies the deposit,
    /// even with a separate fee payer. The mismatch refund nets to zero.
    pub fn execute_filing(
        &mut self,
        checks: &mut impl DisputeChecks,
        parameters: &SettlementParameters,
    ) -> Result<(), SettlementError> {
        let (r, NativeAction::Dispute(proof), dispatch) = self.native()? else {
            return Err(Error::InvalidValue("expected ScoreDispute").into());
        };
        if dispatch > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        let sender = r.authority.sender();
        let deposit = self.terms.score_deposit;
        if !self.terms.is_active() && self.ledger.spendable(sender)? < deposit {
            return self.reverted(dispatch);
        }
        let Ok(evidence) = FilingEvidence::read(proof, self.terms.is_active()) else {
            return self.reverted(dispatch);
        };
        let target = match evidence {
            FilingEvidence::Prepared { .. } => checks.resolve(proof)?,
            FilingEvidence::Active { filing, path } => checks.resolve_compact(filing, &path)?,
        };
        let Some(target) = target else {
            return self.reverted(dispatch);
        };
        let terms = checks.target_terms().unwrap_or(*parameters);
        let Some(FilingPreflight {
            terms: filing,
            mismatch,
        }) = self.filing_preflight(&self.ledger, sender, dispatch, &target, proof, terms)?
        else {
            return self.reverted(dispatch);
        };
        if filing.equal_units.max(filing.mismatch_units) > r.unit_limit {
            return self.exhausted(r.unit_limit);
        }
        // A founding-profile session filing posts the escrowed ScoreDeposit
        // as a gross debit on its own ring on either verdict. A shortfall is
        // a funding precondition: status 1 before any scoring.
        let mut mismatch = mismatch;
        let policy = self.terms.authority_policy();
        let session_deposit = [([0; 32], filing.deposit)];
        if r.authority.session_id().is_some()
            && r.authority
                .charge_action(&mut mismatch, policy, SCORE_CLAIM, &[], &session_deposit)
                .is_err()
        {
            return self.reverted(dispatch);
        }
        let unequal = checks.mismatch(&target, proof)?;
        let header = target.score.template();
        let producer = header.producer;
        let grant_id = filing.grant;
        let (work, unlock, reward, burn, effects) = if unequal {
            (
                filing.mismatch_units,
                filing.reporter_unlock,
                filing.reporter_credit,
                filing.principal_burn,
                mismatch,
            )
        } else {
            drop(mismatch);
            let mut equal = self.ledger.clone();
            equal.debit(sender, filing.deposit)?;
            if r.authority.session_id().is_some() {
                r.authority.charge_action(
                    &mut equal,
                    policy,
                    SCORE_CLAIM,
                    &[],
                    &session_deposit,
                )?;
            }
            (filing.equal_units, None, 0, filing.deposit, equal)
        };
        let reporter = (reward > 0).then(|| {
            WalletEvent::native(
                WalletKind::Reporter,
                Some(r.transaction),
                sender,
                reward,
                unlock,
            )
        });
        self.complete(work, Outcome::Success, effects, burn)?;
        if unequal {
            self.wallet_events.extend(reporter);
            self.wallet_events.push(WalletEvent::native(
                WalletKind::GrantLoss,
                Some(grant_id),
                producer,
                header.bond,
                None,
            ));
            self.mining_effects.push(super::MiningEffect::Collected {
                payout: producer,
                grant: grant_id,
                amount: header.bond,
            });
        }
        self.filed_against = Some(target.score.block_id(target.nonce));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
