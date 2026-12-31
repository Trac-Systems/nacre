//! Reopen checked safety transactions and their authenticated origin pair.

use nacre_codec::BoundedBytes;
use nacre_ledger::{
    AuthorityPolicy, Outcome, SignedTx,
    evidence::{
        CheckedPair, Fetch, Landing, ProbedTest, SafetyAction, SafetyOutcome, SafetyProof,
        SafetyReceipt, Target,
    },
};

use super::*;
use crate::node::safety::{self, CheckedAncestry, OriginHeader, OriginKind, ProbeContext};

pub struct CheckedSafetyTransaction {
    pub at: At,
    pub sender: Hash,
    pub receipt: SafetyReceipt,
    pub action: SafetyAction,
}

/// A positive 59 and the exact Test reconstructed under its interpreters.
pub struct CheckedSafetyFiling {
    pub at: At,
    pub reporter: Hash,
    pub receipt: SafetyReceipt,
    pub proof: SafetyProof,
    pub pair: CheckedPair,
    pub test: ProbedTest,
}

struct Ancestry<'a, 'pin, D>(&'a ReadPin<'pin, D>);

impl<D> CheckedAncestry for Ancestry<'_, '_, D> {
    fn net(&self) -> (u32, u32) {
        let at = self.0.at();
        (at.network, at.fork)
    }

    fn genesis(&self) -> Hash {
        self.0.order.genesis_id()
    }

    fn header(&self, height: u64) -> Fetch<OriginHeader> {
        let read = || -> Result<OriginHeader> {
            let entry = self.0.entry_at(height)?;
            let block = entry.block.as_ref().ok_or(Failure::NotFound)?;
            let parent = self.0.ancestor_release(height - 1)?;
            let header = block.header();
            let (kind, draw, accepted, vocabulary) = match &entry.state.landing {
                _ if block.scheduled_transition() => {
                    (OriginKind::Migration, [0; 32], Vec::new(), 0)
                }
                Some(landing) => (
                    OriginKind::Edited {
                        repair: landing.repair,
                    },
                    landing.draw,
                    landing.accepted.to_vec(),
                    landing.vocabulary,
                ),
                None => (OriginKind::Idle, [0; 32], Vec::new(), 0),
            };
            Ok(OriginHeader {
                net: (header.network, header.fork),
                height,
                id: block.id(),
                rules: header.rules,
                draw,
                item_root: header.item_root,
                item_count: header.item_count,
                kind,
                parent_model: parent.point.model,
                accepted,
                vocabulary,
            })
        };
        match read() {
            Ok(header) => Fetch::Ready(header),
            Err(Failure::NotFound) => Fetch::Miss("safety origin is outside history"),
            Err(Failure::Pending | Failure::MissingData) => Fetch::Pending,
            Err(_) => Fetch::Retry,
        }
    }

    fn accepted(&self, commit: &Hash) -> Fetch<Option<nacre_ledger::AcceptedCommit>> {
        match self.0.ledger().ledger().accepted_commit(*commit) {
            Ok(fact) => Fetch::Ready(fact),
            Err(_) => Fetch::Retry,
        }
    }
}

impl<D> ReadPin<'_, D> {
    /// Authenticate a supplied original row and path against the pinned
    /// accepted sequence and the origin header.
    pub fn checked_safety_pair(&self, target: &Target, landing: &Landing) -> Result<CheckedPair> {
        match safety::pair(&Ancestry(self), target, landing) {
            Fetch::Ready(pair) => Ok(pair),
            Fetch::Pending => Err(Failure::MissingData),
            Fetch::Retry => Err(Failure::Unverified),
            Fetch::Miss(reason) => Err(Failure::Invalid(reason)),
        }
    }

    /// Obtain the checked raw first loss row and path of an accepted edit.
    pub fn safety_landing(&self, target: &Target) -> Result<(Landing, CheckedPair)> {
        let entry = self.entry_at(target.height)?;
        require(
            At::from(entry.state.release).block_id == target.block,
            "safety origin branch",
        )?;
        let origin = ReadPin {
            entry,
            manifest_bytes: None,
            ..*self
        };
        let comparison = target.position.checked_add(1).ok_or(Failure::Unverified)?;
        let raw = origin.exam_item_proof(comparison, 0).map_err(|error| {
            if matches!(error, Failure::NotFound) {
                Failure::MissingData
            } else {
                error
            }
        })?;
        let mut reader = Reader::new(&raw);
        let version = u16::decode(&mut reader)?;
        let block = Hash::decode(&mut reader)?;
        require(
            version == item_proof_version(origin.block_version()) && block == target.block,
            "safety origin proof framing",
        )?;
        let row = BoundedBytes::new(reader.take(safety::LOSS_ROW_BYTES)?.to_vec())?;
        let path = ListProof::decode(&mut reader)?;
        require(
            reader.remaining() == 0,
            "safety origin proof trailing bytes",
        )?;
        let landing = Landing { row, path };
        let pair = self.checked_safety_pair(target, &landing)?;
        Ok((landing, pair))
    }

    /// Bind one retained 58 or 59 to its exact signed ID, selected branch,
    /// sender and Receipt 2. A reverted or exhausted action is still visible.
    pub fn checked_safety_transaction(
        &self,
        id: Hash,
        remaining: &mut u64,
    ) -> Result<CheckedSafetyTransaction> {
        let mut matches = self
            .history_matches(id)
            .iter()
            .filter(|row| row.kind == HistoryKind::Tx);
        let location = matches.next().ok_or(Failure::NotFound)?;
        require(
            matches.next().is_none(),
            "multiple locations for safety transaction",
        )?;
        let row = self.history_transaction(location.height, location.index)?;
        *remaining = remaining
            .checked_sub(row.signed_len() as u64)
            .ok_or(Failure::RateLimited)?;
        let raw = row.signed()?;
        let policy = AuthorityPolicy::from_table(self.transaction_parameters_at(location.height)?)?;
        let mut reader = Reader::new(&raw);
        let tx = SignedTx::read(&mut reader, policy)?;
        let receipt = SafetyReceipt::decode_exact(row.receipt_bytes)?;
        require(
            reader.remaining() == 0
                && tx.identity() == (id, row.sender)
                && tx.framed_domain()? == (row.at.network, row.at.fork)
                && receipt.tx_id == id
                && receipt.outcome == row.receipt.outcome
                && receipt.units == row.receipt.units
                && receipt.fee_burned == row.receipt.fee_burned
                && receipt.tip == row.receipt.tip,
            "safety transaction history",
        )?;
        let action = tx.safety_action().cloned().ok_or(Failure::Unverified)?;
        Ok(CheckedSafetyTransaction {
            at: row.at,
            sender: row.sender,
            receipt,
            action,
        })
    }

    /// Match a permanent association to a successful 59 by Tx ID. Reopen
    /// its 58 and the actual origin row, then reconstruct the canonical Test.
    pub fn checked_safety_filing(
        &self,
        id: Hash,
        remaining: &mut u64,
    ) -> Result<CheckedSafetyFiling> {
        let missing = |error| {
            if matches!(error, Failure::NotFound) {
                Failure::MissingData
            } else {
                error
            }
        };
        let filed = self
            .checked_safety_transaction(id, remaining)
            .map_err(missing)?;
        let SafetyAction::Open(open) = filed.action else {
            return Err(Failure::Unverified);
        };
        require(
            filed.receipt.outcome == Outcome::Success
                && matches!(
                    filed.receipt.safety,
                    Some(SafetyOutcome::FirstWin | SafetyOutcome::Additional)
                ),
            "successful safety finding",
        )?;
        let held = self
            .checked_safety_transaction(open.reservation, remaining)
            .map_err(missing)?;
        let SafetyAction::Commit(commit) = held.action else {
            return Err(Failure::Unverified);
        };
        require(
            held.receipt.outcome == Outcome::Success
                && held.receipt.safety.is_none()
                && held.sender == filed.sender
                && held.at.height <= filed.at.height
                && commit.target == open.proof.probe.target
                && commit.hidden == open.proof.seal(filed.sender, open.salt),
            "safety reservation and filing",
        )?;
        let (origin, pair) = self.safety_landing(&commit.target)?;
        require(commit.landing()? == origin, "safety origin row and path")?;
        let test = self.safety_test(&open.proof)?;
        Ok(CheckedSafetyFiling {
            at: filed.at,
            reporter: filed.sender,
            receipt: filed.receipt,
            proof: open.proof,
            pair,
            test,
        })
    }

    /// Canonical Test bytes and ID from the exact original profile.
    pub fn safety_test(&self, proof: &SafetyProof) -> Result<ProbedTest> {
        let target = &proof.probe.target;
        let origin = self.exam_manifest(target.before)?;
        let tokenizer = self.tokenizer.ok_or(Failure::MissingData)?;
        proof
            .check_content(u32::try_from(origin.config().v).map_err(|_| Failure::Unverified)?)
            .map_err(|_| Failure::Unverified)?;
        let generator = nacre_exam::safety::Generator::new(tokenizer)?;
        let context = ProbeContext {
            generator: &generator,
            tokenizer,
            tokenizer_id: nacre_rules::TokenizerBundle::pinned()?.hash(),
            scorer_id: nacre_rules::genesis_scorer(origin.config().profile)?.hash(),
        };
        Ok(safety::probe(&context, proof)
            .map_err(Failure::Invalid)?
            .test)
    }
}
