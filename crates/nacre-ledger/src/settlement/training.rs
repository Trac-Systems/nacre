use std::{cell::RefCell, collections::BTreeMap};

use nacre_rules::admission::{
    AdmissionError, EnrollmentContext, LiveRegistrations, Pledge, PledgeLedger, PledgedCandidate,
    RegistrationCandidate, RegistrationLedger, RegistrationParameters, RegistrationStart,
    enroll_block_for, enroll_pledged_block,
};

use super::*;
use crate::{AuthorityContent, VerifiedCommitment};

#[derive(Clone)]
struct Budget<'a> {
    ledger: Ledger,
    height: u64,
    verified: &'a RefCell<BTreeMap<Hash, VerifiedCommitment>>,
    starts: &'a BTreeMap<u64, RegistrationStart>,
}

impl RegistrationLedger for Budget<'_> {
    fn try_burn(
        &mut self,
        candidate: &RegistrationCandidate<'_>,
        fee: u128,
    ) -> Result<bool, AdmissionError> {
        let id = nacre_codec::h(nacre_codec::HashContext::Commit, candidate.signed);
        let verified = self.verified.borrow();
        let commit = verified.get(&id).ok_or(AdmissionError::Ineligible)?;
        if commit.fee() != fee {
            return Err(AdmissionError::Ineligible);
        }
        let Some(terms) = self.ledger.safety_terms().copied() else {
            return commit
                .charge_at(&mut self.ledger, self.height)
                .map_err(|_| AdmissionError::Arithmetic);
        };
        // The founding profile also holds the author pledge from spendable
        // principal, never from mint, immature awards, grants or escrow. A
        // miss skips atomically; only the fee is burned.
        let own_fee = if commit.payer() == commit.author() {
            fee
        } else {
            0
        };
        let required = terms
            .author_pledge
            .checked_add(own_fee)
            .ok_or(AdmissionError::Arithmetic)?;
        let spendable = self
            .ledger
            .spendable(commit.author())
            .map_err(|_| AdmissionError::Arithmetic)?;
        let landing = self
            .starts
            .get(&candidate.core.context.start)
            .ok_or(AdmissionError::Ineligible)?
            .heights
            .landing;
        if spendable < required {
            return Ok(false);
        }
        let mut ledger = self.ledger.clone();
        if !commit
            .charge_at(&mut ledger, self.height)
            .map_err(|_| AdmissionError::Arithmetic)?
            || ledger
                .enroll_pledge(commit.id(), commit.author(), landing, terms.author_pledge)
                .is_err()
        {
            return Ok(false);
        }
        self.ledger = ledger;
        Ok(true)
    }
}

impl PledgeLedger for Budget<'_> {
    /// A pledged Commitment 8 under the safety profile: the verified
    /// record's signed deposit must be the pledge. The fee burns and the
    /// principal moves from the author's spendable balance to space 29 with
    /// its return event at b + 1, atomically; a miss leaves the view intact.
    fn try_pledge(
        &mut self,
        candidate: &PledgedCandidate<'_>,
        fee: u128,
        pledge: &Pledge,
    ) -> Result<bool, AdmissionError> {
        let id = nacre_codec::h(nacre_codec::HashContext::Commit, candidate.signed);
        let verified = self.verified.borrow();
        let commit = verified.get(&id).ok_or(AdmissionError::Ineligible)?;
        if commit.fee() != fee
            || commit.deposit() != Some(pledge.principal)
            || commit.author() != pledge.author
            || pledge.commit != id
            || pledge.landed
        {
            return Err(AdmissionError::Ineligible);
        }
        let mut ledger = self.ledger.clone();
        if !commit
            .charge_fee_at(&mut ledger, self.height)
            .map_err(|_| AdmissionError::Arithmetic)?
            || ledger
                .enroll_pledge(id, pledge.author, pledge.b, pledge.principal)
                .is_err()
        {
            return Ok(false);
        }
        self.ledger = ledger;
        Ok(true)
    }
}

impl HeightJournal<'_> {
    /// Enroll Commitment 8 registrations under the safety profile. Each
    /// success holds the signed deposit as the author pledge (space 29,
    /// event 6 at b + 1) and burns only the fee.
    pub fn enroll_pledged_training(
        &mut self,
        parameters: RegistrationParameters,
        context: EnrollmentContext<'_>,
        body: &[PledgedCandidate<'_>],
        parent: &LiveRegistrations,
        mut preflight: impl FnMut(
            &PledgedCandidate<'_>,
            &RegistrationStart,
        ) -> Result<Option<VerifiedCommitment>, AdmissionError>,
    ) -> Result<(LiveRegistrations, BTreeMap<Hash, VerifiedCommitment>), AdmissionError> {
        let Some(terms) = self.terms.safety().copied() else {
            return Err(AdmissionError::Ineligible);
        };
        if context.height != self.height
            || !self.terms.authority_policy().safety
            || self.reservation.is_some()
            || !self.receipts.is_empty()
            || !self.opened.is_empty()
        {
            return Err(AdmissionError::Ineligible);
        }
        let verified = RefCell::new(BTreeMap::new());
        let budget = Budget {
            ledger: self.ledger.clone(),
            height: self.height,
            verified: &verified,
            starts: context.starts,
        };
        let result = enroll_pledged_block(
            parameters,
            terms.author_pledge,
            context,
            body,
            parent,
            &budget,
            |candidate, start| {
                let Some(commit) = preflight(candidate, start)? else {
                    return Ok(false);
                };
                if commit.id() != nacre_codec::h(nacre_codec::HashContext::Commit, candidate.signed)
                    || commit.fee() != candidate.core.fee
                    || commit.deposit() != Some(candidate.core.deposit)
                {
                    return Err(AdmissionError::Ineligible);
                }
                verified.borrow_mut().insert(commit.id(), commit);
                Ok(true)
            },
        )?;
        self.burned = self
            .total_burn(result.burned)
            .map_err(|_| AdmissionError::Arithmetic)?;
        self.ledger = result.ledger.ledger;
        self.wallet_events
            .extend(result.registered.iter().map(|(registration, pledge)| {
                WalletEvent::native(
                    WalletKind::Pledge,
                    Some(registration.id),
                    registration.author,
                    pledge.principal,
                    None,
                )
            }));
        let mut verified = verified.borrow_mut();
        let enrolled = result
            .registered
            .iter()
            .map(|(r, _)| (r.id, verified.remove(&r.id).expect("enrolled proof")))
            .collect();
        Ok((result.live, enrolled))
    }

    pub fn enroll_training(
        &mut self,
        parameters: RegistrationParameters,
        context: EnrollmentContext<'_>,
        body: &[RegistrationCandidate<'_>],
        parent: &LiveRegistrations,
        mut preflight: impl FnMut(
            &RegistrationCandidate<'_>,
            &RegistrationStart,
        ) -> Result<Option<VerifiedCommitment>, AdmissionError>,
    ) -> Result<(LiveRegistrations, BTreeMap<Hash, VerifiedCommitment>), AdmissionError> {
        // The safety profile enrolls only pledged Commitment 8 records.
        if context.height != self.height
            || self.terms.authority_policy().safety
            || self.reservation.is_some()
            || !self.receipts.is_empty()
            || !self.opened.is_empty()
        {
            return Err(AdmissionError::Ineligible);
        }
        let verified = RefCell::new(BTreeMap::new());
        let budget = Budget {
            ledger: self.ledger.clone(),
            height: self.height,
            verified: &verified,
            starts: context.starts,
        };
        let result = enroll_block_for(
            parameters,
            context,
            body,
            parent,
            &budget,
            self.terms.authority_policy().training_version,
            |candidate, start| {
                let Some(commit) = preflight(candidate, start)? else {
                    return Ok(false);
                };
                if commit.id() != nacre_codec::h(nacre_codec::HashContext::Commit, candidate.signed)
                    || commit.fee() != candidate.core.fee
                {
                    return Err(AdmissionError::Ineligible);
                }
                verified.borrow_mut().insert(commit.id(), commit);
                Ok(true)
            },
        )?;
        self.burned = self
            .total_burn(result.burned)
            .map_err(|_| AdmissionError::Arithmetic)?;
        self.ledger = result.ledger.ledger;
        if let Some(terms) = self.terms.safety() {
            self.wallet_events
                .extend(result.registered.iter().map(|registration| {
                    WalletEvent::native(
                        WalletKind::Pledge,
                        Some(registration.id),
                        registration.author,
                        terms.author_pledge,
                        None,
                    )
                }));
        }
        let mut verified = verified.borrow_mut();
        let enrolled = result
            .registered
            .iter()
            .map(|r| (r.id, verified.remove(&r.id).expect("enrolled proof")))
            .collect();
        Ok((result.live, enrolled))
    }

    /// The order layer checks branch-local eligibility and placement. The
    /// journal verifies current pre-Tx authority and binds awards to openings.
    pub fn verify_enrolled_opening(
        &mut self,
        commit: &VerifiedCommitment,
        core: &[u8],
        authority: &AuthorityContent,
    ) -> Result<(), SettlementError> {
        let (BlockKind::Improvement {
            attempt,
            start_root,
        }
        | BlockKind::StandaloneRepair {
            attempt,
            start_root,
        }) = self.block.kind
        else {
            return Err(Error::InvalidValue("opening outside landing").into());
        };
        if self.reservation.is_some()
            || !self.receipts.is_empty()
            || attempt != commit.attempt()
            || start_root != commit.start_root()
            || self.terms.authority_policy().training_version != commit.policy().training_version
            || self.opened.iter().any(|entry| entry.0 == commit.id())
            || commit.repair_only().unwrap_or(false)
                != matches!(self.block.kind, BlockKind::StandaloneRepair { .. })
        {
            return Err(Error::InvalidValue("opening settlement context").into());
        }
        crate::verify_reveal(
            &self.ledger,
            self.height,
            commit,
            core,
            authority,
            commit.policy(),
        )?;
        // The founding profile also rechecks the matching unlanded pledge
        // and its return event at b + 1.
        if self.terms.safety().is_some() {
            let pledge = self.ledger.pledge(commit.id())?;
            let event = LedgerKey::Pledge(commit.id()).due_key(
                self.height
                    .checked_add(1)
                    .ok_or(rewards::Error::Arithmetic)?,
            )?;
            if !pledge.is_some_and(|pledge| {
                pledge.author == commit.author() && pledge.landing == self.height && !pledge.landed
            }) || self.ledger.get(&event)?.is_none()
            {
                return Err(Error::InvalidValue("opening pledge").into());
            }
        }
        self.opened
            .push((commit.id(), commit.author(), commit.bounty()));
        Ok(())
    }
}
