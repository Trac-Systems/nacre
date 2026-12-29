//! Release exact, preapproved opening bytes to the checked local producer.

use nacre_crypto::Secret;
use nacre_ledger::{base_fee, evidence::SafetyAction};
use nacre_order::node::{Coordinator, HistoryKind};

use super::*;
use crate::{
    local::obligations::{Obligations, ScheduledOpening},
    status::Objects,
};

pub(super) struct Opening {
    fields: Submission,
    core: Secret<Vec<u8>>,
    record: ScheduledOpening,
    policy: AuthorityPolicy,
    message: SigningMessage,
    max_fee: u128,
}

impl Opening {
    pub(super) fn new(
        pin: &ReadPin<'_>,
        parent: &Review<'_>,
        action: Vec<u8>,
        first: u64,
        last: u64,
        principal: u128,
    ) -> Result<Self, Code> {
        let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
        let fields = Submission::opening(&parent.tx, pin.at(), action, last)?;
        let core = Secret::from_owned(fields.core(parent.net, Signer::Master, None, policy)?);
        let id = h(HashContext::Tx, core.expose());
        let message = SigningMessage::from_core_version(
            parent.net,
            SigningPurpose::Tx,
            policy.transaction_version(),
            core.expose(),
        )
        .map_err(|_| Code::Unverified)?;
        let max_fee = base_fee(fields.max_base_fee, fields.unit_limit)
            .map_err(|_| Code::LimitExceeded)?
            .checked_add(fields.tip)
            .ok_or(Code::LimitExceeded)?;

        // Estimate the opening on the account state after the first filing.
        let (mut ledger, _) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
        let account = fields.account;
        let mut body = ledger
            .account(account)
            .map_err(fees::quote_error)?
            .ok_or(Code::NotFound)?;
        let party = &parent.tx.sender().participant;
        let reserve = if parent.quote.payer == account {
            parent.quote.reserve
        } else {
            0
        };
        body.balance = body
            .balance
            .checked_sub(principal.checked_add(reserve).ok_or(Code::LimitExceeded)?)
            .filter(|balance| *balance >= max_fee)
            .ok_or(Code::InsufficientFunds)?;
        body.lanes[usize::from(party.lane)] =
            party.nonce.checked_add(1).ok_or(Code::LimitExceeded)?;
        if body.auth.is_none() {
            body.auth = party.initial.clone();
        }
        ledger
            .update_account(account, body)
            .map_err(fees::quote_error)?;
        let tx = UnsignedTx::read(core.expose(), policy).map_err(fees::quote_error)?;
        if tx.tags() == [safety::OPEN] {
            safety::quote(
                &ledger,
                parent.net,
                first,
                parent.quote.base_rate,
                policy,
                &tx,
                None,
                core.expose().len() + policy.caps.sig_bytes,
            )?;
        } else {
            tx.quote(&ledger, parent.net, first, parent.quote.base_rate, policy)
                .map_err(fees::quote_error)?;
        }

        Ok(Self {
            fields,
            core,
            record: ScheduledOpening {
                at: pin.at(),
                parent: parent.id,
                id,
                first,
                last,
                length: 0,
            },
            policy,
            max_fee,
            message,
        })
    }

    pub(super) fn check_budget(
        &self,
        input: &Value,
        parent: &Review<'_>,
        spend: u128,
    ) -> Result<(), Code> {
        let fees = self
            .max_fee
            .checked_add(parent.quote.reserve)
            .ok_or(Code::LimitExceeded)?;
        super::super::spend::check_opening_budget(
            input,
            self.fields.account,
            self.record.last,
            fees,
            spend,
        )
    }

    pub(super) fn describe(&self) -> String {
        let party = UnsignedTx::read(self.core.expose(), self.policy)
            .expect("checked opening core")
            .sender()
            .participant
            .clone();
        format!(
            "Approve signing and automatically publishing the exact opening at heights {} through {}. It uses lane {}, nonce {}, and a separate fee of at most {} from the sender.",
            self.record.first, self.record.last, party.lane, party.nonce, self.max_fee
        )
    }

    pub(super) fn message(&self) -> &SigningMessage {
        &self.message
    }

    pub(super) fn retain(
        &self,
        root: &Root,
        principal: &str,
        pin: &ReadPin<'_>,
        id: Hash,
        witness: Option<Witness>,
    ) -> Result<(), Failure> {
        let proof = Proof::new(vec![witness.ok_or(Code::Internal)?]).map_err(fees::quote_error)?;
        let bytes = Secret::from_owned(self.fields.signed(
            self.core.expose(),
            &proof.encode_to_vec(),
            self.policy,
        )?);
        signed_tx(bytes.expose(), self.policy)?;
        let record = ScheduledOpening {
            length: bytes.expose().len(),
            ..self.record
        };
        let finalized = pin.finalized().map_err(startup_failure)?.height;
        Obligations::open(root)?.retain_opening(
            principal,
            id,
            record,
            bytes.expose(),
            finalized,
        )?;
        Ok(())
    }
}

/// Add reviewed openings to the corresponding existing producer inputs.
pub(in crate::local) fn release(
    node: &Coordinator<Objects>,
    pin: &ReadPin<'_>,
    store: &Obligations,
    pending: &mut Pending,
) -> Result<(), Code> {
    if node.conflict().is_some() || pin.at() != pin.snapshot().head {
        return Ok(());
    }
    let at = pin.at();
    let next = at.height.checked_add(1).ok_or(Code::Expired)?;
    for (id, opening) in store.scheduled_openings(next) {
        let parent = opening.at;
        if (at.network, at.fork) != (parent.network, parent.fork)
            || pin.ancestor(parent.height).ok() != Some(parent)
            || !pin.history_matches(opening.id).is_empty()
            || !pin.history_matches(opening.parent).iter().any(|location| {
                location.kind == HistoryKind::Tx
                    && Some(location.height) == parent.height.checked_add(1)
            })
        {
            continue;
        }
        let ledger = pin.ledger().ledger();
        let is_exam = id == opening.parent;
        if is_exam {
            if ledger.active_exam_seal(&id).is_none() {
                continue;
            }
        } else if ledger
            .reservation(opening.parent)
            .ok()
            .flatten()
            .is_none_or(|held| {
                held.hidden != id || Some(held.posted) != parent.height.checked_add(1)
            })
        {
            continue;
        }
        let bytes = store.signed_opening(id)?;
        let Ok(review) = Review::new(pin, Operation::Submit, bytes.expose(), &|_| {
            Err(Code::MissingData)
        }) else {
            continue;
        };
        if review.id != opening.id || review.tx.valid_until() != opening.last {
            continue;
        }
        if is_exam {
            let account = review.tx.sender().participant.account;
            if review
                .tx
                .exam_open()
                .is_some_and(|open| open.seal == id && op61::window(pin, open, account).is_ok())
            {
                pending.exams.push(bytes.expose().to_vec());
            }
        } else if matches!(review.tx.safety_action(), Some(SafetyAction::Open(open)) if open.reservation == opening.parent)
            && review.check_safety(node, pin).is_ok()
        {
            pending.payments.push(bytes.expose().to_vec());
        }
    }
    Ok(())
}
