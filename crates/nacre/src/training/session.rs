//! Local rehearsal of a human-approved training session on synthetic ledgers.
//! The caller owns the checked trial, declaration preflight and disposable signers.

use nacre_codec::{Decode, Encode, Error, Hash, Reader};
use nacre_crypto::{Net, SigningMessage, SigningPurpose, Witness};
use nacre_edit::{Declaration, Limits};
use nacre_ledger::{
    AccountSigningContext, AuthorityAction, AuthorityContent, AuthorityPolicy, BlockContext,
    HeightJournal, Ledger, Proof, Receipt, Ring, SessionEntry, SessionGrant, SettledLedger,
    SettlementError, SettlementParameters, SignedTx, Signer, TrainingAttempt, TransactionRequest,
    TxParticipant, TxSender, VerifiedCommitment, verify_commitment,
};
use nacre_rules::{
    admission::{
        CommitmentCore, LiveRegistrations, RegistrationParameters, RegistrationStart, stamp_passes,
    },
    trials::TrialHeights,
};

pub(crate) const TRAINING_ACTIONS: u64 = (1 << 48) | (1 << 49);
const NACRE: Hash = [0; 32];

pub(crate) struct GrantTerms {
    pub author: Hash,
    pub grant: SessionGrant,
    pub trial: TrialHeights,
    pub self_paid_fee: u128,
    pub unit_limit: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ParentPin {
    net: Net,
    block: Hash,
    settlement: Hash,
    parameters: Hash,
    base_rate: u128,
}

/// Open the rehearsal journal and capture its pin from the same checked
/// branch and active parameters. The caller supplies the checked selection.
pub(crate) struct GrantJournal<'a> {
    journal: HeightJournal<'a>,
    parent: ParentPin,
    policy: AuthorityPolicy,
}

impl<'a> GrantJournal<'a> {
    pub(crate) fn open(
        parent: &'a SettledLedger,
        parameters: &SettlementParameters,
        block: BlockContext,
    ) -> Result<Self, SettlementError> {
        let journal = parent.begin_height(parameters, block)?;
        Ok(Self {
            journal,
            parent: ParentPin {
                net: block.net,
                block: block.parent,
                settlement: parent.state().hash(),
                parameters: parameters.hash(),
                base_rate: parent.state().base_rate,
            },
            policy: parameters.authority_policy(),
        })
    }

    pub(crate) fn journal(&self) -> &HeightJournal<'a> {
        &self.journal
    }

    pub(crate) fn ledger(&self) -> &Ledger {
        self.journal.ledger()
    }

    pub(crate) fn into_journal(self) -> HeightJournal<'a> {
        self.journal
    }

    pub(crate) fn execute(&mut self, signed: &[u8]) -> Result<Receipt, SettlementError> {
        let mut reader = Reader::new(signed);
        let tx = SignedTx::read(&mut reader, self.policy)?;
        if reader.remaining() != 0 {
            return Err(Error::TrailingBytes(reader.remaining()).into());
        }
        self.journal
            .include_transaction(&tx.request(self.parent.net, self.parent.base_rate))?;
        self.journal.execute_actions()?;
        Ok(self.journal.receipts().last().unwrap().clone())
    }
}

/// Exact unsigned grant, pinned to the journal state before any human action.
#[derive(Debug)]
pub(crate) struct GrantReview {
    scope: SessionScope,
    parent: ParentPin,
    root: Hash,
    height: u64,
    trial: TrialHeights,
    core: Vec<u8>,
    reserve: u128,
    deposit: u128,
    self_paid_fee: u128,
}

impl GrantReview {
    pub(crate) fn prepare(checked: &GrantJournal<'_>, terms: GrantTerms) -> Result<Self, Error> {
        let GrantTerms {
            author,
            grant,
            trial,
            self_paid_fee,
            unit_limit,
        } = terms;
        let journal = checked.journal();
        let policy = checked.policy;
        let ParentPin { net, base_rate, .. } = checked.parent;
        let height = journal.height();
        if grant.actions != TRAINING_ACTIONS {
            return Err(Error::InvalidValue("training session actions"));
        }
        grant.validate(height, policy)?;
        if height >= trial.start || grant.expiry_height <= trial.landing {
            return Err(Error::InvalidValue("training session trial coverage"));
        }
        let ledger = journal.ledger();
        let body = ledger
            .account(author)?
            .filter(|account| account.auth.is_some())
            .ok_or(Error::InvalidValue(
                "training session requires installed authority",
            ))?;
        if body.session_count >= 16 {
            return Err(Error::InvalidValue("too many current sessions"));
        }
        let key_id = body.session_key_next_id;
        key_id
            .checked_add(1)
            .ok_or(Error::InvalidValue("training grant arithmetic"))?;
        if !(1..=nacre_ledger::TX_UNITS).contains(&unit_limit) || base_rate == 0 {
            return Err(Error::InvalidValue("training grant fee terms"));
        }
        let reserve = nacre_ledger::base_fee(base_rate, unit_limit)
            .map_err(|_| Error::InvalidValue("training grant arithmetic"))?;
        // Space 3 key suffix and leaf version, depositor/rate/deposit/epoch,
        // grant wire, and a one-byte count followed by all fixed-width rings.
        let deposit_bytes = 32
            + 2
            + 72
            + grant.encode_to_vec().len()
            + 1
            + grant.max_per_day.as_slice().len() * Ring::MIN_ENCODED_LEN;
        let deposit = nacre_ledger::first_use_deposit_rate(base_rate)
            .map_err(|_| Error::InvalidValue("training grant arithmetic"))?
            .checked_mul(deposit_bytes as u128)
            .ok_or(Error::InvalidValue("training grant arithmetic"))?;
        let required = reserve
            .checked_add(deposit)
            .and_then(|total| total.checked_add(self_paid_fee))
            .ok_or(Error::InvalidValue("training grant arithmetic"))?;
        if ledger.spendable(author)? < required {
            return Err(Error::InvalidValue("training grant spendable funds"));
        }
        let allowance = grant
            .max_per_day
            .as_slice()
            .first()
            .filter(|entry| entry.asset == NACRE)
            .map_or(0, |entry| entry.limit);
        if allowance < self_paid_fee {
            return Err(Error::InvalidValue("training grant gross allowance"));
        }

        // Review one Master action, no Tx sponsor or tip. The transaction is
        // valid only through the reviewed height and uses the current lane-0 nonce.
        let mut core = 1u16.encode_to_vec();
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: author,
                lane: 0,
                nonce: body.lanes[0],
                initial: None,
            },
            signer: Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut core)?;
        base_rate.encode(&mut core);
        0u128.encode(&mut core);
        unit_limit.encode(&mut core);
        height.encode(&mut core);
        Option::<TxParticipant>::None.encode(&mut core);
        1u8.encode(&mut core);
        AuthorityAction::AddSessionKey(Box::new(grant.clone())).encode(&mut core);
        0u8.encode(&mut core); // empty memo
        Ok(Self {
            scope: SessionScope {
                author,
                key_id,
                epoch: body.auth_epoch,
                grant,
            },
            parent: checked.parent,
            root: ledger.root(),
            height,
            trial,
            core,
            reserve,
            deposit,
            self_paid_fee,
        })
    }

    pub(crate) fn scope(&self) -> &SessionScope {
        &self.scope
    }

    pub(crate) fn costs(&self) -> (u128, u128, u128) {
        (self.reserve, self.deposit, self.self_paid_fee)
    }

    pub(crate) fn trial(&self) -> TrialHeights {
        self.trial
    }

    /// The callback reviews the exact scope, costs and trial before the
    /// disposable Master signs. Return canonical SignedTx bytes for rehearsal.
    pub(crate) fn authorize(
        &self,
        checked: &GrantJournal<'_>,
        approve: impl FnOnce(&Self) -> bool,
        sign: impl FnOnce(&SigningMessage) -> Result<Witness, nacre_crypto::Error>,
    ) -> Result<Vec<u8>, Error> {
        let journal = checked.journal();
        if checked.parent != self.parent
            || journal.height() != self.height
            || journal.ledger().root() != self.root
        {
            return Err(Error::InvalidValue("training grant state changed"));
        }
        if !approve(self) {
            return Err(Error::InvalidValue("training grant approval"));
        }
        let ParentPin { net, base_rate, .. } = checked.parent;
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &self.core)
            .map_err(|_| Error::InvalidValue("training grant signing context"))?;
        let witness = sign(&message).map_err(|_| Error::InvalidValue("training grant signing"))?;
        let proof = Proof::new(vec![witness])?;
        let request = TransactionRequest {
            net,
            base_rate,
            core: &self.core,
            sender_proof: &proof,
            payer_proof: None,
        };
        request.prepare_inclusion(journal.ledger(), self.height, checked.policy)?;
        let mut signed = 1u16.encode_to_vec();
        signed.extend(&self.core);
        proof.encode(&mut signed);
        Option::<Proof>::None.encode(&mut signed);
        Ok(signed)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SessionScope {
    author: Hash,
    key_id: u32,
    epoch: u64,
    grant: SessionGrant,
}

pub(crate) struct RegistrationTerms<'a> {
    pub start: &'a RegistrationStart,
    pub parameters: RegistrationParameters,
    pub edit_limits: &'a Limits,
    pub policy: AuthorityPolicy,
}

type SponsorSigner<'a> = dyn FnMut(&CommitmentCore<'_>) -> Result<AuthorityContent, Error> + 'a;

pub(crate) struct Sponsorship<'a> {
    pub confirm: &'a mut dyn FnMut(&CommitmentCore<'_>) -> bool,
    pub sign: &'a mut SponsorSigner<'a>,
}

impl SessionScope {
    pub(crate) fn details(&self) -> (Hash, u32, u64, &SessionGrant) {
        (self.author, self.key_id, self.epoch, &self.grant)
    }

    fn check(
        &self,
        ledger: &Ledger,
        height: u64,
        authority: &AuthorityContent,
    ) -> Result<SessionEntry, Error> {
        if authority.signer
            != (Signer::Session {
                key_id: self.key_id,
            })
        {
            return Err(Error::InvalidValue("training session signer"));
        }
        let body = ledger
            .account(self.author)?
            .ok_or(Error::InvalidValue("missing training session account"))?;
        let entry = ledger
            .session(self.author, self.key_id)?
            .ok_or(Error::InvalidValue("missing session grant"))?;
        if body.auth_epoch != self.epoch || entry.epoch != self.epoch || entry.grant != self.grant {
            return Err(Error::InvalidValue("training session scope changed"));
        }
        if height >= entry.grant.expiry_height {
            return Err(Error::InvalidValue("session expired"));
        }
        Ok(entry)
    }

    /// Check the exact signed registration on the start snapshot. A distinct
    /// payer supplies separate human approval and a Master proof for this core.
    /// The ledger verifies the proofs and rechecks live funds in enrollment.
    pub(crate) fn commitment(
        &self,
        start_ledger: &Ledger,
        core: CommitmentCore<'_>,
        authority: &AuthorityContent,
        terms: RegistrationTerms<'_>,
        sponsorship: Option<Sponsorship<'_>>,
    ) -> Result<SessionCommitment<'_>, Error> {
        let RegistrationTerms {
            start,
            parameters,
            edit_limits,
            policy,
        } = terms;
        let height = start.heights.start;
        if core.author != self.author
            || core.context != start.context
            || core.context.start != height
        {
            return Err(Error::InvalidValue("training session commitment scope"));
        }
        let entry = self.check(start_ledger, height, authority)?;
        if entry.grant.expiry_height <= start.heights.landing {
            return Err(Error::InvalidValue("training session trial coverage"));
        }
        if core.declaration.len() > policy.commit_bytes {
            return Err(Error::InvalidValue("commitment size"));
        }
        let mut reader = Reader::new(core.declaration);
        let declaration = Declaration::decode_registration_from(&mut reader, edit_limits)
            .map_err(|_| Error::InvalidValue("training session declaration"))?;
        let (fee, bits) = parameters
            .terms(
                start.context,
                declaration.uses.len() as u128,
                !declaration.changes.is_empty(),
            )
            .map_err(|_| Error::InvalidValue("training session fee terms"))?;
        if reader.remaining() != 0 || core.fee != fee {
            return Err(Error::InvalidValue("training session fee or declaration"));
        }
        if start_ledger.spendable(core.payer)? < core.fee {
            return Err(Error::InvalidValue("commitment spendable funds"));
        }
        let wire = core.wire();
        if !stamp_passes(&wire, bits) {
            return Err(Error::InvalidValue("training session stamp"));
        }
        let attempt = TrainingAttempt {
            net: Net::new(core.context.net.0, core.context.net.1)
                .map_err(|_| Error::InvalidValue("training session network"))?,
            anchor: core.context.anchor,
            start: height,
            trial: core.context.trial,
        };
        let sponsor = match (core.payer == core.author, sponsorship) {
            (true, None) => None,
            (false, Some(human)) => {
                let purpose = SigningPurpose::CommitSign;
                AccountSigningContext::from_core(
                    attempt.net,
                    purpose,
                    purpose.signer_role(),
                    core.author,
                    &wire,
                )?
                .verify_session_authority(
                    start_ledger,
                    authority,
                    &entry.grant.keys(core.author, self.key_id),
                    policy.caps,
                )?;
                if !(human.confirm)(&core) {
                    return Err(Error::InvalidValue("human sponsor approval"));
                }
                let proof = (human.sign)(&core)?;
                if proof.signer != Signer::Master {
                    return Err(Error::InvalidValue("training sponsor must use Master"));
                }
                Some(proof)
            }
            _ => return Err(Error::InvalidValue("training sponsor scope or approval")),
        };
        let verified = verify_commitment(
            start_ledger,
            attempt,
            &wire,
            authority,
            sponsor.as_ref(),
            policy,
        )?;
        Ok(SessionCommitment {
            scope: self,
            verified,
            landing: start.heights.landing,
        })
    }
}

#[derive(Debug)]
pub(crate) struct SessionCommitment<'a> {
    scope: &'a SessionScope,
    verified: VerifiedCommitment,
    landing: u64,
}

impl SessionCommitment<'_> {
    pub(crate) fn verified(&self) -> &VerifiedCommitment {
        &self.verified
    }

    pub(crate) fn open(
        &self,
        journal: &mut HeightJournal<'_>,
        live: &LiveRegistrations,
        core: &[u8],
        authority: &AuthorityContent,
    ) -> Result<(), SettlementError> {
        let height = journal.height();
        if height != self.landing
            || live
                .get(&self.verified.id())
                .is_none_or(|record| record.landing != height)
        {
            return Err(Error::InvalidValue("training session landing").into());
        }
        self.scope.check(journal.ledger(), height, authority)?;
        journal.verify_enrolled_opening(&self.verified, core, authority)
    }
}
