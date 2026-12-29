//! The Tx authority portion of inclusion (08 §§3–5). The owning Tx codec
//! supplies the exact signed bytes. Derive action routes from those bytes.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, h};
use nacre_crypto::{Net, SigningPurpose};

use crate::{Account, Ledger};

use super::{
    AccountSigningContext, AuthRule, AuthorityAction, AuthorityPolicy, FOUNDING_SESSION_ACTIONS,
    Proof, SCORE_CLAIM, Signer,
    actions::{Actions, NativeAction},
    filing_wire::safety::SafetyAction,
    transition::{eligible_session, install_initial},
};

const WITNESS_BUNDLE_VERSION: [u8; 2] = 1u16.to_le_bytes();
/// A SignedTx carrying 58 or 59 is at most this long, including proofs.
pub const SAFETY_SIGNED_TX_BYTES: usize = 65_536;

/// The nested 08 Sponsor fields, also shared by the sender prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxParticipant {
    pub account: Hash,
    pub lane: u16,
    pub nonce: u64,
    pub initial: Option<AuthRule>,
}

impl TxParticipant {
    fn prefix(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            account: Hash::decode(reader)?,
            lane: u16::decode(reader)?,
            nonce: u64::decode(reader)?,
            initial: None,
        })
    }

    fn encode_prefix(&self, out: &mut Vec<u8>) {
        self.account.encode(out);
        self.lane.encode(out);
        self.nonce.encode(out);
    }
}

impl Encode for TxParticipant {
    fn encode(&self, out: &mut Vec<u8>) {
        self.encode_prefix(out);
        self.initial.encode(out);
    }
}
impl Decode for TxParticipant {
    const MIN_ENCODED_LEN: usize = 43;
    fn decode(reader: &mut Reader<'_>) -> Result<Self, Error> {
        let mut participant = Self::prefix(reader)?;
        participant.initial = Option::decode(reader)?;
        Ok(participant)
    }
}

/// The nested sender fields, including the selector before reveal_auth.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxSender {
    pub participant: TxParticipant,
    pub signer: Signer,
}

impl TxSender {
    pub fn decode_with_caps(
        reader: &mut Reader<'_>,
        caps: super::AuthorityCaps,
    ) -> Result<Self, Error> {
        let mut participant = TxParticipant::prefix(reader)?;
        let signer = Signer::decode_with_caps(reader, caps)?;
        participant.initial = Option::decode(reader)?;
        Ok(Self {
            participant,
            signer,
        })
    }

    pub fn encode_with_caps(
        &self,
        caps: super::AuthorityCaps,
        out: &mut Vec<u8>,
    ) -> Result<(), Error> {
        self.participant.encode_prefix(out);
        self.signer.encode_with_caps(caps, out)?;
        self.participant.initial.encode(out);
        Ok(())
    }
}

/// Exact 08 Tx bytes and the proofs from the enclosing SignedTx.
#[derive(Clone, Copy, Debug)]
pub struct TransactionRequest<'a> {
    pub net: Net,
    pub core: &'a [u8],
    pub sender_proof: &'a Proof,
    pub payer_proof: Option<&'a Proof>,
    pub base_rate: u128,
}

#[derive(Clone, Debug)]
pub struct TransactionAuthority {
    id: Hash,
    height: u64,
    policy: AuthorityPolicy,
    sender: Hash,
    signer: Signer,
    payer: Hash,
    max_base_fee: u128,
    tip: u128,
    unit_limit: u64,
    valid_until: u64,
    fee_reserve: u128,
    pub(crate) transfers: Vec<super::actions::Transfer>,
    pub(crate) ordinary: Vec<Vec<u8>>,
    pub(crate) proposals: Vec<nacre_rules::Proposal>,
    pub(crate) bounties: Vec<super::actions::BountyAction>,
    action_tags: Vec<u8>,
    pub(crate) native: Option<NativeAction>,
    pub(crate) lane: u16,
    pub(crate) nonce: u64,
    pub(crate) witness_id: Hash,
    pub(crate) intrinsic: u64,
    authority_action: Option<AuthorityAction>,
}

impl TransactionAuthority {
    pub fn id(&self) -> Hash {
        self.id
    }
    pub fn height(&self) -> u64 {
        self.height
    }
    pub fn policy(&self) -> AuthorityPolicy {
        self.policy
    }
    pub fn sender(&self) -> Hash {
        self.sender
    }
    pub fn payer(&self) -> Hash {
        self.payer
    }
    pub fn signer(&self) -> &Signer {
        &self.signer
    }
    pub fn tip(&self) -> u128 {
        self.tip
    }
    pub fn max_base_fee(&self) -> u128 {
        self.max_base_fee
    }
    pub fn unit_limit(&self) -> u64 {
        self.unit_limit
    }
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }
    pub fn fee_reserve(&self) -> u128 {
        self.fee_reserve
    }
    pub fn authority_action(&self) -> Option<&AuthorityAction> {
        self.authority_action.as_ref()
    }

    pub fn action_tags(&self) -> &[u8] {
        &self.action_tags
    }

    /// The sole 58 or 59 action under the safety profile.
    pub fn safety_action(&self) -> Option<&SafetyAction> {
        match self.native.as_ref()? {
            NativeAction::Safety(action) => Some(action),
            _ => None,
        }
    }

    pub fn intrinsic(&self) -> u64 {
        self.intrinsic
    }

    pub fn session_id(&self) -> Option<u32> {
        match self.signer {
            Signer::Session { key_id } => Some(key_id),
            _ => None,
        }
    }

    /// Check resolved recipient scope and post gross debits on the action
    /// copy. The action owner supplies every outgoing amount, burn, positive
    /// deposit increment and potential recipient; automatic deposit refunds
    /// are excluded. Both the ring and spending effects roll back on revert.
    pub fn charge_action(
        &self,
        ledger: &mut Ledger,
        policy: AuthorityPolicy,
        tag: u8,
        recipients: &[Hash],
        debits: &[(Hash, u128)],
    ) -> Result<(), Error> {
        if policy != self.policy {
            return Err(Error::InvalidValue("transaction authority policy"));
        }
        if !self.action_tags.contains(&tag) {
            return Err(Error::InvalidValue("unsigned action tag"));
        }
        let Some(key_id) = self.session_id() else {
            return Ok(());
        };
        let mut entry = eligible_session(ledger, self.sender(), key_id, self.height)?;
        entry
            .grant
            .check_recipients(self.sender(), tag, recipients)?;
        let reserved = if self.payer == self.sender() {
            self.fee_reserve
        } else {
            0
        };
        for &(asset, amount) in debits {
            entry.debit(self.height, asset, amount, reserved)?;
        }
        if debits.iter().any(|&(_, amount)| amount > 0) {
            ledger.write_session(self.sender(), key_id, entry, true)?;
        }
        Ok(())
    }

    /// Post the actual fee after action success or rollback. The height
    /// journal owns exactly-once settlement and the unused reserve return.
    pub(crate) fn post_fee(
        &self,
        ledger: &mut Ledger,
        policy: AuthorityPolicy,
        fee: u128,
    ) -> Result<(), Error> {
        if policy != self.policy {
            return Err(Error::InvalidValue("transaction authority policy"));
        }
        if fee > self.fee_reserve {
            return Err(Error::InvalidValue("actual fee exceeds reserve"));
        }
        if let Some(key_id) = self.session_id()
            && self.payer == self.sender()
            && fee > 0
        {
            let mut entry = eligible_session(ledger, self.sender(), key_id, self.height)?;
            entry.debit(self.height, [0; 32], fee, 0)?;
            ledger.write_session(self.sender(), key_id, entry, true)?;
        }
        Ok(())
    }
}

/// base(unit_limit) + tip, with base(x) = ceil(B x x / 1000000).
pub(crate) fn fee_reserve(base_rate: u128, unit_limit: u64, tip: u128) -> Result<u128, Error> {
    nacre_rewards::base_fee(base_rate, unit_limit)
        .ok()
        .and_then(|amount| amount.checked_add(tip))
        .ok_or(Error::InvalidValue("transaction fee reserve overflow"))
}

pub(crate) fn next_nonce(ledger: &Ledger, participant: &TxParticipant) -> Result<Account, Error> {
    let mut body = ledger
        .account(participant.account)?
        .ok_or(Error::InvalidValue("missing transaction participant"))?;
    let lane = body
        .lanes
        .get_mut(usize::from(participant.lane))
        .ok_or(Error::InvalidValue("transaction lane"))?;
    if *lane != participant.nonce {
        return Err(Error::InvalidValue("transaction nonce"));
    }
    *lane = lane
        .checked_add(1)
        .ok_or(Error::InvalidValue("transaction nonce overflow"))?;
    Ok(body)
}

impl TransactionRequest<'_> {
    /// Check the authority, nonce, first-use funding and payer allowance
    /// against the immediate pre-Tx state. Return a scratch inclusion copy
    /// with the nonce and rule changes. The caller must withhold the full
    /// fee reserve before dispatch (HeightJournal::include_transaction).
    pub fn prepare_inclusion(
        &self,
        ledger: &Ledger,
        height: u64,
        policy: AuthorityPolicy,
    ) -> Result<(Ledger, TransactionAuthority), Error> {
        let mut bundle = WITNESS_BUNDLE_VERSION.to_vec();
        self.sender_proof.encode(&mut bundle);
        self.payer_proof.is_some().encode(&mut bundle);
        if let Some(proof) = self.payer_proof {
            proof.encode(&mut bundle);
        }
        let signed_len = self
            .core
            .len()
            .checked_add(bundle.len())
            .ok_or(Error::LengthOverflow)?;
        if signed_len > policy.large_tx_bytes {
            return Err(Error::LengthLimit {
                length: signed_len as u64,
                max: policy.large_tx_bytes,
            });
        }
        let TxCore {
            net,
            sender,
            max_base_fee,
            tip,
            unit_limit,
            valid_until,
            sponsor,
            actions,
        } = TxCore::exact(self.core, policy)?;
        if net != (self.net.network_id(), self.net.fork_id()) {
            return Err(Error::InvalidValue("transaction domain"));
        }
        let tags = actions.tags.as_slice();
        if signed_len > policy.signed_tx_bytes && !matches!(tags, [53 | 55]) {
            return Err(Error::LengthLimit {
                length: signed_len as u64,
                max: policy.signed_tx_bytes,
            });
        }
        // Under the founding profile a session holding the score-claim
        // permission may file sole action 55 for its own account. Its bit,
        // lane and allowance are checked with every other session below.
        let session_claim = policy.safety
            && tags == [SCORE_CLAIM]
            && matches!(sender.signer, Signer::Session { .. });
        if actions.native.is_some() && !matches!(sender.signer, Signer::Master) && !session_claim {
            return Err(Error::InvalidValue("filing and exam posts require Master"));
        }
        if matches!(tags, [58 | 59]) && signed_len > SAFETY_SIGNED_TX_BYTES {
            return Err(Error::LengthLimit {
                length: signed_len as u64,
                max: SAFETY_SIGNED_TX_BYTES,
            });
        }
        let intrinsic =
            u64::try_from(1000 + 16 * signed_len as u128).map_err(|_| Error::LengthOverflow)?;
        if height > valid_until
            || (tags == [55] && (tip != 0 || valid_until != height))
            || max_base_fee < self.base_rate
            || self.base_rate == 0
            || unit_limit > crate::TX_UNITS
        {
            return Err(Error::InvalidValue("transaction fee, work or expiry"));
        }
        if unit_limit < intrinsic {
            return Err(Error::InvalidValue("transaction work limit too low"));
        }
        let fee_reserve = fee_reserve(self.base_rate, unit_limit, tip)?;
        if sponsor.is_some() != self.payer_proof.is_some()
            || sponsor
                .as_ref()
                .is_some_and(|p| p.account == sender.participant.account)
        {
            return Err(Error::InvalidValue("transaction sponsor"));
        }
        let mut sender_body = next_nonce(ledger, &sender.participant)?;
        let sender_ctx = AccountSigningContext::from_transaction_core(
            self.net,
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            sender.participant.account,
            self.core,
            policy,
        )?;
        let payer = sponsor
            .as_ref()
            .map_or(sender.participant.account, |p| p.account);
        match &sender.signer {
            Signer::Master | Signer::Recovery => {
                if matches!(sender.signer, Signer::Recovery) != matches!(tags, [5]) {
                    return Err(Error::InvalidValue("transaction recovery role"));
                }
                sender_ctx.verify_rule_slots(
                    ledger,
                    &sender.signer,
                    sender.participant.initial.as_ref(),
                    self.sender_proof,
                )?;
            }
            Signer::Session { key_id } => {
                let session =
                    eligible_session(ledger, sender.participant.account, *key_id, height)?;
                if session.grant.lane != sender.participant.lane
                    || tags.iter().any(|&tag| {
                        !session.grant.permits(tag)
                            || (!policy.safety
                                && 1u64
                                    .checked_shl(u32::from(tag))
                                    .is_some_and(|bit| FOUNDING_SESSION_ACTIONS & bit != 0))
                    })
                {
                    return Err(Error::InvalidValue("session lane or action permission"));
                }
                if payer == sender.participant.account
                    && fee_reserve > session.remaining(height, [0; 32])?
                {
                    return Err(Error::InvalidValue("session fee allowance"));
                }
                sender_ctx.verify_session_slots(
                    ledger,
                    &sender.signer,
                    sender.participant.initial.as_ref(),
                    &session.grant.keys(sender.participant.account, *key_id),
                    self.sender_proof,
                )?;
            }
            Signer::TrainingDelegate { .. } => {
                return Err(Error::InvalidValue("training delegate transaction"));
            }
        }
        install_initial(
            &mut sender_body,
            sender.participant.account,
            sender.participant.initial.as_ref(),
            policy,
        )?;
        let mut scratch = ledger.clone();
        scratch.update_account(sender.participant.account, sender_body)?;
        if let (Some(sponsor), Some(proof)) = (&sponsor, self.payer_proof) {
            let mut body = next_nonce(ledger, sponsor)?;
            let context = AccountSigningContext::from_transaction_core(
                self.net,
                SigningPurpose::TxSponsor,
                SigningPurpose::TxSponsor.signer_role(),
                payer,
                self.core,
                policy,
            )?;
            context.verify_rule_slots(ledger, &Signer::Master, sponsor.initial.as_ref(), proof)?;
            install_initial(&mut body, payer, sponsor.initial.as_ref(), policy)?;
            scratch.update_account(payer, body)?;
        }
        if scratch.spendable(payer)? < fee_reserve {
            return Err(Error::InvalidValue("insufficient fee reserve"));
        }
        Ok((
            scratch,
            TransactionAuthority {
                id: h(HashContext::Tx, self.core),
                height,
                policy,
                sender: sender.participant.account,
                signer: sender.signer,
                payer,
                max_base_fee,
                tip,
                unit_limit,
                valid_until,
                fee_reserve,
                transfers: actions.transfers,
                proposals: actions.proposals,
                ordinary: actions.ordinary,
                bounties: actions.bounties,
                action_tags: actions.tags,
                authority_action: actions.authority,
                native: actions.native,
                lane: sender.participant.lane,
                nonce: sender.participant.nonce,
                witness_id: h(HashContext::TxWitness, &bundle),
                intrinsic,
            },
        ))
    }
}

/// Decode the canonical standalone 08 Tx core using the same parser as SignedTx.
pub fn decode_tx(bytes: &[u8], policy: AuthorityPolicy) -> Result<(u32, u32), Error> {
    Ok(UnsignedTx::read(bytes, policy)?.frame.net)
}

/// A canonical standalone transaction, with no witness construction.
pub struct UnsignedTx<'a> {
    pub(crate) core: &'a [u8],
    pub(crate) frame: TxCore,
}

impl<'a> UnsignedTx<'a> {
    pub fn read(core: &'a [u8], policy: AuthorityPolicy) -> Result<Self, Error> {
        let frame = TxCore::exact(core, policy)?;
        if !frame.correct_roles()
            || (core.len() > policy.signed_tx_bytes
                && !matches!(frame.actions.tags.as_slice(), [53 | 55]))
        {
            return Err(Error::InvalidValue("transaction framing"));
        }
        Ok(Self { core, frame })
    }

    pub fn sender(&self) -> &TxSender {
        &self.frame.sender
    }

    pub fn sponsor(&self) -> Option<&TxParticipant> {
        self.frame.sponsor.as_ref()
    }

    pub fn tags(&self) -> &[u8] {
        &self.frame.actions.tags
    }

    pub fn dispute_proof(&self) -> Option<&[u8]> {
        match self.frame.actions.native.as_ref()? {
            NativeAction::Dispute(proof) => Some(proof),
            _ => None,
        }
    }

    pub fn tip(&self) -> u128 {
        self.frame.tip
    }

    pub fn exam_seal(&self) -> Option<crate::ExamSeal> {
        match self.frame.actions.native.as_ref() {
            Some(NativeAction::Seal(seal)) => Some(*seal),
            _ => None,
        }
    }

    pub fn exam_open(&self) -> Option<&crate::ExamOpen> {
        match self.frame.actions.native.as_ref() {
            Some(NativeAction::Open(open)) => Some(open),
            _ => None,
        }
    }

    pub fn safety_action(&self) -> Option<&SafetyAction> {
        match self.frame.actions.native.as_ref() {
            Some(NativeAction::Safety(action)) => Some(action),
            _ => None,
        }
    }

    pub fn transfers(&self) -> impl Iterator<Item = (Hash, &[(Hash, u128)])> {
        self.frame
            .actions
            .transfers
            .iter()
            .map(|t| (t.asset, t.outputs.as_slice()))
    }

    pub fn memo(&self) -> &[u8] {
        &self.frame.actions.memo
    }

    /// Fields of each non-transfer action, after its tag, in action order.
    pub fn ordinary(&self) -> impl Iterator<Item = &[u8]> {
        self.frame.actions.ordinary.iter().map(Vec::as_slice)
    }

    pub fn net(&self) -> (u32, u32) {
        self.frame.net
    }

    /// The sole account authority action (tags 2–8), if any.
    pub fn authority_action(&self) -> Option<&AuthorityAction> {
        self.frame.actions.authority.as_ref()
    }

    pub fn max_base_fee(&self) -> u128 {
        self.frame.max_base_fee
    }

    pub fn unit_limit(&self) -> u64 {
        self.frame.unit_limit
    }

    pub fn valid_until(&self) -> u64 {
        self.frame.valid_until
    }
}

pub(crate) struct TxCore {
    pub(crate) net: (u32, u32),
    pub(crate) sender: TxSender,
    pub(crate) sponsor: Option<TxParticipant>,
    pub(crate) max_base_fee: u128,
    pub(crate) tip: u128,
    pub(crate) unit_limit: u64,
    pub(crate) valid_until: u64,
    pub(crate) actions: Actions,
}

impl TxCore {
    fn exact(bytes: &[u8], policy: AuthorityPolicy) -> Result<Self, Error> {
        if bytes.len() > policy.large_tx_bytes {
            return Err(Error::InvalidValue("transaction length"));
        }
        let mut reader = Reader::new(bytes);
        let frame = Self::read(&mut reader, policy, &mut Default::default())?;
        if reader.remaining() != 0 {
            return Err(Error::InvalidValue("transaction framing"));
        }
        Ok(frame)
    }

    fn read(
        r: &mut Reader<'_>,
        policy: AuthorityPolicy,
        attempts: &mut nacre_rules::trials::ExamAttempts,
    ) -> Result<Self, Error> {
        if u16::decode(r)? != policy.transaction_version() {
            return Err(Error::InvalidValue("transaction version"));
        }
        let net = (u32::decode(r)?, u32::decode(r)?);
        let sender = TxSender::decode_with_caps(r, policy.caps)?;
        let max_base_fee = u128::decode(r)?;
        let tip = u128::decode(r)?;
        let unit_limit = u64::decode(r)?;
        let valid_until = u64::decode(r)?;
        let sponsor = Option::<TxParticipant>::decode(r)?;
        let actions = Actions::prefix_with_exam_attempts(r, policy, attempts)?;
        Ok(Self {
            net,
            sender,
            sponsor,
            max_base_fee,
            tip,
            unit_limit,
            valid_until,
            actions,
        })
    }

    fn correct_roles(&self) -> bool {
        self.sponsor
            .as_ref()
            .is_none_or(|p| p.account != self.sender.participant.account)
            && !matches!(self.sender.signer, Signer::TrainingDelegate { .. })
            && (matches!(self.sender.signer, Signer::Recovery) == (self.actions.tags == [5]))
            && (self.actions.native.is_none() || self.sender.signer == Signer::Master)
    }
}

/// Bounded, exact SignedTx slice from a BlockBody. Proofs are parsed only
/// inside its enclosing byte cap. Inclusion still checks the execution Net.
#[derive(Debug)]
pub struct SignedTx<'a> {
    pub wire: &'a [u8],
    pub core: &'a [u8],
    pub tip: u128,
    sender: Proof,
    payer: Option<Proof>,
    tags: Vec<u8>,
    frame: SignedTxFrame,
    dispute_proof: Option<Vec<u8>>,
    safety: Option<Box<SafetyAction>>,
}

#[derive(Clone, Copy, Debug)]
pub struct SignedTxFrame {
    pub id: Hash,
    pub witness: Hash,
    pub sender: Hash,
    pub lane: u16,
    pub nonce: u64,
    pub exam: Option<(u8, u64)>,
    net: (u32, u32),
    pub valid_until: u64,
    correct_roles: bool,
}

impl<'a> SignedTx<'a> {
    pub fn read(input: &mut Reader<'a>, policy: AuthorityPolicy) -> Result<Self, Error> {
        Self::read_with_exam_attempts(input, policy, &mut Default::default())
    }

    /// Frame one transaction against the running limits of its block.
    pub fn read_with_exam_attempts(
        input: &mut Reader<'a>,
        policy: AuthorityPolicy,
        attempts: &mut nacre_rules::trials::ExamAttempts,
    ) -> Result<Self, Error> {
        let raw = input.remaining_bytes();
        let mut r = Reader::new(&raw[..raw.len().min(policy.large_tx_bytes)]);
        if u16::decode(&mut r)? != policy.transaction_version() {
            return Err(Error::InvalidValue("signed transaction version"));
        }
        let mut next = *attempts;
        let parsed = TxCore::read(&mut r, policy, &mut next)?;
        let correct_roles = parsed.correct_roles();
        let TxCore {
            net,
            sender: participant,
            sponsor,
            tip,
            valid_until,
            actions,
            ..
        } = parsed;
        let tags = actions.tags;
        let core = &raw[2..policy.large_tx_bytes.min(raw.len()) - r.remaining()];
        let sender = Proof::decode(&mut r)?;
        let payer = Option::<Proof>::decode(&mut r)?;
        let n = policy.large_tx_bytes.min(raw.len()) - r.remaining();
        if (n > policy.signed_tx_bytes && !matches!(tags.as_slice(), [53 | 55]))
            || (n > SAFETY_SIGNED_TX_BYTES && matches!(tags.as_slice(), [58 | 59]))
        {
            return Err(Error::InvalidValue("signed transaction length"));
        }
        let mut witness = WITNESS_BUNDLE_VERSION.to_vec();
        witness.extend_from_slice(&raw[2 + core.len()..n]);
        let frame = SignedTxFrame {
            id: h(HashContext::Tx, core),
            witness: h(HashContext::TxWitness, &witness),
            sender: participant.participant.account,
            lane: participant.participant.lane,
            nonce: participant.participant.nonce,
            exam: match &actions.native {
                Some(NativeAction::Seal(_)) => Some((56, 82)),
                Some(NativeAction::Open(open)) => Some((57, open.length as u64)),
                _ => None,
            },
            net,
            valid_until,
            correct_roles: (sponsor.is_some() == payer.is_some()) && correct_roles,
        };
        let wire = input.take(n)?;
        *attempts = next;
        let (dispute_proof, safety) = match actions.native {
            Some(NativeAction::Dispute(proof)) => (Some(proof), None),
            Some(NativeAction::Safety(action)) => (None, Some(action)),
            _ => (None, None),
        };
        Ok(Self {
            wire,
            core,
            tip,
            sender,
            payer,
            tags,
            frame,
            dispute_proof,
            safety,
        })
    }

    /// Return the original domain after checking the sender and witness framing.
    pub fn framed_domain(&self) -> Result<(u32, u32), Error> {
        if !self.frame.correct_roles {
            return Err(Error::InvalidValue("signed transaction roles"));
        }
        Ok(self.frame.net)
    }

    pub fn tags(&self) -> &[u8] {
        &self.tags
    }

    /// The ID and sender claimed by the framed bytes. Replay checks authority.
    pub fn identity(&self) -> (Hash, Hash) {
        (self.frame.id, self.frame.sender)
    }

    /// The witness list leaf, `H("tx-witness",WitnessBundle)`.
    pub fn witness_id(&self) -> Hash {
        self.frame.witness
    }

    pub fn dispute_proof(&self) -> Option<&[u8]> {
        self.dispute_proof.as_deref()
    }

    /// The statically framed 58 or 59 action under the safety profile.
    pub fn safety_action(&self) -> Option<&SafetyAction> {
        self.safety.as_deref()
    }

    /// The order key of the safety profile: sender bytes, numeric lane,
    /// numeric nonce, raw Tx ID.
    pub fn order_key(&self) -> (Hash, u16, u64, Hash) {
        (
            self.frame.sender,
            self.frame.lane,
            self.frame.nonce,
            self.frame.id,
        )
    }

    /// State-independent transaction checks for the authenticated sibling
    /// package. No nonce, balance, grant or transaction proof is executed.
    pub fn sibling_frame(&self, net: Net, height: u64) -> Result<SignedTxFrame, Error> {
        let frame = self.frame;
        if frame.net != (net.network_id(), net.fork_id())
            || frame.valid_until < height
            || !frame.correct_roles
            || (self.tags == [55] && (self.tip != 0 || frame.valid_until != height))
        {
            return Err(Error::InvalidValue("sibling transaction framing"));
        }
        Ok(frame)
    }
    pub fn request(&self, net: Net, base_rate: u128) -> TransactionRequest<'_> {
        TransactionRequest {
            net,
            base_rate,
            core: self.core,
            sender_proof: &self.sender,
            payer_proof: self.payer.as_ref(),
        }
    }
}
