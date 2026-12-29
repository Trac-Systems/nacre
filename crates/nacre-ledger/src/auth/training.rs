//! Read-only 06 registration, reveal, and sponsor authorization.
use nacre_codec::{Decode, Encode, Error, Hash, HashContext, Reader, h};
use nacre_crypto::{Net, SigningPurpose};

use crate::Ledger;

use super::{
    AccountSigningContext, AuthorityContent, AuthorityPolicy, Signer, TRAINING_PLEDGE,
    TrainingDelegationScope, transition::eligible_session,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrainingAttempt {
    pub net: Net,
    pub anchor: Hash,
    pub start: u64,
    pub trial: u64,
}

impl TrainingAttempt {
    fn read_domain<'a>(&self, core: &'a [u8], version: u16) -> Result<Reader<'a>, Error> {
        let mut reader = Reader::new(core);
        if u16::decode(&mut reader)? != version
            || u32::decode(&mut reader)? != self.net.network_id()
            || u32::decode(&mut reader)? != self.net.fork_id()
            || Hash::decode(&mut reader)? != self.anchor
            || u64::decode(&mut reader)? != self.start
            || u64::decode(&mut reader)? != self.trial
        {
            return Err(Error::InvalidValue("training attempt domain"));
        }
        Ok(reader)
    }
}

/// The exact admitted commitment authority, retaining the delegation for
/// comparison with the opening. The caller owns stamp, declaration, rules,
/// pool, admission priority, and payload validation (C06).
#[derive(Clone, Debug)]
pub struct VerifiedCommitment {
    attempt: TrainingAttempt,
    start_root: Hash,
    policy: AuthorityPolicy,
    id: Hash,
    author: Hash,
    payer: Hash,
    fee: u128,
    bounty: Option<Hash>,
    core: Vec<u8>,
    authority: AuthorityContent,
    sponsor: Option<AuthorityContent>,
    pledge: Option<PledgeAuthority>,
}

/// The author pledge of a Commitment 8 record and its separate authority
/// over the same commitment core: the author's Master rule or an author
/// session holding the training pledge permission.
#[derive(Clone, Debug)]
struct PledgeAuthority {
    deposit: u128,
    repair_only: bool,
    risk: AuthorityContent,
}

/// The Commitment 8 core ends in fee, deposit, repair_only and stamp.
const PLEDGED_TAIL: usize = 16 + 16 + 1 + 8;

impl VerifiedCommitment {
    pub fn id(&self) -> Hash {
        self.id
    }
    pub fn author(&self) -> Hash {
        self.author
    }
    pub fn payer(&self) -> Hash {
        self.payer
    }
    pub fn bounty(&self) -> Option<Hash> {
        self.bounty
    }
    pub fn fee(&self) -> u128 {
        self.fee
    }
    pub fn attempt(&self) -> TrainingAttempt {
        self.attempt
    }
    pub fn policy(&self) -> AuthorityPolicy {
        self.policy
    }
    pub fn start_root(&self) -> Hash {
        self.start_root
    }
    /// The signed author pledge principal under the safety profile.
    pub fn deposit(&self) -> Option<u128> {
        self.pledge.as_ref().map(|pledge| pledge.deposit)
    }
    pub fn repair_only(&self) -> Option<bool> {
        self.pledge.as_ref().map(|pledge| pledge.repair_only)
    }

    fn scope(&self) -> TrainingDelegationScope {
        TrainingDelegationScope {
            anchor: self.attempt.anchor,
            start: self.attempt.start,
            trial: self.attempt.trial,
            payer: self.payer,
            fee: self.fee,
            sponsored: self.payer != self.author,
        }
    }

    /// Reserve the signed fee on the start snapshot admission budget. Start
    /// that budget at a, process commitments in admission order,
    /// and discard it for a failed trial. The caller owns duplicate and
    /// region-lock checks and only calls this once for each admitted ID.
    pub fn reserve_fee(&self, budget: &mut Ledger, policy: AuthorityPolicy) -> Result<(), Error> {
        if policy != self.policy {
            return Err(Error::InvalidValue("commitment authority policy"));
        }
        self.debit(budget, self.attempt.start)
    }

    /// Recheck both signatures and the remaining budget at the carrying
    /// height. Revoked, expired and depleted winners retain their positions
    /// but pay nothing and cannot open.
    pub(crate) fn charge_at(&self, ledger: &mut Ledger, height: u64) -> Result<bool, Error> {
        if self.check_authority(ledger, height).is_err() {
            return Ok(false);
        }
        self.debit(ledger, height)?;
        Ok(true)
    }

    /// As [`Self::charge_at`] for a pledged enrollment: check the author's
    /// principal plus any self-paid fee, then debit only the fee and the
    /// session allowance. The enrollment holds the principal in space 29.
    pub(crate) fn charge_fee_at(&self, ledger: &mut Ledger, height: u64) -> Result<bool, Error> {
        if self.pledge.is_none() || self.check_authority(ledger, height).is_err() {
            return Ok(false);
        }
        let mut scratch = ledger.clone();
        scratch.debit(self.payer, self.fee)?;
        self.post_allowance(&mut scratch, height)?;
        *ledger = scratch;
        Ok(true)
    }

    fn check_authority(&self, ledger: &Ledger, height: u64) -> Result<(), Error> {
        // The pledge comes from the author's own spendable principal. A
        // distinct payer funds only the fee. Neither substitutes the other.
        let principal = self.deposit().unwrap_or(0);
        let own_fee = if self.payer == self.author {
            self.fee
        } else {
            0
        };
        let author_needs = principal
            .checked_add(own_fee)
            .ok_or(Error::InvalidValue("commitment funding overflow"))?;
        if ledger.spendable(self.author)? < author_needs
            || (self.payer != self.author && ledger.spendable(self.payer)? < self.fee)
        {
            return Err(Error::InvalidValue("commitment spendable funds"));
        }
        self.check_proofs(ledger, height, true)
    }

    fn signing_context(
        &self,
        purpose: SigningPurpose,
        account: Hash,
        core: &[u8],
    ) -> Result<AccountSigningContext, Error> {
        if self.policy.safety {
            AccountSigningContext::from_pledged_core(self.attempt.net, purpose, account, core)
        } else {
            AccountSigningContext::from_training_core(
                self.attempt.net,
                purpose,
                purpose.signer_role(),
                account,
                core,
                self.policy.training_version,
            )
        }
    }

    fn check_proofs(
        &self,
        ledger: &Ledger,
        height: u64,
        check_allowance: bool,
    ) -> Result<(), Error> {
        if let Some(sponsor) = &self.sponsor {
            self.signing_context(SigningPurpose::CommitPay, self.payer, &self.core)?
                .verify_master_authority(ledger, sponsor, self.policy.caps)?;
        }
        if let Some(pledge) = &self.pledge {
            // Mandatory even for a Master author. Only the author's Master
            // rule or an eligible author session holding the training pledge
            // permission fills this slot. Sponsor, delegate, recovery and
            // mining keys cannot.
            if let (Some(rule), Some(initial)) = (&self.authority.initial, &pledge.risk.initial)
                && rule != initial
            {
                return Err(Error::InvalidValue("pledge initial rule"));
            }
            let context =
                self.signing_context(SigningPurpose::SafetyPledge, self.author, &self.core)?;
            match pledge.risk.signer {
                Signer::Session { key_id } => {
                    let session = eligible_session(ledger, self.author, key_id, height)?;
                    if !session.grant.permits(TRAINING_PLEDGE) {
                        return Err(Error::InvalidValue("session pledge permission"));
                    }
                    if check_allowance
                        && self.session_pledge_debit(key_id, pledge.deposit)?
                            > session.remaining(height, [0; 32])?
                    {
                        return Err(Error::InvalidValue("session pledge allowance"));
                    }
                    context.verify_session_authority(
                        ledger,
                        &pledge.risk,
                        &session.grant.keys(self.author, key_id),
                        self.policy.caps,
                    )?;
                }
                _ => context.verify_master_authority(ledger, &pledge.risk, self.policy.caps)?,
            }
        }
        verify_author(
            ledger,
            height,
            self,
            SigningPurpose::CommitSign,
            &self.core,
            &self.authority,
            check_allowance,
        )
    }

    fn debit(&self, budget: &mut Ledger, height: u64) -> Result<(), Error> {
        let principal = self.deposit().unwrap_or(0);
        if self.fee == 0 && principal == 0 {
            return Ok(());
        }
        let mut scratch = budget.clone();
        // The principal leaves the author's spendable balance for the pledge.
        scratch.debit(self.author, principal)?;
        scratch.debit(self.payer, self.fee)?;
        self.post_allowance(&mut scratch, height)?;
        *budget = scratch;
        Ok(())
    }

    /// The gross NACRE debit a session pledge by `key_id` adds to that
    /// session's ring: the pledge principal, plus the fee when the same
    /// session also signs the self-paid commitment.
    fn session_pledge_debit(&self, key_id: u32, deposit: u128) -> Result<u128, Error> {
        let fee =
            if self.payer == self.author && self.authority.signer == (Signer::Session { key_id }) {
                self.fee
            } else {
                0
            };
        deposit
            .checked_add(fee)
            .ok_or(Error::InvalidValue("session pledge allowance overflow"))
    }

    /// Post the session allowance for a previously verified commitment in
    /// admission order on the budget copy. Funds and the signed fee formula
    /// are checked by the monetary admission journal, which owns dedup. A
    /// session pledge posts its principal as a gross debit on its own ring,
    /// a Master pledge never enters a ring.
    fn post_allowance(&self, ledger: &mut Ledger, height: u64) -> Result<(), Error> {
        if self.payer == self.author
            && let Signer::Session { key_id } = self.authority.signer
        {
            let mut session = eligible_session(ledger, self.author, key_id, height)?;
            if !session.grant.permits(48) {
                return Err(Error::InvalidValue("session commitment permission"));
            }
            session.debit(height, [0; 32], self.fee, 0)?;
            ledger.write_session(self.author, key_id, session, true)?;
        }
        if let Some(pledge) = &self.pledge
            && let Signer::Session { key_id } = pledge.risk.signer
        {
            let mut session = eligible_session(ledger, self.author, key_id, height)?;
            if !session.grant.permits(TRAINING_PLEDGE) {
                return Err(Error::InvalidValue("session pledge permission"));
            }
            session.debit(height, [0; 32], pledge.deposit, 0)?;
            ledger.write_session(self.author, key_id, session, true)?;
        }
        Ok(())
    }
}

fn verify_author(
    ledger: &Ledger,
    height: u64,
    commitment: &VerifiedCommitment,
    purpose: SigningPurpose,
    core: &[u8],
    authority: &AuthorityContent,
    check_allowance: bool,
) -> Result<(), Error> {
    let policy = commitment.policy;
    let author = commitment.author;
    let scope = commitment.scope();
    let context = commitment.signing_context(purpose, author, core)?;
    match authority.signer {
        Signer::Master => context.verify_master_authority(ledger, authority, policy.caps),
        Signer::Session { key_id } => {
            let session = eligible_session(ledger, author, key_id, height)?;
            let permission = if purpose == SigningPurpose::CommitSign {
                48
            } else {
                49
            };
            if !session.grant.permits(permission) {
                return Err(Error::InvalidValue("session training permission"));
            }
            if purpose == SigningPurpose::CommitSign
                && check_allowance
                && scope.payer == author
                && scope.fee > session.remaining(height, [0; 32])?
            {
                return Err(Error::InvalidValue("session commitment allowance"));
            }
            context.verify_session_authority(
                ledger,
                authority,
                &session.grant.keys(author, key_id),
                policy.caps,
            )
        }
        Signer::TrainingDelegate { .. } => {
            context.verify_training_delegate_slots(ledger, authority, scope, policy.caps)
        }
        Signer::Recovery => Err(Error::InvalidValue("training recovery signer")),
    }
}

/// Verify a canonical commitment core and its author and optional sponsor
/// against the registration snapshot at a without modifying accounts or grants.
/// The commitment decoder handles the declaration and remaining core fields.
pub fn verify_commitment(
    parent: &Ledger,
    attempt: TrainingAttempt,
    core: &[u8],
    authority: &AuthorityContent,
    sponsor: Option<&AuthorityContent>,
    policy: AuthorityPolicy,
) -> Result<VerifiedCommitment, Error> {
    if core.len() > policy.commit_bytes || policy.safety {
        return Err(Error::InvalidValue("commitment size"));
    }
    let mut reader = attempt.read_domain(core, policy.training_version.wire_version())?;
    reader.take(64)?; // Rules and pool IDs, checked by C06.
    let author = Hash::decode(&mut reader)?;
    let payer = Hash::decode(&mut reader)?;
    reader.take(32)?; // hidden opening.
    let bounty = Option::<Hash>::decode(&mut reader)?;
    Option::<Hash>::decode(&mut reader)?; // expected model.
    if reader.remaining() < 24 || (payer != author) != sponsor.is_some() {
        return Err(Error::InvalidValue("commitment fee authorization"));
    }
    // The canonical core ends in fixed fee:u128 and stamp:u64.
    let fee = u128::from_le_bytes(
        core[core.len() - 24..core.len() - 8]
            .try_into()
            .expect("fee width"),
    );
    let author_wire = authority.to_nbe(policy.caps)?;
    let sponsor_wire = sponsor
        .map(|sponsor| sponsor.to_nbe(policy.caps))
        .transpose()?;
    let overhead = core.len() + 1;
    if let Some(rule) = &authority.initial {
        policy.validate_rule_with_commitment(
            rule,
            overhead + sponsor_wire.as_ref().map_or(0, Vec::len),
        )?;
    }
    if let Some(rule) = sponsor.and_then(|sponsor| sponsor.initial.as_ref()) {
        policy.validate_rule_with_commitment(rule, overhead + author_wire.len())?;
    }
    let mut signed = core.to_vec();
    signed.extend_from_slice(&author_wire);
    if let Some(wire) = sponsor_wire {
        1u8.encode(&mut signed);
        signed.extend_from_slice(&wire);
    } else {
        0u8.encode(&mut signed);
    }
    if signed.len() > policy.commit_bytes {
        return Err(Error::InvalidValue("commitment size"));
    }
    let verified = VerifiedCommitment {
        attempt,
        start_root: parent.root(),
        policy,
        id: h(HashContext::Commit, &signed),
        author,
        payer,
        fee,
        bounty,
        core: core.to_vec(),
        authority: authority.clone(),
        sponsor: sponsor.cloned(),
        pledge: None,
    };
    verified.check_authority(parent, attempt.start)?;
    Ok(verified)
}

/// Verify a Commitment 8 core under the safety profile at the registration
/// snapshot: the author commit-sign authority, a distinct payer's Master
/// commit-pay and the author's separate Master safety-pledge over the same
/// core, each counted independently. Funds for the pledge come from the
/// author's spendable principal, for the fee from the payer.
pub fn verify_pledged_commitment(
    parent: &Ledger,
    attempt: TrainingAttempt,
    core: &[u8],
    authority: &AuthorityContent,
    sponsor: Option<&AuthorityContent>,
    risk: &AuthorityContent,
    policy: AuthorityPolicy,
) -> Result<VerifiedCommitment, Error> {
    if !policy.safety || core.len() > policy.commit_bytes {
        return Err(Error::InvalidValue("commitment size"));
    }
    let mut reader = attempt.read_domain(core, policy.training_wire_version())?;
    reader.take(64)?; // Rules and pool IDs, checked by the admission rules.
    let author = Hash::decode(&mut reader)?;
    let payer = Hash::decode(&mut reader)?;
    reader.take(32)?; // hidden opening.
    let bounty = Option::<Hash>::decode(&mut reader)?;
    Option::<Hash>::decode(&mut reader)?; // expected model.
    if reader.remaining() < PLEDGED_TAIL || (payer != author) != sponsor.is_some() {
        return Err(Error::InvalidValue("commitment fee authorization"));
    }
    let tail = &core[core.len() - PLEDGED_TAIL..];
    let fee = u128::from_le_bytes(tail[..16].try_into().expect("fee width"));
    let deposit = u128::from_le_bytes(tail[16..32].try_into().expect("deposit width"));
    let repair_only = bool::decode(&mut Reader::new(&tail[32..33]))?;
    let author_wire = authority.to_nbe(policy.caps)?;
    let sponsor_wire = sponsor
        .map(|sponsor| sponsor.to_nbe(policy.caps))
        .transpose()?;
    let risk_wire = risk.to_nbe(policy.caps)?;
    let sponsor_len = sponsor_wire.as_ref().map_or(0, Vec::len);
    let overhead = core.len() + 1;
    for (rule, others) in [
        (authority.initial.as_ref(), sponsor_len + risk_wire.len()),
        (
            sponsor.and_then(|sponsor| sponsor.initial.as_ref()),
            author_wire.len() + risk_wire.len(),
        ),
        (risk.initial.as_ref(), author_wire.len() + sponsor_len),
    ] {
        if let Some(rule) = rule {
            policy.validate_rule_with_commitment(rule, overhead + others)?;
        }
    }
    let mut signed = core.to_vec();
    signed.extend_from_slice(&author_wire);
    if let Some(wire) = sponsor_wire {
        1u8.encode(&mut signed);
        signed.extend_from_slice(&wire);
    } else {
        0u8.encode(&mut signed);
    }
    signed.extend_from_slice(&risk_wire);
    if signed.len() > policy.commit_bytes {
        return Err(Error::InvalidValue("commitment size"));
    }
    let verified = VerifiedCommitment {
        attempt,
        start_root: parent.root(),
        policy,
        id: h(HashContext::Commit, &signed),
        author,
        payer,
        fee,
        bounty,
        core: core.to_vec(),
        authority: authority.clone(),
        sponsor: sponsor.cloned(),
        pledge: Some(PledgeAuthority {
            deposit,
            repair_only,
            risk: risk.clone(),
        }),
    };
    verified.check_authority(parent, attempt.start)?;
    Ok(verified)
}

/// Check the opening against the admitted signed ID and the pre-Tx ledger
/// after all admission debits at h, including exact equality of delegation, delegate key and initial
/// rule when either record uses TrainingDelegate. No second allowance debit.
pub fn verify_reveal(
    current: &Ledger,
    height: u64,
    commit: &VerifiedCommitment,
    core: &[u8],
    authority: &AuthorityContent,
    policy: AuthorityPolicy,
) -> Result<(), Error> {
    if policy != commit.policy
        || core.len() > policy.reveal_bytes
        || core.len() + authority.to_nbe(policy.caps)?.len() > policy.reveal_bytes
    {
        return Err(Error::InvalidValue("reveal policy or size"));
    }
    let mut reader = commit
        .attempt
        .read_domain(core, policy.training_wire_version())?;
    if height < commit.attempt.start
        || Hash::decode(&mut reader)? != commit.id
        || Hash::decode(&mut reader)? != commit.author
        || reader.remaining() != 108
    {
        return Err(Error::InvalidValue("reveal commitment or parent"));
    }
    if (matches!(commit.authority.signer, Signer::TrainingDelegate { .. })
        || matches!(authority.signer, Signer::TrainingDelegate { .. }))
        && (commit.authority.signer != authority.signer
            || commit.authority.initial != authority.initial)
    {
        return Err(Error::InvalidValue("reveal delegation mismatch"));
    }
    if let Some(rule) = &authority.initial {
        policy.validate_rule(rule)?;
    }
    commit.check_proofs(current, height, false)?;
    verify_author(
        current,
        height,
        commit,
        SigningPurpose::RevealSign,
        core,
        authority,
        false,
    )
}
