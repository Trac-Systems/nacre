//! Prepare an inert obligation for the trusted private journal.

use std::{collections::BTreeMap, io::Write};

use nacre_codec::{Decode, Hash, HashContext, Reader, h};
use nacre_crypto::Net;
use nacre_edit::{Declaration, EditPayload, Limits};
use nacre_ledger::{AuthorityContent, AuthorityPolicy, Ledger, TrainingAttempt, verify_commitment};
use nacre_order::node::{ParentStatus, TrainingResult};
use nacre_rules::{
    PledgedCore,
    admission::{
        AdmissionError, CommitmentCore, RegistrationCandidate, RegistrationParameters,
        RegistrationStart, check_registration_groups, stamp_passes,
    },
    capacity::ScaledLimit,
    trials::{TrainingContext, TrainingVersion, hiding_preimage_for},
};
use nacre_store::Release;

pub(crate) const PROTECTED_HEADER: u64 = 32 + 8;

/// Check the detached length before host conversions or allocations. The
/// package carries the body and all detached payloads in a single u64 count.
pub(crate) fn check_payload_size(
    length: u64,
    limits: &Limits,
    listed_payload_bytes: u128,
    body_bytes: u64,
) -> nacre_edit::Result<u64> {
    let excess = nacre_edit::Error::Limit("payload bytes");
    let total = listed_payload_bytes
        .checked_add(u128::from(length))
        .ok_or(nacre_edit::Error::Limit("payload bytes"))?;
    if u128::from(length) > limits.payload_bytes || total > limits.block_payload_bytes {
        return Err(excess);
    }
    if u64::try_from(total)
        .ok()
        .and_then(|total| total.checked_add(body_bytes))
        .is_none()
    {
        return Err(excess);
    }
    protected_length(length)
}

pub(crate) fn protected_length(length: u64) -> nacre_edit::Result<u64> {
    length
        .checked_add(PROTECTED_HEADER)
        .ok_or(nacre_edit::Error::Limit("payload bytes"))
}

/// Working set for a sized decode and derivation of its declaration. Value
/// arrays occupy their encoded word width. Reserve operation and declaration
/// metadata separately because small operations can expand when decoded.
pub(crate) fn payload_workspace(length: u64, limits: &Limits) -> nacre_edit::Result<u64> {
    let rows = limits.operations.min(u128::from(length));
    let metadata = rows * (size_of::<nacre_edit::Op>() + 2 * size_of::<nacre_edit::Use>()) as u128;
    let bytes = u128::from(length) * 2 + metadata + limits.recipe_bytes.min(u128::from(length));
    u64::try_from(bytes).map_err(|_| nacre_edit::Error::Limit("allocation"))
}

#[derive(Debug)]
pub(crate) enum Error {
    Unavailable,
    Window,
    Scope,
    Payload,
    Terms,
    Funds,
    Confirmation(Confirmation),
    StampDeadline,
    StampExhausted,
    WorkAllowance,
    OpeningAllowance,
    Randomness,
    Registration(AdmissionError),
    Wire(nacre_codec::Error),
    Edit(nacre_edit::Error),
    Storage(std::io::ErrorKind),
}

impl From<nacre_codec::Error> for Error {
    fn from(error: nacre_codec::Error) -> Self {
        Self::Wire(error)
    }
}

impl From<nacre_edit::Error> for Error {
    fn from(error: nacre_edit::Error) -> Self {
        Self::Edit(error)
    }
}

impl From<AdmissionError> for Error {
    fn from(error: AdmissionError) -> Self {
        Self::Registration(error)
    }
}

/// Inputs from the checked trial owner, including the ledger after the
/// opening events at a and the pre-registration ledger at the carrying
/// height. The host keeps these pinned through durable publication.
pub(crate) struct Checked<'a> {
    pub anchor: Release,
    pub start: RegistrationStart,
    pub carrying_height: u64,
    pub rules: Hash,
    pub pool: Hash,
    pub parameters: RegistrationParameters,
    pub edit: &'a Limits,
    pub authority: AuthorityPolicy,
    pub opening_ledger: &'a Ledger,
    pub carrying_ledger: &'a Ledger,
    /// Other records in the same proposed registration group, in wire order.
    pub group: &'a [RegistrationCandidate<'a>],
}

#[derive(Clone, Copy)]
pub(crate) struct Proposal {
    pub author: Hash,
    pub payer: Hash,
    pub bounty: Option<Hash>,
    pub expected: Option<Hash>,
    pub rebase: bool,
    /// The author pledge of a Commitment 8 record under the safety profile.
    pub pledge: Option<PledgeTerms>,
}

/// The signed pledge terms: the full author pledge and the repair bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PledgeTerms {
    pub deposit: u128,
    pub repair_only: bool,
}

impl Proposal {
    pub(crate) fn new(author: Hash) -> Self {
        Self {
            author,
            payer: author,
            bounty: None,
            expected: None,
            rebase: false,
            pledge: None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FeeClass {
    WorkOnly,
    Paid,
}

/// Base units at risk from the exact registration under review.
#[derive(Clone, Copy)]
pub(crate) struct BurnReview {
    pub(crate) if_registered: u128,
    pub(crate) if_skipped: u128,
    pub(crate) refund_on_omission: u128,
}

impl BurnReview {
    pub(crate) fn new(fee: u128) -> Self {
        Self {
            if_registered: fee,
            if_skipped: 0,
            refund_on_omission: 0,
        }
    }
}

/// One checked branch's burns for the distinct registrations in a group.
#[derive(Default)]
pub(crate) struct GroupBurn {
    pub(crate) registered: u128,
    pub(crate) live: u64,
    pub(crate) possible: u128,
    pub(crate) mismatch: u128,
}

impl GroupBurn {
    pub(crate) fn from_registrations<'a>(
        registrations: impl IntoIterator<Item = &'a ParentStatus>,
    ) -> Option<Self> {
        let mut group = Self::default();
        let mut seen = std::collections::BTreeSet::new();
        for status in registrations {
            let registration = status.registration;
            if !seen.insert(registration.id) {
                continue;
            }
            group.registered = group.registered.checked_add(registration.fee)?;
            group.live += u64::from(status.attempt == TrainingResult::Live);
            match status.link() {
                "parent-result" => group.mismatch = group.mismatch.checked_add(registration.fee)?,
                "independent" | "waiting" if status.occupied() => {
                    group.possible = group.possible.checked_add(registration.fee)?;
                }
                _ => {}
            }
        }
        Some(group)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Confirmation {
    Record,
    Prediction,
    PositionZero,
    Rebase,
    Sponsor,
}

/// The journal owner supplies the exact cost of the opening. The cost
/// type travels unchanged through approval and the durable handoff.
pub(crate) struct OpeningPlan<C> {
    pub expiry: u64,
    pub cost: C,
}

pub(crate) struct Allowance {
    /// Caller allowance for processing the input bytes and group entries.
    pub input: u128,
    /// Caller allowance for stamping attempts on the reviewed core.
    pub stamps: u64,
    /// Optional deadline set by the owner from its remaining device time.
    pub deadline: Option<std::time::Instant>,
}

/// All confirmations and the authorization callback see the same finished
/// core. The salt and private payload bytes are absent from this view.
pub(crate) struct Review<'a, C> {
    pub start: RegistrationStart,
    pub carrying_height: u64,
    pub core: CommitmentCore<'a>,
    pub core_bytes: &'a [u8],
    pub payload_id: Hash,
    pub payload_bytes: u64,
    pub rebase: bool,
    pub stamp_bits: u32,
    pub fee_class: FeeClass,
    pub opening: &'a OpeningPlan<C>,
}

impl<C> Review<'_, C> {
    pub(crate) fn burn(&self) -> BurnReview {
        BurnReview::new(self.core.fee)
    }
}

/// Secret material is exposed only to the trusted protected journal.
/// This record has no send or public reference method.
pub(crate) struct PrivateRecord<'a, C> {
    pub id: Hash,
    pub signed: &'a [u8],
    pub approved: &'a Review<'a, C>,
    pub status: Status,
    payload: &'a [u8],
    salt: &'a Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Prepared,
}

impl<C> PrivateRecord<'_, C> {
    /// Feed the protected material to the journal's sealing writer. The
    /// framing is salt, exact payload length and immutable payload bytes.
    pub(crate) fn write_opening(&self, mut sealed: impl Write) -> Result<(), Error> {
        sealed
            .write_all(self.salt)
            .and_then(|()| sealed.write_all(&self.approved.payload_bytes.to_le_bytes()))
            .and_then(|()| sealed.write_all(self.payload))
            .map_err(|error| Error::Storage(error.kind()))
    }
}

struct Salt(Hash);

impl Drop for Salt {
    fn drop(&mut self) {
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Ready {
    pub signed_id: Hash,
}

pub(crate) trait ProtectedJournal<C> {
    /// Durably prepare an inert record together with the verified budget hold
    /// for this signed ID, through b. The owner checks the original grant,
    /// live allowance and expiry. A partial write cannot become sendable.
    fn persist(&mut self, record: PrivateRecord<'_, C>) -> Result<(), Error>;
}

impl Checked<'_> {
    fn attempt(&self) -> Result<TrainingAttempt, Error> {
        let start = self.start;
        let heights = start.heights;
        let context = start.context;
        if heights.start != context.start
            || self.anchor.point.height.checked_add(1) != Some(heights.start)
            || self.anchor.block_id != context.anchor
            || (self.anchor.network.id(), self.anchor.fork) != context.net
            || heights.close < heights.start
            || heights.draw_input <= heights.close
            || heights.buried < heights.draw_input
            || heights.buried.checked_add(1) != Some(heights.first_use)
            || heights.first_use > heights.landing
        {
            return Err(Error::Scope);
        }
        if !heights.registers(self.carrying_height) {
            return Err(Error::Window);
        }
        Ok(TrainingAttempt {
            net: Net::new(context.net.0, context.net.1).map_err(|_| Error::Scope)?,
            anchor: context.anchor,
            start: context.start,
            trial: context.trial,
        })
    }

    fn record_limit(&self) -> ScaledLimit {
        ScaledLimit::new(self.parameters.record_bytes, self.start.frozen.registration)
    }

    fn check_funds(&self, payer: Hash, fee: u128) -> Result<(), Error> {
        for ledger in [self.opening_ledger, self.carrying_ledger] {
            if ledger.spendable(payer)? < fee {
                return Err(Error::Funds);
            }
        }
        Ok(())
    }

    /// The pledge principal comes from the author's own spendable balance.
    /// A distinct payer funds only the fee.
    fn check_pledge_funds(
        &self,
        proposal: &Proposal,
        deposit: u128,
        fee: u128,
    ) -> Result<(), Error> {
        let own_fee = if proposal.payer == proposal.author {
            fee
        } else {
            0
        };
        let principal = deposit.checked_add(own_fee).ok_or(Error::Funds)?;
        self.check_funds(proposal.author, principal)?;
        if proposal.payer != proposal.author {
            self.check_funds(proposal.payer, fee)?;
        }
        Ok(())
    }

    fn check_group(&self, entry: RegistrationCandidate<'_>) -> Result<(), Error> {
        // The producer supplies only the bounded group for (height, start).
        // Insert in canonical order and use the ordinary framing/count owner.
        if self
            .group
            .iter()
            .any(|other| other.core.context != self.start.context)
        {
            return Err(Error::Scope);
        }
        let index = self
            .group
            .partition_point(|other| other.signed < entry.signed);
        let mut group = Vec::new();
        group
            .try_reserve_exact(
                self.group
                    .len()
                    .checked_add(1)
                    .ok_or(Error::WorkAllowance)?,
            )
            .map_err(|_| Error::WorkAllowance)?;
        group.extend_from_slice(&self.group[..index]);
        group.push(entry);
        group.extend_from_slice(&self.group[index..]);
        let starts = BTreeMap::from([(self.start.heights.start, self.start)]);
        check_registration_groups(self.parameters, self.carrying_height, &starts, &group)?;
        Ok(())
    }
}

impl Allowance {
    fn charge_input(&mut self, parts: &[u128]) -> Result<(), Error> {
        let cost = parts
            .iter()
            .try_fold(0u128, |total, length| total.checked_add(*length))
            .ok_or(Error::WorkAllowance)?;
        self.input = self.input.checked_sub(cost).ok_or(Error::WorkAllowance)?;
        Ok(())
    }

    fn stamp(&mut self, core: &mut [u8], bits: u32, mut nonce: u64) -> Result<u64, Error> {
        let offset = core.len() - size_of::<u64>();
        loop {
            if self
                .deadline
                .is_some_and(|end| std::time::Instant::now() >= end)
            {
                return Err(Error::StampDeadline);
            }
            self.stamps = self.stamps.checked_sub(1).ok_or(Error::StampExhausted)?;
            core[offset..].copy_from_slice(&nonce.to_le_bytes());
            if stamp_passes(core, bits) {
                return Ok(nonce);
            }
            nonce = nonce.checked_add(1).ok_or(Error::StampExhausted)?;
        }
    }
}

/// The authorization provider returns complete signed bytes for exactly the
/// approved core. Its output and any fixture bytes use the same decoder.
/// The caller limits its own signing and storage resources independently.
#[allow(
    clippy::too_many_arguments,
    reason = "The inert host injects its independent owners"
)]
pub(crate) fn prepare<C>(
    checked: &Checked<'_>,
    proposal: Proposal,
    payload: &[u8],
    opening: OpeningPlan<C>,
    allowance: &mut Allowance,
    confirm: impl FnMut(Confirmation, &Review<'_, C>) -> bool,
    authorize: impl FnOnce(&Review<'_, C>) -> Result<Vec<u8>, Error>,
    journal: &mut impl ProtectedJournal<C>,
) -> Result<Ready, Error> {
    prepare_with_salt(
        checked,
        proposal,
        payload,
        opening,
        allowance,
        confirm,
        authorize,
        journal,
        |bytes| getrandom::fill(bytes).map_err(|_| Error::Randomness),
    )
}

/// A v6 (or frozen v7) record prepared at a checked head with a fresh
/// secret salt, stamped and waiting for the isolated signer's authority
/// over exactly [`Self::core_bytes`]. The salt and the
/// payload stay with the protected journal; only the public core is shown.
pub(crate) struct Unsigned {
    pub start: RegistrationStart,
    pub carrying_height: u64,
    pub payload_id: Hash,
    pub payload_bytes: u64,
    pub rebase: bool,
    pub stamp_bits: u32,
    pub fee_class: FeeClass,
    pub fee: u128,
    pub stamp: u64,
    pub author: Hash,
    pub payer: Hash,
    core_bytes: Vec<u8>,
    salt: Salt,
}

impl Unsigned {
    /// The exact core the signer authorizes.
    pub(crate) fn core_bytes(&self) -> &[u8] {
        &self.core_bytes
    }

    pub(crate) fn opening_header(&self) -> nacre_crypto::Secret<[u8; PROTECTED_HEADER as usize]> {
        let mut header = [0; PROTECTED_HEADER as usize];
        header[..32].copy_from_slice(&self.salt.0);
        header[32..].copy_from_slice(&self.payload_bytes.to_le_bytes());
        nacre_crypto::Secret::from_owned(header)
    }

    /// The protected framing for the journal: salt, exact payload length
    /// and the payload bytes, as [`PrivateRecord::write_opening`] writes it.
    pub(crate) fn write_opening(
        &self,
        payload: &[u8],
        mut sealed: impl Write,
    ) -> Result<(), Error> {
        if u64::try_from(payload.len()).ok() != Some(self.payload_bytes) {
            return Err(Error::Payload);
        }
        protected_length(self.payload_bytes)?;
        sealed
            .write_all(self.opening_header().expose())
            .and_then(|()| sealed.write_all(payload))
            .map_err(|error| Error::Storage(error.kind()))
    }
}

/// Prepare the record up to the signature: the checked trial scope, the
/// payload's declaration and terms, live funds, a fresh salt and its hiding
/// binding, the record bound and the stamp. The node runs this for
/// `work/commit-prepare`.
pub(crate) fn prepare_unsigned(
    checked: &Checked<'_>,
    proposal: Proposal,
    payload: &[u8],
    allowance: &mut Allowance,
) -> Result<Unsigned, Error> {
    unsigned_with_salt(checked, proposal, payload, allowance, |bytes| {
        getrandom::fill(bytes).map_err(|_| Error::Randomness)
    })
}

fn unsigned_with_salt(
    checked: &Checked<'_>,
    proposal: Proposal,
    payload: &[u8],
    allowance: &mut Allowance,
    random: impl FnOnce(&mut Hash) -> Result<(), Error>,
) -> Result<Unsigned, Error> {
    checked.attempt()?;
    let payload_bytes = u64::try_from(payload.len()).map_err(|_| Error::Payload)?;
    check_payload_size(payload_bytes, checked.edit, 0, 0)?;
    allowance.charge_input(&[checked.group.len() as u128])?;
    let group_bytes = checked.group.iter().try_fold(0u128, |sum, other| {
        sum.checked_add(other.signed.len() as u128)
            .ok_or(Error::WorkAllowance)
    })?;
    allowance.charge_input(&[payload_bytes.into(), group_bytes])?;
    let edit = EditPayload::read_sized(payload, payload_bytes, checked.edit)?;
    if edit.rebase != proposal.rebase {
        return Err(Error::Payload);
    }
    let payload_id = h(HashContext::EditPayload, payload);
    let declaration = edit.declaration(checked.anchor.point.height, checked.edit)?;
    let (fee, bits) = checked.parameters.terms(
        checked.start.context,
        declaration.uses.len() as u128,
        !declaration.changes.is_empty(),
    )?;
    let fee_class = if checked.start.context.start <= checked.parameters.maturity
        || checked.start.context.trial >= checked.parameters.free_trial
    {
        FeeClass::WorkOnly
    } else {
        FeeClass::Paid
    };
    let pledge = match (checked.authority.safety, proposal.pledge) {
        (true, Some(pledge)) => {
            checked.check_pledge_funds(&proposal, pledge.deposit, fee)?;
            Some(pledge)
        }
        (false, None) => {
            checked.check_funds(proposal.payer, fee)?;
            None
        }
        _ => return Err(Error::Terms),
    };
    let declared = declaration.encode(checked.edit)?;
    let mut salt = Salt([0; 32]);
    random(&mut salt.0)?;
    let context = checked.start.context;
    // The trial's frozen authority policy selects the training grammar.
    let version = checked.authority.training_version;
    let wire_version = checked.authority.training_wire_version();
    let hidden = hidden(
        context,
        proposal.author,
        &salt,
        payload_id,
        version,
        wire_version,
    );
    let core = CommitmentCore {
        context,
        rules: checked.rules,
        pool: checked.pool,
        author: proposal.author,
        payer: proposal.payer,
        hidden,
        bounty: proposal.bounty,
        expected: proposal.expected,
        declaration: &declared,
        fee,
        stamp: 0,
    };
    let mut core_bytes = match pledge {
        Some(pledge) => PledgedCore {
            context,
            rules: core.rules,
            pool: core.pool,
            author: core.author,
            payer: core.payer,
            hidden,
            bounty: core.bounty,
            expected: core.expected,
            declaration: &declared,
            fee,
            deposit: pledge.deposit,
            repair_only: pledge.repair_only,
            stamp: 0,
        }
        .wire(),
        None => core.wire_for(version),
    };
    if !checked.record_limit().allows(core_bytes.len() as u128) {
        return Err(AdmissionError::Bounds.into());
    }
    let stamp = allowance.stamp(&mut core_bytes, bits, 0)?;
    Ok(Unsigned {
        start: checked.start,
        carrying_height: checked.carrying_height,
        payload_id,
        payload_bytes,
        rebase: declaration.rebase,
        stamp_bits: bits,
        fee_class,
        fee,
        stamp,
        author: proposal.author,
        payer: proposal.payer,
        core_bytes,
        salt,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "The inert host injects its independent owners"
)]
fn prepare_with_salt<C>(
    checked: &Checked<'_>,
    proposal: Proposal,
    payload: &[u8],
    opening: OpeningPlan<C>,
    allowance: &mut Allowance,
    mut confirm: impl FnMut(Confirmation, &Review<'_, C>) -> bool,
    authorize: impl FnOnce(&Review<'_, C>) -> Result<Vec<u8>, Error>,
    journal: &mut impl ProtectedJournal<C>,
    random: impl FnOnce(&mut Hash) -> Result<(), Error>,
) -> Result<Ready, Error> {
    let attempt = checked.attempt()?;
    if opening.expiry <= checked.start.heights.landing {
        return Err(Error::OpeningAllowance);
    }
    // A pledged record is prepared unsigned for the isolated signer, whose
    // review shows the pledge and its separate Master signature.
    if checked.authority.safety {
        return Err(Error::Terms);
    }
    let unsigned = unsigned_with_salt(checked, proposal, payload, allowance, random)?;
    let version = checked.authority.training_version;
    // The review borrows its declaration from the stamped core itself.
    let mut reader = Reader::new(&unsigned.core_bytes);
    let core = CommitmentCore::decode_prefix_for(&mut reader, version, |r| {
        Declaration::decode_registration_from(r, checked.edit)?;
        Ok::<(), Error>(())
    })?;
    if reader.remaining() != 0 {
        return Err(Error::Terms);
    }
    let review = Review {
        start: checked.start,
        carrying_height: checked.carrying_height,
        core,
        core_bytes: &unsigned.core_bytes,
        payload_id: unsigned.payload_id,
        payload_bytes: unsigned.payload_bytes,
        rebase: unsigned.rebase,
        stamp_bits: unsigned.stamp_bits,
        fee_class: unsigned.fee_class,
        opening: &opening,
    };
    for (required, action) in [
        (true, Confirmation::Record),
        (proposal.expected.is_some(), Confirmation::Prediction),
        (proposal.expected.is_some(), Confirmation::PositionZero),
        (proposal.rebase, Confirmation::Rebase),
        (proposal.payer != proposal.author, Confirmation::Sponsor),
    ] {
        if required && !confirm(action, &review) {
            return Err(Error::Confirmation(action));
        }
    }
    let signed = authorize(&review)?;
    allowance.charge_input(&[signed.len() as u128])?;
    let id = verify_signed(checked, attempt, &review, &signed)?;
    journal.persist(PrivateRecord {
        id,
        signed: &signed,
        approved: &review,
        status: Status::Prepared,
        payload,
        salt: &unsigned.salt.0,
    })?;
    Ok(Ready { signed_id: id })
}

fn hidden(
    context: TrainingContext,
    author: Hash,
    salt: &Salt,
    payload: Hash,
    version: TrainingVersion,
    wire_version: u16,
) -> Hash {
    let mut preimage = hiding_preimage_for(context, author, salt.0, payload, version);
    // The domain begins with the record version, 8 under the safety profile.
    preimage[..2].copy_from_slice(&wire_version.to_le_bytes());
    let digest = h(HashContext::CommitHide, &preimage);
    preimage.fill(0);
    std::hint::black_box(&mut preimage);
    digest
}

fn verify_signed<C>(
    checked: &Checked<'_>,
    attempt: TrainingAttempt,
    approved: &Review<'_, C>,
    signed: &[u8],
) -> Result<Hash, Error> {
    let limit = checked.record_limit();
    if !limit.allows(signed.len() as u128) {
        return Err(AdmissionError::Bounds.into());
    }
    let mut reader = Reader::new(signed);
    let mut declaration = None;
    let version = checked.authority.training_version;
    let core = CommitmentCore::decode_prefix_for(&mut reader, version, |r| {
        declaration = Some(Declaration::decode_registration_from(r, checked.edit)?);
        Ok::<(), Error>(())
    })?;
    let wire = &signed[..signed.len() - reader.remaining()];
    if core != approved.core || wire != approved.core_bytes {
        return Err(Error::Terms);
    }
    let mut policy = checked.authority;
    policy.commit_bytes = usize::try_from(limit.charge_limit()).unwrap_or(usize::MAX);
    let authority = AuthorityContent::read(&mut reader, policy.caps)?;
    let sponsor = bool::decode(&mut reader)?
        .then(|| AuthorityContent::read(&mut reader, policy.caps))
        .transpose()?;
    if reader.remaining() != 0 {
        return Err(nacre_codec::Error::TrailingBytes(reader.remaining()).into());
    }
    let declaration = declaration.expect("decoded declaration");
    let uses = declaration.uses.len() as u128;
    let structural = !declaration.changes.is_empty();
    let (fee, bits) = checked
        .parameters
        .terms(checked.start.context, uses, structural)?;
    if core.fee != fee || approved.stamp_bits != bits || !stamp_passes(wire, bits) {
        return Err(Error::Terms);
    }
    checked.check_group(RegistrationCandidate {
        signed,
        core,
        uses,
        structural,
    })?;
    let verified = verify_commitment(
        checked.opening_ledger,
        attempt,
        wire,
        &authority,
        sponsor.as_ref(),
        policy,
    )?;
    let id = verified.id();
    if id != h(HashContext::Commit, signed) {
        return Err(Error::Terms);
    }
    Ok(id)
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        cell::RefCell,
        fs::{self, DirBuilder, File, OpenOptions},
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        path::PathBuf,
    };

    use nacre_codec::Encode;
    use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
    use nacre_edit::{Kind, Op, Origin, Recipe, Region, Span};
    use nacre_ledger::{Account, AuthRule, LedgerKey, LedgerLeaf, Proof, Signer};
    use nacre_rules::{capacity::Exponents, trials::TrialParameters};
    use nacre_store::Point;

    use super::*;

    const NET: (u32, u32) = (400, 7);
    const ANCHOR: Hash = [12; 32];
    const RULES: Hash = [13; 32];
    const POOL: Hash = [14; 32];
    const BOUNTY: Hash = [15; 32];
    const MODEL: Hash = [0x22; 32];

    struct Actor {
        secret: HybridSecretKey,
        rule: AuthRule,
        id: Hash,
    }

    impl Actor {
        fn new(seed: u8) -> Self {
            let secret = HybridSecretKey::from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
            let rule = AuthRule::Single(Box::new(secret.public_key().unwrap()));
            let id = h(HashContext::Account, &rule.encode_to_vec());
            Self { secret, rule, id }
        }

        fn fund(&self, ledger: &mut Ledger, balance: u128) {
            ledger
                .insert(
                    LedgerKey::Account(self.id),
                    LedgerLeaf::Account(Box::new(Account {
                        balance,
                        auth: Some(self.rule.clone()),
                        ..Account::default()
                    })),
                )
                .unwrap();
        }

        fn proof(&self, core: &[u8], purpose: SigningPurpose, initial: bool) -> AuthorityContent {
            let message =
                SigningMessage::from_core(Net::new(NET.0, NET.1).unwrap(), purpose, core).unwrap();
            AuthorityContent {
                signer: Signer::Master,
                initial: initial.then(|| self.rule.clone()),
                proof: Proof::new(vec![self.secret.sign(&message).unwrap()]).unwrap(),
            }
        }
    }

    fn signed(
        core: &[u8],
        author: &Actor,
        sponsor: Option<&Actor>,
        policy: AuthorityPolicy,
    ) -> Vec<u8> {
        let mut wire = core.to_vec();
        let authority = author.proof(core, SigningPurpose::CommitSign, false);
        wire.extend(authority.to_nbe(policy.caps).unwrap());
        sponsor.is_some().encode(&mut wire);
        if let Some(sponsor) = sponsor {
            let authority = sponsor.proof(core, SigningPurpose::CommitPay, false);
            wire.extend(authority.to_nbe(policy.caps).unwrap());
        }
        wire
    }

    fn parameters() -> RegistrationParameters {
        RegistrationParameters {
            maturity: 4,
            free_trial: 3,
            commit_base: 7,
            commit_use: 3,
            commit_structure: 11,
            stamp_bits: 1,
            structure_bits: 1,
            free_bits: 1,
            ..RegistrationParameters::default()
        }
    }

    fn checked<'a>(start: u64, trial: u64, ledger: &'a Ledger, edit: &'a Limits) -> Checked<'a> {
        let anchor = Release::new(
            NET.0,
            NET.1,
            ANCHOR,
            Point {
                height: start - 1,
                model: [16; 32],
            },
        )
        .unwrap();
        Checked {
            anchor,
            start: RegistrationStart {
                context: TrainingContext {
                    net: NET,
                    anchor: ANCHOR,
                    start,
                    trial,
                },
                heights: TrialParameters::default().opening(start).unwrap(),
                frozen: Exponents::default(),
            },
            carrying_height: start,
            rules: RULES,
            pool: POOL,
            parameters: parameters(),
            edit,
            authority: AuthorityPolicy::default(),
            opening_ledger: ledger,
            carrying_ledger: ledger,
            group: &[],
        }
    }

    fn payload(rebase: bool, structural: bool) -> EditPayload {
        let mut operations = Vec::new();
        if structural {
            operations.push(Op::AddLayer);
        }
        operations.push(Op::Replace {
            dst: Region {
                tensor_id: 0,
                slot: None,
                axes: vec![Span { lo: 0, hi: 1 }; 2],
            },
            values: vec![1.0f32.to_bits()],
        });
        EditPayload {
            kind: Kind::Add,
            rebase,
            operations,
            recipe: Recipe {
                method: "fixture-v1".into(),
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "fixture-script".into(),
                },
                probes: vec![],
                data: vec![],
            },
        }
    }

    fn allowance() -> Allowance {
        Allowance {
            input: u128::MAX,
            stamps: 256,
            deadline: None,
        }
    }

    #[derive(Clone, Copy)]
    struct Grant {
        requests: u64,
        fees: u128,
    }

    impl Grant {
        fn opening(checked: &Checked<'_>) -> OpeningPlan<Self> {
            OpeningPlan {
                expiry: checked.start.heights.landing + 1,
                cost: Self {
                    requests: 2,
                    fees: 0,
                },
            }
        }
    }

    /// The inert stand-in takes the exact protected journal handoff. Its small
    /// request and fee limits let this test distinguish a failed hold from a
    /// failed durable write. A separate test exercises the durable journal.
    struct Journal {
        directory: PathBuf,
        remaining: Grant,
        fail_write: bool,
    }

    impl Journal {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "nacre-commit-record-{}-{:016x}",
                std::process::id(),
                getrandom::u64().unwrap()
            ));
            DirBuilder::new().mode(0o700).create(&directory).unwrap();
            Self {
                directory,
                remaining: Grant {
                    requests: 3,
                    fees: u128::MAX,
                },
                fail_write: false,
            }
        }

        fn ready(&self) -> bool {
            self.directory.join("prepared").is_file()
        }

        fn reopen(&self) -> Vec<u8> {
            let file = self.directory.join("prepared");
            assert_eq!(
                fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::read(file).unwrap()
        }
    }

    impl Drop for Journal {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.directory).unwrap();
        }
    }

    impl ProtectedJournal<Grant> for Journal {
        fn persist(&mut self, record: PrivateRecord<'_, Grant>) -> Result<(), Error> {
            let terms = record.approved;
            let reserved = terms.opening.cost;
            let requests = reserved
                .requests
                .checked_add(1)
                .ok_or(Error::OpeningAllowance)?;
            let fees = reserved
                .fees
                .checked_add(terms.core.fee)
                .ok_or(Error::OpeningAllowance)?;
            if self.remaining.requests < requests || self.remaining.fees < fees {
                return Err(Error::OpeningAllowance);
            }
            assert_eq!(record.status, Status::Prepared);
            let staged = self.directory.join("staged");
            let result = (|| {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&staged)
                    .map_err(storage)?;
                file.write_all(&record.id).map_err(storage)?;
                file.write_all(&terms.carrying_height.to_le_bytes())
                    .map_err(storage)?;
                for height in [
                    terms.start.heights.start,
                    terms.start.heights.close,
                    terms.start.heights.draw_input,
                    terms.start.heights.first_use,
                    terms.start.heights.landing,
                    terms.opening.expiry,
                ] {
                    file.write_all(&height.to_le_bytes()).map_err(storage)?;
                }
                file.write_all(&terms.stamp_bits.to_le_bytes())
                    .map_err(storage)?;
                let class = u8::from(terms.fee_class == FeeClass::Paid);
                file.write_all(&[class, u8::from(terms.rebase), 1])
                    .map_err(storage)?;
                file.write_all(&reserved.requests.to_le_bytes())
                    .map_err(storage)?;
                file.write_all(&reserved.fees.to_le_bytes())
                    .map_err(storage)?;
                file.write_all(&(record.signed.len() as u64).to_le_bytes())
                    .map_err(storage)?;
                file.write_all(record.signed).map_err(storage)?;
                record.write_opening(&mut file)?;
                if self.fail_write {
                    return Err(Error::Storage(std::io::ErrorKind::WriteZero));
                }
                file.sync_all().map_err(storage)?;
                fs::rename(&staged, self.directory.join("prepared")).map_err(storage)?;
                File::open(&self.directory)
                    .and_then(|dir| dir.sync_all())
                    .map_err(storage)
            })();
            if result.is_err() {
                let _ = fs::remove_file(staged);
                return result;
            }
            self.remaining.requests -= requests;
            self.remaining.fees -= fees;
            Ok(())
        }
    }

    fn storage(error: std::io::Error) -> Error {
        Error::Storage(error.kind())
    }

    fn fixture_salt(bytes: &mut Hash) -> Result<(), Error> {
        *bytes = [0x57; 32];
        Ok(())
    }

    fn check_durable_bytes(
        journal: &Journal,
        ready: Ready,
        checked: &Checked<'_>,
        raw: &[u8],
        expected: Option<Hash>,
    ) -> Salt {
        let bytes = journal.reopen();
        let mut r = Reader::new(&bytes);
        assert_eq!(Hash::decode(&mut r).unwrap(), ready.signed_id);
        let t = checked.start.heights;
        for height in [
            checked.carrying_height,
            t.start,
            t.close,
            t.draw_input,
            t.first_use,
            t.landing,
            t.landing + 1,
        ] {
            assert_eq!(u64::decode(&mut r).unwrap(), height);
        }
        let bits = u32::decode(&mut r).unwrap();
        let paid = bool::decode(&mut r).unwrap();
        let rebase = bool::decode(&mut r).unwrap();
        assert_eq!(u8::decode(&mut r).unwrap(), 1);
        assert_eq!(u64::decode(&mut r).unwrap(), 2);
        assert_eq!(u128::decode(&mut r).unwrap(), 0);
        let length = usize::try_from(u64::decode(&mut r).unwrap()).unwrap();
        let signed = r.take(length).unwrap();
        let salt = Salt(Hash::decode(&mut r).unwrap());
        assert_eq!(u64::decode(&mut r).unwrap(), raw.len() as u64);
        assert!(r.take(raw.len()).unwrap() == raw);
        assert_eq!(r.remaining(), 0);
        assert_eq!(h(HashContext::Commit, signed), ready.signed_id);
        let mut core_bytes = Reader::new(signed);
        let core = read_core(&mut core_bytes, checked.edit).unwrap();
        assert!(core.context == checked.start.context);
        assert_eq!(core.rules, checked.rules);
        assert_eq!(core.pool, checked.pool);
        assert_eq!(core.expected, expected);
        assert_eq!(
            core.hidden,
            hidden(
                core.context,
                core.author,
                &salt,
                h(HashContext::EditPayload, raw),
                checked.authority.training_version,
                checked.authority.training_wire_version(),
            )
        );
        assert!(stamp_passes(
            &signed[..signed.len() - core_bytes.remaining()],
            bits
        ));
        let declaration = Declaration::decode(core.declaration, checked.edit).unwrap();
        assert_eq!(declaration.rebase, rebase);
        let (fee, required_bits) = checked
            .parameters
            .terms(
                core.context,
                declaration.uses.len() as u128,
                !declaration.changes.is_empty(),
            )
            .unwrap();
        assert_eq!((core.fee, bits), (fee, required_bits));
        assert_eq!(
            paid,
            checked.start.context.start > checked.parameters.maturity
                && checked.start.context.trial < checked.parameters.free_trial
        );
        salt
    }

    fn read_core<'a>(wire: &mut Reader<'a>, edit: &Limits) -> Result<CommitmentCore<'a>, Error> {
        CommitmentCore::decode_prefix(wire, |r| {
            Declaration::decode_registration_from(r, edit)?;
            Ok(())
        })
    }

    fn confirm_and_persist(author: &Actor, payer: &Actor, ledger: &Ledger, edit: &Limits) {
        let checked = checked(5, 0, ledger, edit);
        let mut used_salts = Vec::new();
        for bounty in [None, Some(BOUNTY)] {
            for expected in [None, Some(MODEL)] {
                let proposal = Proposal {
                    bounty,
                    expected,
                    ..Proposal::new(author.id)
                };
                let raw = payload(false, false).encode(edit).unwrap();
                let mut journal = Journal::new();
                let confirmations = RefCell::new(Vec::new());
                let ready = prepare(
                    &checked,
                    proposal,
                    &raw,
                    Grant::opening(&checked),
                    &mut allowance(),
                    |action, review| {
                        confirmations.borrow_mut().push(action);
                        assert_eq!(review.core.author, author.id);
                        assert_eq!(review.core.payer, author.id);
                        assert_eq!(review.core.fee, 10);
                        assert_eq!(review.core.expected, expected);
                        assert_eq!(review.core.bounty, bounty);
                        true
                    },
                    |review| {
                        let shift = usize::from(bounty.is_some()) * 32;
                        let shift_both = shift + usize::from(expected.is_some()) * 32;
                        let core = review.core_bytes;
                        assert_eq!(&core[..2], &[6, 0]);
                        assert_eq!(core[218], u8::from(bounty.is_some()));
                        assert_eq!(core[219 + shift], u8::from(expected.is_some()));
                        if let Some(bounty) = bounty {
                            assert_eq!(&core[219..251], &bounty);
                        }
                        if let Some(expected) = expected {
                            assert_eq!(&core[220 + shift..252 + shift], &expected);
                        }
                        let declaration = payload(false, false)
                            .declaration(checked.anchor.point.height, edit)
                            .unwrap()
                            .encode(edit)
                            .unwrap();
                        assert_eq!(&core[220 + shift_both..core.len() - 24], declaration);
                        let signed = signed(core, author, None, checked.authority);
                        assert_eq!(core.len(), 244 + shift_both + declaration.len());
                        assert_eq!(signed.len(), 3626 + shift_both + declaration.len());
                        Ok(signed)
                    },
                    &mut journal,
                )
                .unwrap();
                let mut actions = vec![Confirmation::Record];
                if expected.is_some() {
                    actions.extend([Confirmation::Prediction, Confirmation::PositionZero]);
                }
                assert_eq!(*confirmations.borrow(), actions);
                let salt = check_durable_bytes(&journal, ready, &checked, &raw, expected);
                assert!(used_salts.iter().all(|other: &Salt| other.0 != salt.0));
                used_salts.push(salt);
            }
        }

        let proposal = Proposal {
            payer: payer.id,
            expected: Some(MODEL),
            rebase: true,
            ..Proposal::new(author.id)
        };
        let raw = payload(true, false).encode(edit).unwrap();
        for denied in [
            Confirmation::Prediction,
            Confirmation::PositionZero,
            Confirmation::Rebase,
            Confirmation::Sponsor,
        ] {
            let mut journal = Journal::new();
            let error = prepare(
                &checked,
                proposal,
                &raw,
                Grant::opening(&checked),
                &mut allowance(),
                |action, _| action != denied,
                |_| panic!("authorization after denied confirmation"),
                &mut journal,
            )
            .unwrap_err();
            assert!(matches!(error, Error::Confirmation(action) if action == denied));
            assert!(!journal.ready());
        }
        let mut journal = Journal::new();
        let ready = prepare(
            &checked,
            proposal,
            &raw,
            Grant::opening(&checked),
            &mut allowance(),
            |_, _| true,
            |review| {
                let wire = signed(review.core_bytes, author, Some(payer), checked.authority);
                assert_eq!(wire.len(), 3658 + review.core.declaration.len() + 3381);
                Ok(wire)
            },
            &mut journal,
        )
        .unwrap();
        check_durable_bytes(&journal, ready, &checked, &raw, proposal.expected);
    }

    fn framing(author: &Actor, ledger: &Ledger, edit: &Limits) {
        let checked = checked(5, 0, ledger, edit);
        let proposal = Proposal {
            expected: Some(MODEL),
            ..Proposal::new(author.id)
        };
        let raw = payload(false, false).encode(edit).unwrap();
        let mut journal = Journal::new();
        for change in 0..10 {
            let error = prepare_with_salt(
                &checked,
                proposal,
                &raw,
                Grant::opening(&checked),
                &mut allowance(),
                |_, _| true,
                |review| {
                    let end = review.core_bytes.len();
                    let mut wire = signed(review.core_bytes, author, None, checked.authority);
                    match change {
                        0 => wire[0] = 5,
                        1 => wire[0] = 7,
                        2 => wire[219] = 2,
                        3 => wire.truncate(251),
                        4 => wire.splice(252..252, MODEL).for_each(drop),
                        5 => wire[220] ^= 1,
                        6 => wire[252] = 1,
                        7 => wire[end + 2] ^= 1,
                        8 => wire[end + 7] ^= 1,
                        9 => wire.push(0),
                        _ => unreachable!(),
                    }
                    Ok(wire)
                },
                &mut journal,
                fixture_salt,
            )
            .unwrap_err();
            match change {
                5 => assert!(matches!(error, Error::Terms)),
                6 | 4 => assert!(matches!(error, Error::Edit(_) | Error::Terms)),
                _ => assert!(matches!(error, Error::Wire(_))),
            }
            assert!(!journal.ready());
        }

        let first = Actor::new(47);
        let work = self::checked(4, 0, ledger, edit);
        let mut journal = Journal::new();
        let ready = prepare_with_salt(
            &work,
            Proposal::new(first.id),
            &raw,
            Grant::opening(&work),
            &mut allowance(),
            |_, _| true,
            |review| {
                let authority = first.proof(review.core_bytes, SigningPurpose::CommitSign, true);
                let mut wire = review.core_bytes.to_vec();
                wire.extend(authority.to_nbe(work.authority.caps).unwrap());
                wire.push(0);
                assert_eq!(wire.len(), 3626 + 1986 + review.core.declaration.len());
                Ok(wire)
            },
            &mut journal,
            fixture_salt,
        )
        .unwrap();
        check_durable_bytes(&journal, ready, &work, &raw, None);
    }

    fn byte_caps(author: &Actor, ledger: &Ledger, edit: &Limits) {
        let payload = payload(false, false);
        let raw = payload.encode(edit).unwrap();
        let start = 5;
        let declared = payload
            .declaration(start - 1, edit)
            .unwrap()
            .encode(edit)
            .unwrap();
        let charge = declared.len() as u128;
        for bytes in [charge - 1, charge, charge + 1] {
            let limits = Limits {
                declaration_bytes: bytes,
                ..*edit
            };
            let checked = checked(start, 0, ledger, &limits);
            let mut journal = Journal::new();
            let result = prepare_with_salt(
                &checked,
                Proposal::new(author.id),
                &raw,
                Grant::opening(&checked),
                &mut allowance(),
                |_, _| true,
                |review| Ok(signed(review.core_bytes, author, None, checked.authority)),
                &mut journal,
                fixture_salt,
            );
            assert_eq!(journal.ready(), bytes >= charge);
            if bytes < charge {
                assert!(matches!(result, Err(Error::Edit(_))));
            } else {
                result.unwrap();
            }
        }

        let policy = AuthorityPolicy::default();
        // The layout cases independently check the full installed Master
        // contribution of 3382 bytes, including both framing fields.
        let charge = 3379;
        for bytes in [charge - 1, charge, charge + 1] {
            let mut checked = checked(start, 0, ledger, edit);
            checked.authority.caps.authority_bytes = bytes;
            let mut journal = Journal::new();
            let result = prepare_with_salt(
                &checked,
                Proposal::new(author.id),
                &raw,
                Grant::opening(&checked),
                &mut allowance(),
                |_, _| true,
                |review| {
                    let wire = signed(review.core_bytes, author, None, policy);
                    assert_eq!(wire.len() - review.core_bytes.len() - 3, charge);
                    Ok(wire)
                },
                &mut journal,
                fixture_salt,
            );
            assert_eq!(journal.ready(), bytes >= charge);
            if bytes < charge {
                assert!(matches!(
                    result,
                    Err(Error::Wire(nacre_codec::Error::LengthLimit { .. }))
                ));
            } else {
                result.unwrap();
            }
        }
    }

    fn group_boundaries(ledger: &Ledger, edit: &Limits) {
        let mut checked = checked(5, 0, ledger, edit);
        let core = CommitmentCore {
            context: checked.start.context,
            rules: RULES,
            pool: POOL,
            author: [3; 32],
            payer: [3; 32],
            hidden: [4; 32],
            bounty: None,
            expected: None,
            declaration: &[],
            fee: 0,
            stamp: 0,
        };
        let candidate = |signed| RegistrationCandidate {
            signed,
            core,
            uses: 0,
            structural: false,
        };
        let framed = |size, order| {
            let mut raw = vec![0; size];
            raw[..3].copy_from_slice(&[6, 0, order]);
            raw
        };

        // These are group-owner length probes. Real signed records go
        // through the decoder and authorization in the other subcases.
        let record_limit = 9 << 20;
        let record = framed(record_limit + 1, 0);
        for bytes in [record_limit - 1, record_limit, record_limit + 1] {
            let result = checked.check_group(candidate(&record[..bytes]));
            if bytes > record_limit {
                assert!(matches!(
                    result,
                    Err(Error::Registration(AdmissionError::Bounds))
                ));
            } else {
                result.unwrap();
            }
        }
        checked.start.frozen.registration = 1;
        checked.check_group(candidate(&record)).unwrap();
        checked.start.frozen.registration = 0;

        let half = 8 << 20;
        let earlier = framed(half, 0);
        let later = framed(half, 1);
        let group = [candidate(&earlier)];
        checked.group = &group;
        for bytes in [half - 2, half - 1, half] {
            let result = checked.check_group(candidate(&later[..bytes]));
            if bytes == half {
                assert!(matches!(
                    result,
                    Err(Error::Registration(AdmissionError::Bounds))
                ));
            } else {
                result.unwrap();
            }
        }
        let small = [[6, 0, 0], [6, 0, 1], [6, 0, 2], [6, 0, 3], [6, 0, 4]];
        let group = small[..4]
            .iter()
            .map(|bytes| candidate(bytes))
            .collect::<Vec<_>>();
        let extra = candidate(&small[4]);
        for count in [3, 4, 5] {
            checked.group = &group[..count - 1];
            let result = checked.check_group(extra);
            if count == 5 {
                assert!(matches!(
                    result,
                    Err(Error::Registration(AdmissionError::Bounds))
                ));
            } else {
                result.unwrap();
            }
        }
        let mut other = checked.start;
        other.context.start += 1;
        other.heights = TrialParameters::default()
            .opening(other.context.start)
            .unwrap();
        let starts = BTreeMap::from([
            (checked.start.context.start, checked.start),
            (other.context.start, other),
        ]);
        let mut both = group.clone();
        let other_entry = RegistrationCandidate {
            core: CommitmentCore {
                context: other.context,
                ..core
            },
            ..extra
        };
        both.push(other_entry);
        check_registration_groups(checked.parameters, other.context.start, &starts, &both).unwrap();
        assert_eq!(
            check_registration_groups(checked.parameters, other.context.start + 1, &starts, &both),
            Err(AdmissionError::Framing),
        );
    }

    fn time_fees_and_stamp(author: &Actor, ledger: &Ledger, edit: &Limits) {
        let mut window = checked(5, 0, ledger, edit);
        let a = window.start.heights.start;
        let c = window.start.heights.close;
        for h in [a - 1, a, a + 1, c - 1, c, c + 1] {
            window.carrying_height = h;
            assert_eq!(
                matches!(window.attempt(), Err(Error::Window)),
                h < a || h > c
            );
        }
        window.anchor.block_id[0] ^= 1;
        assert!(matches!(window.attempt(), Err(Error::Scope)));

        let parameters = parameters();
        for a in [
            parameters.maturity - 1,
            parameters.maturity,
            parameters.maturity + 1,
        ] {
            for j in [
                parameters.free_trial - 1,
                parameters.free_trial,
                parameters.free_trial + 1,
            ] {
                let branch = checked(a, j, ledger, edit);
                let free = a <= parameters.maturity || j >= parameters.free_trial;
                let context = branch.start.context;
                for uses in [0, 1, 2] {
                    let explicit = 7 + uses * 3;
                    assert_eq!(
                        parameters.terms(context, uses, false).unwrap(),
                        if free { (0, 2) } else { (explicit, 1) }
                    );
                    assert_eq!(
                        parameters.terms(context, uses, true).unwrap(),
                        if free { (0, 3) } else { (explicit + 11, 2) }
                    );
                }
            }
        }
        let window = checked(5, 0, ledger, edit);
        let raw = payload(false, true).encode(edit).unwrap();
        let fee = 21;
        let mut journal = Journal::new();
        let result = prepare_with_salt(
            &window,
            Proposal::new(author.id),
            &raw,
            Grant::opening(&window),
            &mut allowance(),
            |_, review| {
                assert_eq!((review.core.fee, review.stamp_bits), (fee, 2));
                let declaration = Declaration::decode(review.core.declaration, edit).unwrap();
                assert_eq!((declaration.uses.len(), declaration.changes.len()), (1, 1));
                true
            },
            |review| Ok(signed(review.core_bytes, author, None, window.authority)),
            &mut journal,
            fixture_salt,
        )
        .unwrap();
        check_durable_bytes(&journal, result, &window, &raw, None);
        let context = window.start.context;
        for bits in [255, 256, 257] {
            let params = RegistrationParameters {
                stamp_bits: bits,
                ..parameters
            };
            assert_eq!(params.terms(context, 1, false).is_ok(), bits <= 256);
        }
        assert_eq!(
            parameters.terms(context, u128::MAX, false),
            Err(AdmissionError::Arithmetic)
        );

        let mut stamp_wire = [0; 24];
        let nonce = allowance().stamp(&mut stamp_wire, 3, 0).unwrap();
        let digest = h(HashContext::CommitStamp, &stamp_wire);
        let bits = digest.iter().take_while(|&&byte| byte == 0).count() as u32 * 8
            + digest
                .iter()
                .find(|&&byte| byte != 0)
                .unwrap()
                .leading_zeros();
        for limit in [bits - 1, bits, bits + 1] {
            assert_eq!(stamp_passes(&stamp_wire, limit), limit <= bits);
        }
        assert!(matches!(
            allowance().stamp(&mut stamp_wire, 256, u64::MAX),
            Err(Error::StampExhausted)
        ));
        assert_eq!(
            allowance().stamp(&mut stamp_wire, 0, u64::MAX).unwrap(),
            u64::MAX
        );
        for available in [nonce, nonce + 1, nonce + 2] {
            let mut budget = Allowance {
                stamps: available,
                ..allowance()
            };
            let result = budget.stamp(&mut stamp_wire, 3, 0);
            if available == nonce {
                assert!(matches!(result, Err(Error::StampExhausted)));
            } else {
                assert_eq!(result.unwrap(), nonce);
            }
            assert_eq!(budget.stamps, available.saturating_sub(nonce + 1));
        }

        let salt = Salt([0x57; 32]);
        let payload = h(HashContext::EditPayload, &raw);
        let preimage = nacre_rules::trials::hiding_preimage(context, author.id, salt.0, payload);
        let mut reader = Reader::new(&preimage);
        assert!(nacre_rules::trials::decode_context(&mut reader).unwrap() == context);
        assert_eq!(Hash::decode(&mut reader).unwrap(), author.id);
        assert!(reader.take(32).unwrap() == salt.0);
        assert_eq!(Hash::decode(&mut reader).unwrap(), payload);
        assert_eq!(reader.remaining(), 0);
        assert_eq!(preimage.len(), 154);
        for width in [31, 32, 33] {
            let mut frame = preimage[..90].to_vec();
            frame.resize(90 + width, 0x57);
            frame.extend(payload);
            let mut reader = Reader::new(&frame[90..]);
            let canonical = Hash::decode(&mut reader).is_ok()
                && Hash::decode(&mut reader).is_ok()
                && reader.remaining() == 0;
            assert_eq!(canonical, width == 32);
        }
    }

    fn funds_and_reserve(author: &Actor, edit: &Limits) {
        let raw = payload(false, false).encode(edit).unwrap();
        for balance in [9, 10, 11] {
            let mut current = Ledger::new();
            let mut opening = Ledger::new();
            author.fund(&mut opening, 10);
            author.fund(&mut current, balance);
            for (at_start, carrying) in [(&current, &opening), (&opening, &current)] {
                let mut checked = checked(5, 0, at_start, edit);
                checked.carrying_ledger = carrying;
                let mut journal = Journal::new();
                let result = prepare_with_salt(
                    &checked,
                    Proposal::new(author.id),
                    &raw,
                    Grant::opening(&checked),
                    &mut allowance(),
                    |_, _| true,
                    |review| {
                        assert!(balance >= 10);
                        Ok(signed(review.core_bytes, author, None, checked.authority))
                    },
                    &mut journal,
                    fixture_salt,
                );
                if balance == 9 {
                    assert!(matches!(result, Err(Error::Funds)));
                    assert!(!journal.ready());
                } else {
                    assert!(result.is_ok());
                    assert!(journal.ready());
                }
            }
        }

        let mut ledger = Ledger::new();
        author.fund(&mut ledger, 10);
        let checked = checked(5, 0, &ledger, edit);
        let fixture = RefCell::new(None::<(Vec<u8>, Vec<u8>)>);
        let run = |plan, budget: &mut Allowance, journal: &mut Journal| {
            prepare_with_salt(
                &checked,
                Proposal::new(author.id),
                &raw,
                plan,
                budget,
                |_, _| true,
                |review| {
                    let mut fixture = fixture.borrow_mut();
                    let (approved, bytes) = fixture.get_or_insert_with(|| {
                        (
                            review.core_bytes.to_vec(),
                            signed(review.core_bytes, author, None, checked.authority),
                        )
                    });
                    assert_eq!(review.core_bytes, approved);
                    Ok(bytes.clone())
                },
                journal,
                fixture_salt,
            )
        };
        let b = checked.start.heights.landing;
        for expiry in [b, b + 1, b + 2] {
            let mut journal = Journal::new();
            let plan = OpeningPlan {
                expiry,
                ..Grant::opening(&checked)
            };
            let result = run(plan, &mut allowance(), &mut journal);
            assert_eq!(result.is_ok(), expiry > b);
            assert_eq!(journal.ready(), expiry > b);
        }
        for (request_limit, fee_limit) in [(2, 10), (3, 10), (4, 10), (3, 9), (3, 11)] {
            let mut journal = Journal::new();
            journal.remaining = Grant {
                requests: request_limit,
                fees: fee_limit,
            };
            let result = run(Grant::opening(&checked), &mut allowance(), &mut journal);
            let enough = request_limit >= 3 && fee_limit >= 10;
            assert_eq!(journal.ready(), enough);
            if enough {
                assert!(result.is_ok());
                assert_eq!(journal.remaining.requests, request_limit - 3);
            } else {
                assert!(matches!(result, Err(Error::OpeningAllowance)));
                assert_eq!(journal.remaining.requests, request_limit);
            }
        }

        let mut journal = Journal::new();
        let mut measured = allowance();
        let id = run(Grant::opening(&checked), &mut measured, &mut journal).unwrap();
        let cost = u128::MAX - measured.input;
        assert!(cost > raw.len() as u128);
        for input in [cost - 1, cost, cost + 1] {
            let mut journal = Journal::new();
            let mut budget = Allowance {
                input,
                ..allowance()
            };
            let result = run(Grant::opening(&checked), &mut budget, &mut journal);
            if input < cost {
                assert!(matches!(result, Err(Error::WorkAllowance)));
                assert!(!journal.ready());
            } else {
                assert_eq!(result.unwrap(), id);
                assert_eq!(budget.input, input - cost);
            }
        }

        let mut budget = Allowance {
            input: 2 * cost,
            ..allowance()
        };
        for _ in 0..2 {
            let mut journal = Journal::new();
            assert_eq!(
                run(Grant::opening(&checked), &mut budget, &mut journal).unwrap(),
                id
            );
        }
        assert_eq!(budget.input, 0);
        assert!(matches!(
            budget.charge_input(&[u128::MAX, 1]),
            Err(Error::WorkAllowance)
        ));

        let mut journal = Journal::new();
        journal.fail_write = true;
        let error = run(Grant::opening(&checked), &mut allowance(), &mut journal).unwrap_err();
        assert!(matches!(
            error,
            Error::Storage(std::io::ErrorKind::WriteZero)
        ));
        assert_eq!(journal.remaining.requests, 3);
        assert!(!journal.ready());
        assert_eq!(fs::read_dir(&journal.directory).unwrap().count(), 0);
        journal.fail_write = false;
        assert_eq!(
            run(Grant::opening(&checked), &mut allowance(), &mut journal).unwrap(),
            id
        );
        check_durable_bytes(&journal, id, &checked, &raw, None);
    }

    #[test]
    fn pilot_obligation_commit_record() {
        let author = Actor::new(40);
        let payer = Actor::new(43);
        let edit = Limits::default();
        let mut ledger = Ledger::new();
        author.fund(&mut ledger, 21);
        payer.fund(&mut ledger, 10);
        confirm_and_persist(&author, &payer, &ledger, &edit);
        framing(&author, &ledger, &edit);
        byte_caps(&author, &ledger, &edit);
        group_boundaries(&ledger, &edit);
        time_fees_and_stamp(&author, &ledger, &edit);
        funds_and_reserve(&author, &edit);
    }

    /// A missed prediction never turns into an
    /// independent registration on its own. The retry needs its own
    /// confirmation, stamp work, budget and a fresh signature over its own
    /// core. The predicted attempt's signature signs nothing else.
    #[test]
    fn uvw_risk_mismatch_never_signs_an_independent_retry() {
        let author = Actor::new(57);
        let edit = Limits::default();
        let mut ledger = Ledger::new();
        author.fund(&mut ledger, 1_000);
        let checked = checked(5, 0, &ledger, &edit);
        let raw = payload(false, false).encode(&edit).unwrap();
        let predicted = Proposal {
            expected: Some(MODEL),
            ..Proposal::new(author.id)
        };
        let mut journal = Journal::new();
        let mut first = None;
        let ready = prepare(
            &checked,
            predicted,
            &raw,
            Grant::opening(&checked),
            &mut allowance(),
            |_, review| review.core.expected == Some(MODEL),
            |review| {
                let wire = signed(review.core_bytes, &author, None, checked.authority);
                first = Some((review.core_bytes.len(), wire.clone()));
                Ok(wire)
            },
            &mut journal,
        )
        .unwrap();
        let (core_length, predicted_wire) = first.unwrap();
        assert_eq!(ready.signed_id, h(HashContext::Commit, &predicted_wire));
        let durable = journal.reopen();
        // The predicted attempt used all of its grant's requests.
        assert_eq!(journal.remaining.requests, 0);

        let independent = Proposal::new(author.id);
        let retry = |journal: &mut Journal,
                     allowance: &mut Allowance,
                     accept: bool,
                     reuse: Option<&[u8]>| {
            let confirmed = RefCell::new(Vec::new());
            let signed_by_author = RefCell::new(false);
            let result = prepare(
                &checked,
                independent,
                &raw,
                Grant::opening(&checked),
                allowance,
                |action, review| {
                    assert_eq!(review.core.expected, None);
                    confirmed.borrow_mut().push(action);
                    accept
                },
                |review| {
                    *signed_by_author.borrow_mut() = true;
                    Ok(reuse.map_or_else(
                        || signed(review.core_bytes, &author, None, checked.authority),
                        |tail| [review.core_bytes, tail].concat(),
                    ))
                },
                journal,
            );
            (
                result,
                confirmed.into_inner(),
                signed_by_author.into_inner(),
            )
        };
        let refused = |result: &Result<Ready, Error>, journal: &Journal| {
            assert!(result.is_err());
            assert_eq!(journal.reopen(), durable);
        };

        // Even freshly signed, the retry has no budget left under the
        // predicted attempt's grant.
        let (result, confirmed, _) = retry(&mut journal, &mut allowance(), true, None);
        assert!(matches!(result, Err(Error::OpeningAllowance)));
        assert_eq!(confirmed, [Confirmation::Record]);
        refused(&result, &journal);
        // The predicted record's whole signature, or its authority on the
        // independent core, never verifies for the retry.
        let mut fresh = Journal::new();
        let reused = |_: &Review<'_, Grant>| Ok(predicted_wire.clone());
        let result = prepare(
            &checked,
            independent,
            &raw,
            Grant::opening(&checked),
            &mut allowance(),
            |_, _| true,
            reused,
            &mut fresh,
        );
        assert!(matches!(result, Err(Error::Terms)));
        assert!(!fresh.ready());
        let tail = &predicted_wire[core_length..];
        let (result, _, signed_by_author) = retry(&mut fresh, &mut allowance(), true, Some(tail));
        // Its witness no longer frames the shorter core, and no signature
        // verifies over different bytes.
        assert!(
            matches!(result, Err(Error::Wire(_) | Error::Registration(_))),
            "{result:?}"
        );
        assert!(signed_by_author);
        assert!(!fresh.ready());

        // A declined record confirmation or missing stamp work stops before
        // any signature.
        let (result, confirmed, signed_by_author) =
            retry(&mut fresh, &mut allowance(), false, None);
        assert!(matches!(
            result,
            Err(Error::Confirmation(Confirmation::Record))
        ));
        assert_eq!(confirmed, [Confirmation::Record]);
        assert!(!signed_by_author);
        let mut no_stamps = Allowance {
            input: u128::MAX,
            stamps: 0,
            deadline: None,
        };
        let (result, confirmed, signed_by_author) = retry(&mut fresh, &mut no_stamps, true, None);
        assert!(matches!(result, Err(Error::StampExhausted)));
        assert!(confirmed.is_empty() && !signed_by_author);
        assert!(!fresh.ready());

        // With its own approval, stamp, budget and signature the retry is a
        // separate record. The predicted record stays as it was.
        let (result, confirmed, signed_by_author) = retry(&mut fresh, &mut allowance(), true, None);
        let other = result.unwrap();
        assert_ne!(other.signed_id, ready.signed_id);
        assert_eq!(confirmed, [Confirmation::Record]);
        assert!(signed_by_author);
        check_durable_bytes(&fresh, other, &checked, &raw, None);
        assert_eq!(journal.reopen(), durable);
    }

    /// Under the safety profile the unsigned core is Commitment 8 with the
    /// author pledge before stamp. The author funds the principal and a
    /// distinct payer only the fee. The hiding domain uses version 8.
    #[test]
    fn pledged_record_is_funded_by_the_author() {
        let author = Actor::new(61);
        let payer = Actor::new(63);
        let edit = Limits::default();
        let pledge = PledgeTerms {
            deposit: 4_000_000,
            repair_only: false,
        };
        let raw = payload(false, false).encode(&edit).unwrap();
        let sponsored = Proposal {
            payer: payer.id,
            pledge: Some(pledge),
            ..Proposal::new(author.id)
        };
        let fixed = |bytes: &mut Hash| {
            bytes.fill(9);
            Ok(())
        };
        let prepare = |author_funds: u128, payer_funds: u128, proposal: Proposal, safety: bool| {
            let mut ledger = Ledger::new();
            author.fund(&mut ledger, author_funds);
            payer.fund(&mut ledger, payer_funds);
            let mut checked = checked(5, 0, &ledger, &edit);
            checked.authority.training_version = TrainingVersion::Active;
            checked.authority.safety = safety;
            let result = unsigned_with_salt(&checked, proposal, &raw, &mut allowance(), fixed);
            result.map(|unsigned| (unsigned, checked.start.context))
        };
        let fee = prepare(4_000_000, 1_000_000, sponsored, true)
            .unwrap()
            .0
            .fee;
        assert!(fee > 0);
        let (unsigned, context) = prepare(4_000_000, fee, sponsored, true).unwrap();
        let core = unsigned.core_bytes();
        assert_eq!(core[..2], [8, 0]);
        let mut reader = Reader::new(core);
        let pledged = PledgedCore::decode_prefix(&mut reader, |r| {
            Declaration::decode_registration_from(r, &edit)?;
            Ok::<(), Error>(())
        })
        .unwrap();
        assert_eq!(reader.remaining(), 0);
        assert_eq!(pledged.wire(), core);
        assert_eq!((pledged.deposit, pledged.repair_only), (4_000_000, false));
        assert_eq!(
            (pledged.author, pledged.payer, pledged.fee),
            (author.id, payer.id, fee)
        );
        assert_eq!(pledged.offsets().len, core.len());
        let mut preimage = hiding_preimage_for(
            context,
            author.id,
            [9; 32],
            h(HashContext::EditPayload, &raw),
            TrainingVersion::Active,
        );
        preimage[..2].copy_from_slice(&8u16.to_le_bytes());
        assert_eq!(pledged.hidden, h(HashContext::CommitHide, &preimage));

        // One unit short of the principal, or a payer short of the fee.
        for (author_funds, payer_funds) in [(3_999_999, u128::MAX / 4), (4_000_000 + fee, fee - 1)]
        {
            assert!(matches!(
                prepare(author_funds, payer_funds, sponsored, true),
                Err(Error::Funds)
            ));
        }
        // Self-paid needs the principal plus the fee.
        let own = Proposal {
            payer: author.id,
            ..sponsored
        };
        assert!(matches!(
            prepare(4_000_000 + fee - 1, 0, own, true),
            Err(Error::Funds)
        ));
        assert!(prepare(4_000_000 + fee, 0, own, true).is_ok());
        // The pledge exists only under the safety profile, and is required there.
        let unpledged = Proposal {
            pledge: None,
            ..sponsored
        };
        assert!(matches!(
            prepare(4_000_000, fee, unpledged, true),
            Err(Error::Terms)
        ));
        assert!(matches!(
            prepare(4_000_000, fee, sponsored, false),
            Err(Error::Terms)
        ));
        let (legacy, _) = prepare(0, fee, unpledged, false).unwrap();
        assert_eq!(legacy.core_bytes()[..2], [7, 0]);
    }
}
