//! Check a registered opening against its assigned draw before disclosure.

use std::sync::Arc;

use nacre_codec::{Decode, Hash, HashContext, Reader, h};
use nacre_edit::{Declaration, EditPayload, Limits};
use nacre_exam::{CatalogSource, DrawItem, DrawReceipt, ExamTrial, TrialView};
use nacre_ledger::{AuthorityContent, AuthorityPolicy, Ledger, VerifiedCommitment, verify_reveal};
use nacre_order::{
    DelayProof, DrawInput, OrderParameters, TrialHeights as OrderHeights, TrialProof,
    node::{At, BranchSnapshot, Coordinator, Failure, ReadPin, Select},
};
use nacre_rules::{
    admission::{CommitmentCore, Registration},
    trials::{
        RevealBinding, RevealCore, TrainingContext, TrialDraw, TrialError, TrialHeights,
        verify_trial_draw,
    },
};
use serde::{Deserialize, Serialize};

use super::{ACCOUNT_SCRATCH, Allowance, HYBRID_SCRATCH, HYBRID_WORK, TABLE_BYTES};

#[derive(Debug)]
pub(crate) enum Error {
    Checked(Failure),
    Wire(nacre_codec::Error),
    Edit(nacre_edit::Error),
    Trial(TrialError),
    Inactive,
    Early,
    Expired,
    DelayPending,
    Enrollment,
    View,
    MissingPayload,
    Signals,
    Authority(nacre_codec::Error),
    Approval,
    Capacity(super::Error),
    Overflow,
    Duplicate,
    Storage,
    Delivery,
}

impl From<Failure> for Error {
    fn from(error: Failure) -> Self {
        Self::Checked(error)
    }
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

impl From<TrialError> for Error {
    fn from(error: TrialError) -> Self {
        Self::Trial(error)
    }
}

impl From<super::Error> for Error {
    fn from(error: super::Error) -> Self {
        Self::Capacity(error)
    }
}

fn heights(order: OrderHeights) -> TrialHeights {
    TrialHeights {
        start: order.a,
        close: order.c,
        draw_input: order.s,
        buried: order.f - 1,
        first_use: order.f,
        landing: order.b,
    }
}

fn publication_height(checked: u64, trial: TrialHeights) -> Result<u64, Error> {
    let next = checked.checked_add(1).ok_or(Error::Expired)?;
    if next > trial.landing {
        return Err(Error::Expired);
    }
    if next < trial.first_use {
        return Err(Error::Early);
    }
    Ok(next)
}

/// A successful registration on the published branch. A checked ancestor is
/// required at each relevant height, even if a candidate header is available.
pub(crate) struct Checked<'a, D> {
    head: ReadPin<'a, D>,
    anchor: ReadPin<'a, D>,
    before_draw: ReadPin<'a, D>,
    input: At,
    dates: TrialHeights,
    context: TrainingContext,
    registration: Registration,
}

impl<'a, D: Clone> Checked<'a, D> {
    pub(crate) fn read<S: CatalogSource>(
        node: &'a Coordinator<S, D>,
        start: u64,
        commit: Hash,
        lookups: &mut u64,
    ) -> Result<Self, Error> {
        let head = node.read(Select::Head)?;
        let checked = head.at();
        if start == 0 || start > checked.height {
            return Err(Error::Inactive);
        }
        let snapshot = head.snapshot();
        let opening = node.read_on(snapshot, Select::Height(start))?;
        let trial = opening.trial(start).map_err(inactive)?;
        let dates = heights(trial.heights);
        if checked.height >= dates.landing {
            return Err(Error::Expired);
        }
        if head.trial(start).map_err(inactive)? != trial {
            return Err(Error::Inactive);
        }
        let next = publication_height(checked.height, dates)?;
        // A scheduled transition in the next block ends this obligation.
        head.training_wire(next).map_err(inactive)?;

        let status = head.registration(commit, lookups).map_err(|error| {
            if matches!(error, Failure::NotFound) {
                Error::Enrollment
            } else {
                error.into()
            }
        })?;
        let registration = status.registration;
        if !status.occupied()
            || status.deadline != trial
            || registration.id != commit
            || registration.start != start
            || registration.landing != dates.landing
            || !dates.registers(registration.height)
            || head.ancestor(registration.height)? != At::from(status.registered_at)
        {
            return Err(Error::Enrollment);
        }
        let anchor = node.read_on(snapshot, Select::Height(start - 1))?;
        let input = head.ancestor(dates.draw_input)?;
        let before_draw = node.read_on(snapshot, Select::Height(dates.draw_input - 1))?;
        if anchor.at().block_id != trial.anchor
            || (input.network, input.fork) != (checked.network, checked.fork)
        {
            return Err(Failure::WrongBranch.into());
        }
        Ok(Self {
            head,
            anchor,
            before_draw,
            input,
            dates,
            context: TrainingContext {
                net: (input.network, input.fork),
                anchor: trial.anchor,
                start,
                trial: trial.heights.j,
            },
            registration,
        })
    }

    fn pool(&self) -> Hash {
        self.anchor
            .header()
            .map_or(self.anchor.genesis().pool, |h| h.pool)
    }

    fn rules(&self) -> Hash {
        self.anchor
            .header()
            .map_or(self.anchor.genesis().rules, |h| h.rules)
    }

    /// The replay owner supplies the resolved View from this checked block.
    /// The preceding ledger still holds its successful opening IDs in order.
    pub(crate) fn assign(
        &self,
        view_at: At,
        view: &TrialView<D>,
        delay: Option<&TrialProof>,
        allowance: &mut Allowance,
    ) -> Result<Assigned, Error> {
        let proof = delay.ok_or(Error::DelayPending)?;
        if (
            proof.anchor,
            proof.start,
            proof.trial,
            proof.draw_height,
            proof.draw_block,
        ) != (
            self.context.anchor,
            self.context.start,
            self.context.trial,
            self.input.height,
            self.input.block_id,
        ) {
            return Err(TrialError::Draw.into());
        }
        let posts = self
            .before_draw
            .ledger()
            .ledger()
            .exam_openings_at(self.context.start);
        if view_at != self.input {
            return Err(Error::View);
        }
        check_view(
            view,
            ExamTrial {
                anchor: self.context.anchor,
                start: self.context.start,
                trial: self.context.trial,
                draw_height: self.input.height,
            },
            self.pool(),
            posts,
        )?;

        allowance.charge(Allowance {
            work: 2 * TABLE_BYTES,
            scratch: TABLE_BYTES,
        })?;
        let parameters = OrderParameters::from_checked(self.anchor.parameters())?;
        let seed = verify_delay(
            &proof.delay,
            &DrawInput {
                network: self.input.network,
                fork: self.input.fork,
                s: self.input.height,
                block_id: self.input.block_id,
            },
            &parameters,
            allowance,
        )?;
        let (view, draw) = derive_draw(view, seed, draw_rows(&parameters), allowance)?;
        let claim = TrialDraw {
            context: self.context,
            input_height: self.input.height,
            input_block: self.input.block_id,
            seed: proof.seed,
            view,
            draw,
        };
        verify_trial_draw(
            self.dates,
            self.context,
            self.head.at().height,
            Some(self.input.block_id),
            claim,
            |_, _, _| Ok(seed),
            |_| Ok((view, draw)),
        )?;
        Ok(Assigned(claim))
    }

    pub(crate) fn prepare_current(
        &self,
        proof: &TrialProof,
        signed: Arc<[u8]>,
        payload: Arc<[u8]>,
        allowance: &mut Allowance,
    ) -> Result<Prepared, Error> {
        self.prepare_current_with(proof, signed, payload, u32::MAX, allowance)
    }

    /// As `prepare_current`, signalling only the checked bits the owner's
    /// effective upgrade preference keeps (spec 10 §3, Local signal
    /// preferences).
    pub(crate) fn prepare_current_with(
        &self,
        proof: &TrialProof,
        signed: Arc<[u8]>,
        payload: Arc<[u8]>,
        preference: u32,
        allowance: &mut Allowance,
    ) -> Result<Prepared, Error> {
        let start = self.context.start;
        let view = self.head.training_view(self.head.trial(start)?)?;
        let assigned = self.assign(self.input, view, Some(proof), allowance)?;
        let (registration, commitment) = self
            .head
            .signed_training_registration(start, self.registration.id)?;
        self.prepare(
            assigned,
            Opening {
                registration,
                commitment,
                signed,
                payload: Some(payload),
            },
            Signals::preferred(
                self.head.at(),
                self.head.training_signal_mask(start)?,
                preference,
            ),
            allowance,
        )
    }

    pub(crate) fn prepare(
        &self,
        assigned: Assigned,
        inputs: Opening,
        signals: Signals,
        allowance: &mut Allowance,
    ) -> Result<Prepared, Error> {
        let draw = assigned.0;
        if draw.context != self.context || draw.input_block != self.input.block_id {
            return Err(TrialError::Draw.into());
        }
        let payload = inputs.payload.ok_or(Error::MissingPayload)?;
        let wire = self.head.training_wire(self.context.start)?;
        let live = AuthorityPolicy::from_table(self.head.parameters())?;
        let authority = inputs.commitment.policy();
        let mut start_policy = wire.authority;
        start_policy.commit_bytes = usize::try_from(wire.commitment_bytes).unwrap_or(usize::MAX);
        if wire.attempt != inputs.commitment.attempt()
            || start_policy != authority
            || inputs.commitment.id() != self.registration.id
            || inputs.commitment.author() != self.registration.author
            || inputs.commitment.payer() != self.registration.payer
            || inputs.commitment.fee() != self.registration.fee
            || inputs.registration.len() > authority.commit_bytes
        {
            return Err(Error::Enrollment);
        }
        let limit = live.reveal_bytes.min(authority.reveal_bytes);
        reveal_size(inputs.signed.len(), limit)?;
        // The trial's frozen rules select the opening grammar (06:171–175),
        // Reveal 8 under the founding profile.
        let version = authority.training_version;
        let mut reader = Reader::new(&inputs.signed);
        let core = if authority.safety {
            RevealCore::decode_pledged(&mut reader)?
        } else {
            RevealCore::decode_for(&mut reader, version)?
        };
        let core_wire = &inputs.signed[..RevealCore::BYTES];
        let length = payload_length(core.length, payload.len())?;
        let checked_signals = self.head.training_signal_mask(self.context.start)?;
        if signals.at != self.head.at() || core.signals & !(signals.mask & checked_signals) != 0 {
            return Err(Error::Signals);
        }
        let edit = self.head.training_landing(self.context.start)?.limits;
        super::commit::check_payload_size(length, &edit, 0, 0)?;
        allowance.charge(opening_demand(
            inputs.registration.len(),
            inputs.signed.len(),
            length,
        )?)?;

        let (registration, declaration, registration_core) =
            decode_registration(&inputs.registration, &wire.edit)?;
        if registration.context != self.context
            || registration.rules != self.rules()
            || registration.pool != self.pool()
            || registration.hidden != self.registration.hidden
            || registration.expected != self.registration.expected
            || h(HashContext::CommitCore, registration_core) != self.registration.core_id
            || h(HashContext::Commit, &inputs.registration) != self.registration.id
        {
            return Err(Error::Enrollment);
        }

        let actual_payload = h(HashContext::EditPayload, &payload);
        if actual_payload != core.payload {
            return Err(TrialError::Opening.into());
        }
        let derived = EditPayload::read_sized(payload.as_ref(), length, &edit)?
            .declaration(self.context.start - 1, &edit)?;
        let binding = RevealBinding {
            context: self.context,
            commit: self.registration.id,
            author: self.registration.author,
            hidden: self.registration.hidden,
            declaration_matches: derived == declaration,
            actual_payload,
            actual_length: length,
        };
        if authority.safety {
            core.check_pledged(binding, draw, draw.draw)?;
        } else {
            core.check_for(binding, draw, draw.draw, version)?;
        }
        verify_opening_authority(
            self.head.ledger().ledger(),
            self.dates.landing,
            &inputs.commitment,
            core_wire,
            reader,
            live,
        )?;

        if self.head.at().height.checked_add(1) == Some(self.dates.landing) {
            self.head
                .check_training_release(self.context.start, core.commit, 0, core.signals)?;
        }

        Ok(Prepared {
            branch: self.head.snapshot(),
            dates: self.dates,
            review: Review {
                commit: core.commit,
                opening: h(HashContext::Reveal, &inputs.signed),
                author: core.author,
                seed: draw.seed,
                view: draw.view,
                draw: draw.draw,
                input: draw.input_block,
                payload: core.payload,
                length,
                signed_length: inputs.signed.len() as u64,
                signals: core.signals,
                landing: self.dates.landing,
                expected: registration.expected,
                rebase: declaration.rebase,
            },
            signed: inputs.signed,
            payload,
        })
    }
}

fn inactive(error: Failure) -> Error {
    if matches!(error, Failure::NotFound) {
        Error::Inactive
    } else {
        error.into()
    }
}

fn check_view<D>(
    view: &TrialView<D>,
    trial: ExamTrial,
    pool: Hash,
    posts: &[Hash],
) -> Result<(), Error> {
    if view.trial() != trial
        || view.view().base() != pool
        || view.view().posts() != posts
        || !view
            .openings()
            .iter()
            .map(|post| post.tx_id)
            .eq(posts.iter().copied())
    {
        return Err(Error::View);
    }
    Ok(())
}

fn verify_delay(
    proof: &DelayProof,
    input: &DrawInput,
    parameters: &OrderParameters,
    allowance: &mut Allowance,
) -> Result<Hash, Error> {
    let (segments, steps) = DelayProof::dimensions(parameters);
    if proof.ends().len() != segments {
        return Err(nacre_codec::Error::InvalidValue("delay segment count").into());
    }
    // Reserve the entire trajectory before starting. The verifier retains at
    // most one in-state checkpoint and makes no copy of the end list.
    let demand = delay_demand(segments as u64, steps)?;
    allowance.charge(Allowance {
        work: demand,
        scratch: 2 * size_of::<DrawInput>() as u64,
    })?;
    Ok(proof.verify(input, parameters)?.hash())
}

fn delay_demand(segments: u64, steps: u64) -> Result<u64, Error> {
    segments
        .checked_mul(steps)
        .and_then(|n| n.checked_add(2))
        .ok_or(Error::Overflow)
}

/// The stored rows of a draw under the anchor's rules: the founding Pool
/// policy's (1000 under policy 3, 1544 under policy 2), else 1544.
fn draw_rows(parameters: &OrderParameters) -> usize {
    parameters
        .founding_policy()
        .map_or(nacre_exam::DRAW_ROWS, nacre_codec::exam::stored_rows)
}

fn derive_draw<D>(
    view: &TrialView<D>,
    seed: Hash,
    rows: usize,
    allowance: &mut Allowance,
) -> Result<(Hash, Hash), Error> {
    // Provision ordered items, canonical bytes and the sparse permutation.
    let scratch = (rows * size_of::<DrawItem>()
        + DrawReceipt::MAX_ENCODED_LEN
        + rows * 2 * size_of::<(u32, u32)>()) as u64;
    let work = (rows
        * (2 * nacre_exam::DrawKey::MAX_ENCODED_LEN + nacre_exam::Row::MIN_ENCODED_LEN)
        + DrawReceipt::MAX_ENCODED_LEN) as u64;
    allowance.charge(Allowance { work, scratch })?;
    let draw = view.draw(seed).map_err(|_| Error::View)?;
    if draw.items().len() != rows {
        return Err(Error::View);
    }
    Ok((view.view().hash(), draw.hash()))
}

fn reveal_size(length: usize, maximum: usize) -> Result<(), Error> {
    if length > maximum {
        return Err(nacre_codec::Error::LengthLimit {
            length: length as u64,
            max: maximum,
        }
        .into());
    }
    Ok(())
}

fn payload_length(signed: u64, actual: usize) -> Result<u64, Error> {
    let actual = u64::try_from(actual).map_err(|_| Error::Overflow)?;
    if signed != actual {
        return Err(TrialError::Opening.into());
    }
    Ok(actual)
}

fn verify_opening_authority(
    ledger: &Ledger,
    height: u64,
    commitment: &VerifiedCommitment,
    core: &[u8],
    mut reader: Reader<'_>,
    active: AuthorityPolicy,
) -> Result<(), Error> {
    let proof = AuthorityContent::read(&mut reader, active.caps).map_err(Error::Authority)?;
    if reader.remaining() != 0 {
        return Err(nacre_codec::Error::TrailingBytes(reader.remaining()).into());
    }
    verify_reveal(
        ledger,
        height,
        commitment,
        core,
        &proof,
        commitment.policy(),
    )
    .map_err(Error::Authority)
}

pub(super) fn opening_demand(
    registration: usize,
    signed: usize,
    payload: u64,
) -> Result<Allowance, Error> {
    // Registration framing and declaration, one payload decode and
    // declaration derivation, and verification of up to three authorities.
    let bytes = (registration as u64)
        .checked_add(signed as u64)
        .and_then(|n| n.checked_add(payload))
        .ok_or(Error::Overflow)?;
    let demand = |passes: u64, fixed: u64| {
        bytes
            .checked_mul(passes)
            .and_then(|n| n.checked_add(fixed))
            .ok_or(Error::Overflow)
    };
    Ok(Allowance {
        work: demand(8, 3 * HYBRID_WORK + 3 * ACCOUNT_SCRATCH)?,
        scratch: demand(8, HYBRID_SCRATCH + ACCOUNT_SCRATCH)?,
    })
}

pub(crate) fn decode_registration<'a>(
    bytes: &'a [u8],
    limits: &Limits,
) -> Result<(CommitmentCore<'a>, Declaration, &'a [u8]), Error> {
    let (core, declaration, wire, _) = decode_registration_with_repair(bytes, limits)?;
    Ok((core, declaration, wire))
}

pub(crate) fn decode_registration_with_repair<'a>(
    bytes: &'a [u8],
    limits: &Limits,
) -> Result<(CommitmentCore<'a>, Declaration, &'a [u8], bool), Error> {
    let mut reader = Reader::new(bytes);
    let mut declaration = None;
    let mut decode = |reader: &mut Reader<'a>| {
        declaration = Some(Declaration::decode_registration_from(reader, limits)?.decode(limits)?);
        Ok::<(), Error>(())
    };
    // A version 8 core keeps its pledge terms in the signed bytes. An
    // unknown leading u16 fails the version check of the prepared form.
    let (core, repair_only) = if super::pledged(bytes) {
        let pledged = nacre_rules::PledgedCore::decode_prefix(&mut reader, &mut decode)?;
        (super::pledged_view(&pledged), pledged.repair_only)
    } else {
        let version = super::claimed_version(bytes).unwrap_or_default();
        (
            CommitmentCore::decode_prefix_for(&mut reader, version, &mut decode)?,
            false,
        )
    };
    let wire = &bytes[..bytes.len() - reader.remaining()];
    Ok((
        core,
        declaration.expect("decoded registration declaration"),
        wire,
        repair_only,
    ))
}

#[derive(Clone, Copy)]
pub(crate) struct Assigned(TrialDraw);

/// Intersection of the anchor and live proposal-bit maps from checked replay.
#[derive(Clone, Copy)]
pub(crate) struct Signals {
    pub at: At,
    pub mask: u32,
}

impl Signals {
    /// Bits the author may sign at `at`: the checked anchor and live map
    /// limited to the local preference for the same proposal IDs. The
    /// preference alone is never a vote. Only an accepted signed reveal
    /// adds its gain, and abstention adds to totals only.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn preferred(at: At, checked: u32, preference: u32) -> Self {
        Self {
            at,
            mask: checked & preference,
        }
    }
}

pub(crate) struct Opening {
    pub registration: Arc<[u8]>,
    pub commitment: Arc<VerifiedCommitment>,
    pub signed: Arc<[u8]>,
    pub payload: Option<Arc<[u8]>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) struct Review {
    pub commit: Hash,
    pub opening: Hash,
    pub author: Hash,
    pub seed: Hash,
    pub view: Hash,
    pub draw: Hash,
    pub input: Hash,
    pub payload: Hash,
    pub length: u64,
    pub signed_length: u64,
    pub signals: u32,
    pub landing: u64,
    #[serde(default)]
    pub expected: Option<Hash>,
    #[serde(default)]
    pub rebase: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Approval(Review);

impl Approval {
    /// True only for the exact review the human approved.
    pub(crate) fn covers(self, review: Review) -> bool {
        self.0 == review
    }
}

#[derive(Clone)]
pub(crate) struct Prepared {
    branch: BranchSnapshot,
    dates: TrialHeights,
    review: Review,
    signed: Arc<[u8]>,
    payload: Arc<[u8]>,
}

impl PartialEq for Prepared {
    fn eq(&self, other: &Self) -> bool {
        // The reviewed IDs and lengths cover both immutable byte strings.
        self.branch == other.branch && self.dates == other.dates && self.review == other.review
    }
}
impl Eq for Prepared {}

impl Prepared {
    pub(crate) fn review(&self) -> Review {
        self.review
    }

    pub(crate) fn head(&self) -> At {
        self.branch.head
    }

    pub(crate) fn branch(&self) -> BranchSnapshot {
        self.branch
    }

    pub(crate) fn approve(&self, confirm: impl FnOnce(Review) -> bool) -> Result<Approval, Error> {
        if !confirm(self.review) {
            return Err(Error::Approval);
        }
        Ok(Approval(self.review))
    }

    pub(crate) fn check_approval(&self, approval: Approval) -> Result<(), Error> {
        if approval.0 != self.review {
            return Err(Error::Approval);
        }
        Ok(())
    }

    pub(crate) fn check_publication_window(&self) -> Result<(), Error> {
        publication_height(self.head().height, self.dates).map(|_| ())
    }

    /// Called only under the same serialized owner as the live checked
    /// branch, permission and metered permit. A recorded attempt remains
    /// potentially disclosed across reorgs.
    ///
    /// `stage` durably keeps the signed opening in protected storage before
    /// the decision is recorded (13:924–929). Nothing is transmitted there:
    /// the recorded decision is the producer's permission to consume the
    /// staged bytes. A failed stage records nothing, so a retry stays a
    /// first attempt. Staged bytes without a decision are never consumed.
    pub(crate) fn disclose(
        &self,
        approval: Approval,
        attempt: Attempt,
        journal: &mut dyn Journal,
        stage: impl FnOnce(Review, &[u8], &[u8]) -> Result<(), Error>,
    ) -> Result<Hash, Error> {
        self.check_publication_window()?;
        self.check_approval(approval)?;
        let head = self.branch.head;
        // A recorded decision keeps its attempt consumed. A retry on the
        // same draw never stages the secret again.
        if journal
            .decisions(self.review.commit)?
            .iter()
            .any(|old| old.review.draw == self.review.draw)
        {
            return Err(Error::Duplicate);
        }
        stage(self.review, &self.signed, &self.payload)?;
        journal.record(Decision {
            review: self.review,
            attempt,
            head: head.block_id,
            checked_through: head.height,
        })?;
        Ok(self.review.opening)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) struct Attempt {
    pub id: Hash,
    pub grant: Hash,
    pub job: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub(crate) struct Decision {
    pub review: Review,
    pub attempt: Attempt,
    pub head: Hash,
    pub checked_through: u64,
}

impl Decision {
    /// Recheck a durable disclosure against the current landing parent. Its
    /// historical head may have moved while its approved draw and terms survive.
    pub(crate) fn recheck_landing<S: CatalogSource, D: Clone>(
        self,
        node: &Coordinator<S, D>,
        proof: &TrialProof,
        signed: Arc<[u8]>,
        payload: Arc<[u8]>,
        allowance: &mut Allowance,
    ) -> Result<(), Error> {
        let checked = Checked::read(node, proof.start, self.review.commit, &mut 2)?;
        if publication_height(checked.head.at().height, checked.dates)? != self.review.landing {
            return Err(Error::Expired);
        }
        let current = checked.prepare_current(proof, signed, payload, allowance)?;
        current.check_approval(Approval(self.review))
    }
}

pub(crate) trait Journal {
    /// Verify the protected opening receipt and durably append this decision
    /// before returning. Duplicate (commit, draw) pairs must fail.
    /// Preserve prior records even when submission fails or the branch rolls
    /// back. Keep the salt and payload in the protected store.
    fn record(&mut self, decision: Decision) -> Result<(), Error>;

    /// Every durable decision for this signed commitment ID, in a stable
    /// order. Restart recovery reads these to keep each possible disclosure
    /// visible. A failed read must not be treated as no disclosure.
    fn decisions(&self, commit: Hash) -> Result<Vec<Decision>, Error>;
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        fs,
        io::Write,
        path::{Path, PathBuf},
    };

    use nacre_codec::{Encode, Network, VarU64};
    use nacre_crypto::{HybridSecretKey, Key, Net, Sig, SigningMessage, SigningPurpose};
    use nacre_edit::{Kind, Op, Origin, Recipe, Region, Span};
    use nacre_exam::{Catalog, CatalogPins, ExamHistory, Fixture, ObjectKey, View};
    use nacre_ledger::{AuthRule, Proof, Signer, TrainingAttempt, verify_commitment};
    use nacre_model::Profile;
    use nacre_order::BlockHeader;
    use nacre_replay::{TraceFile, fixture_genesis_objects, live_documents, parse_hash};
    use nacre_rules::{GenesisBundle, ParameterTable, PoolCommitments, trials::hiding_preimage};

    use super::*;
    use crate::training::enroll::tests::{Scratch, private};

    const TIME: u64 = 1_800_000_000_000;
    const TEST_ALLOWANCE: Allowance = Allowance {
        work: 1 << 30,
        scratch: 1 << 27,
    };

    #[derive(Clone, Copy)]
    pub(crate) struct Source<'a>(&'a TraceFile);
    pub(crate) type Node<'a> = Coordinator<Source<'a>, Fixture>;

    impl CatalogSource for Source<'_> {
        fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            Ok(self.0.get(key.kind.name(), &key.id).map(|row| {
                assert!(row.wire().len() <= max);
                row.wire().to_vec()
            }))
        }
    }

    fn repository() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    fn base<'a>(path: &Path, objects: &'a TraceFile) -> (Node<'a>, ExamHistory<Fixture>) {
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("profile 0 tokenizer");
        nacre_text::Tokenizer::load(tokenizer).expect("verify profile 0 tokenizer");
        let object = |kind, summary| {
            let hash = parse_hash(objects.summary(summary).unwrap().as_str().unwrap()).unwrap();
            objects.get(kind, &hash).unwrap().wire()
        };
        let pool =
            PoolCommitments::from_raw(object("Pool", "pool"), object("Suites", "guards")).unwrap();
        let table = ParameterTable::private_tiny()
            .with_values(&[(6, "InitialWork", 1)])
            .unwrap();
        let genesis = GenesisBundle::build(
            Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap(),
            TIME,
            Profile::NacreTiny,
            &live_documents(repository()).unwrap(),
            &table,
            pool,
        )
        .unwrap()
        .genesis;
        let mut source = Source(objects);
        let catalog = Catalog::stage_fixture(
            CatalogPins {
                pool: genesis.pool,
                suites: genesis.guards,
                tokenizer: genesis.tokenizer,
            },
            genesis.network,
            genesis.zero_model,
            &mut source,
        )
        .unwrap();
        let node = Coordinator::fixture(path, &genesis, &table, source, vec![]).unwrap();
        (node, ExamHistory::new(catalog))
    }

    fn edit() -> EditPayload {
        EditPayload {
            kind: Kind::Add,
            rebase: false,
            operations: vec![Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: 1 }; 2],
                },
                values: vec![1.0f32.to_bits()],
            }],
            recipe: Recipe {
                method: "reveal-fixture".into(),
                optimizer: "none".into(),
                settings: vec![],
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "reveal-fixture".into(),
                },
                probes: vec![],
                data: vec![],
            },
        }
    }

    fn secret(i: u8) -> HybridSecretKey {
        HybridSecretKey::from_seeds(&[i; 32], &[i + 1; 32]).unwrap()
    }

    fn initial(secret: &HybridSecretKey) -> AuthRule {
        AuthRule::Single(Box::new(secret.public_key().unwrap()))
    }

    fn sign(
        secret: &HybridSecretKey,
        net: Net,
        purpose: SigningPurpose,
        core: &[u8],
        signer: Signer,
        rule: Option<AuthRule>,
    ) -> AuthorityContent {
        let message = SigningMessage::from_core(net, purpose, core).unwrap();
        AuthorityContent {
            signer,
            initial: rule,
            proof: Proof::new(vec![secret.sign(&message).unwrap()]).unwrap(),
        }
    }

    fn delegate(
        primary: &HybridSecretKey,
        delegate: &HybridSecretKey,
        attempt: TrainingAttempt,
        author: Hash,
        policy: AuthorityPolicy,
    ) -> Signer {
        let delegate = Key::new(delegate.public_key().unwrap(), policy.caps.key_bytes).unwrap();
        let grant = nacre_ledger::AccountSigningContext::from_training_delegation(
            attempt, author, &delegate, policy,
        )
        .unwrap();
        let grant = Sig::new(
            primary.sign(grant.message()).unwrap(),
            policy.caps.sig_bytes,
        )
        .unwrap();
        Signer::TrainingDelegate {
            delegate: Box::new(delegate),
            grant: Box::new(grant),
        }
    }

    struct Pending {
        registration: Arc<[u8]>,
        commitment: Arc<VerifiedCommitment>,
        salt: Hash,
        payload: Arc<[u8]>,
        signer: Signer,
        primary: HybridSecretKey,
        signing: HybridSecretKey,
    }

    impl Pending {
        fn id(&self) -> Hash {
            self.commitment.id()
        }

        fn core(&self, assigned: Assigned) -> RevealCore {
            RevealCore {
                context: assigned.0.context,
                commit: self.id(),
                author: self.commitment.author(),
                draw: assigned.0.draw,
                salt: self.salt,
                payload: h(HashContext::EditPayload, &self.payload),
                length: self.payload.len() as u64,
                signals: 0,
            }
        }

        fn opening(&self, core: RevealCore) -> Opening {
            self.opening_by(core, &self.signing, self.signer.clone())
        }

        fn opening_by(
            &self,
            core: RevealCore,
            secret: &HybridSecretKey,
            signer: Signer,
        ) -> Opening {
            let mut wire = core.wire();
            let proof = sign(
                secret,
                self.commitment.attempt().net,
                SigningPurpose::RevealSign,
                &wire,
                signer,
                Some(initial(&self.primary)),
            );
            wire.extend(proof.to_nbe(self.commitment.policy().caps).unwrap());
            Opening {
                registration: Arc::clone(&self.registration),
                commitment: Arc::clone(&self.commitment),
                signed: wire.into(),
                payload: Some(Arc::clone(&self.payload)),
            }
        }
    }

    fn register(
        node: &mut Node<'_>,
        start: u64,
        delegated: bool,
        expected: Option<Hash>,
    ) -> Pending {
        register_edit(node, start, delegated, expected, edit())
    }

    fn register_edit(
        node: &mut Node<'_>,
        start: u64,
        delegated: bool,
        expected: Option<Hash>,
        edit: EditPayload,
    ) -> Pending {
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().height + 1, start);
        let wire = pin.training_wire(start).unwrap();
        let attempt = wire.attempt;
        let mut policy = wire.authority;
        policy.commit_bytes = wire.commitment_bytes.try_into().unwrap();
        let primary = secret((start * 10) as u8);
        let signing = if delegated {
            secret(50)
        } else {
            secret((start * 10) as u8)
        };
        let rule = initial(&primary);
        let author = h(HashContext::Account, &rule.encode_to_vec());
        let signer = if delegated {
            delegate(&primary, &signing, attempt, author, policy)
        } else {
            Signer::Master
        };
        let payload: Arc<[u8]> = edit.encode(&wire.edit).unwrap().into();
        let declared = edit.declaration(start - 1, &wire.edit).unwrap();
        let declaration = declared.encode(&wire.edit).unwrap();
        let context = TrainingContext {
            net: (attempt.net.network_id(), attempt.net.fork_id()),
            anchor: attempt.anchor,
            start,
            trial: attempt.trial,
        };
        let salt = [start as u8; 32];
        let mut core = CommitmentCore {
            context,
            author,
            payer: author,
            rules: pin.genesis().rules,
            pool: pin.genesis().pool,
            hidden: h(
                HashContext::CommitHide,
                &hiding_preimage(context, author, salt, h(HashContext::EditPayload, &payload)),
            ),
            bounty: None,
            expected,
            declaration: &declaration,
            fee: 0,
            stamp: 0,
        };
        let bits = pin.parameters().value(6, "StampBits").unwrap()
            + pin.parameters().value(6, "FreeBits").unwrap()
            + if declared.changes.is_empty() {
                0
            } else {
                pin.parameters().value(6, "StructureBits").unwrap()
            };
        let mut raw = loop {
            let raw = core.wire();
            if nacre_rules::admission::stamp_passes(&raw, bits as u32) {
                break raw;
            }
            core.stamp = core.stamp.checked_add(1).unwrap();
        };
        let proof = sign(
            &signing,
            attempt.net,
            SigningPurpose::CommitSign,
            &raw,
            signer.clone(),
            Some(rule),
        );
        let commitment =
            verify_commitment(pin.ledger().ledger(), attempt, &raw, &proof, None, policy).unwrap();
        raw.extend(proof.to_nbe(policy.caps).unwrap());
        false.encode(&mut raw);
        let (mut input, _, key, enrolled) = node
            .prepare_registration_block_with_budget(
                pin.snapshot(),
                [77; 32],
                TIME + 600_000 * start,
                [raw.as_slice()],
                1,
                raw.len(),
            )
            .unwrap();
        assert_eq!(enrolled, [commitment.id()]);
        let mut header = BlockHeader::decode_exact(&input.header).unwrap();
        loop {
            match header.verify_work(&key) {
                Ok(()) => break,
                Err(nacre_codec::Error::InvalidValue("block puzzle")) => header.nonce += 1,
                Err(error) => panic!("fixture work: {error}"),
            }
        }
        input.header = header.encode_to_vec();
        let block = node.stage(input).unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, block);
        Pending {
            registration: raw.into(),
            commitment: Arc::new(commitment),
            salt,
            payload,
            signer,
            primary,
            signing,
        }
    }

    fn append(node: &mut Node<'_>) -> Hash {
        let parent = node.read(Select::Head).unwrap().at().block_id;
        let block = node.stage_fixture_payment(parent, [77; 32]).unwrap();
        node.follow([]).unwrap();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, block);
        block
    }

    fn trial_view(history: &mut ExamHistory<Fixture>, pending: &Pending) -> TrialView<Fixture> {
        let attempt = pending.commitment.attempt();
        history
            .record_view(
                ExamTrial {
                    anchor: attempt.anchor,
                    start: attempt.start,
                    trial: attempt.trial,
                    draw_height: attempt.start + 4,
                },
                &[],
                |_| panic!("empty checked View has no opening lookups"),
            )
            .unwrap()
            .clone()
    }

    fn delay_proof(node: &Node<'_>, start: u64) -> TrialProof {
        let head = node.read(Select::Head).unwrap();
        let trial = head.trial(start).unwrap();
        let anchor = node
            .read_on(head.snapshot(), Select::Height(start - 1))
            .unwrap();
        let draw = head.ancestor(trial.heights.s).unwrap();
        let input = DrawInput {
            network: draw.network,
            fork: draw.fork,
            s: draw.height,
            block_id: draw.block_id,
        };
        let parameters = OrderParameters::from_table(anchor.parameters()).unwrap();
        let (delay, seed) = DelayProof::generate(&input, &parameters).unwrap();
        TrialProof {
            anchor: trial.anchor,
            start,
            trial: trial.heights.j,
            draw_height: draw.height,
            draw_block: draw.block_id,
            seed: seed.hash(),
            delay,
        }
    }

    fn checked<'a>(node: &'a Node<'_>, pending: &Pending) -> Checked<'a, Fixture> {
        Checked::read(
            node,
            pending.commitment.attempt().start,
            pending.id(),
            &mut 1,
        )
        .unwrap()
    }

    fn mask(checked: &Checked<'_, Fixture>, bits: u32) -> Signals {
        Signals {
            at: checked.head.at(),
            mask: bits,
        }
    }

    /// The trial draw's stored rows follow the anchor's founding Pool
    /// policy: 1000 under policy 3, 1544 under policy 2 and earlier rules.
    #[test]
    fn trial_draw_rows_follow_the_founding_pool_policy() {
        let money = nacre_rules::SafetyMoney::default();
        let founding =
            |table: nacre_rules::ParameterTable| OrderParameters::from_founding(&table).unwrap();
        let production = founding(nacre_rules::ParameterTable::founding(money).unwrap());
        let tiny = founding(nacre_rules::ParameterTable::founding_tiny(money).unwrap());
        assert_eq!(draw_rows(&production), 1000);
        assert_eq!(draw_rows(&tiny), 1544);
        assert_eq!(draw_rows(&OrderParameters::private_tiny()), 1544);
    }

    fn assignment(
        checked: &Checked<'_, Fixture>,
        view: &TrialView<Fixture>,
        proof: &TrialProof,
    ) -> Assigned {
        let assigned = checked
            .assign(checked.input, view, Some(proof), &mut { TEST_ALLOWANCE })
            .unwrap();
        let draw = view.draw(proof.seed).unwrap();
        assert_eq!(draw.items().len(), 1544);
        assert_eq!(
            (assigned.0.view, assigned.0.draw),
            (view.view().hash(), draw.receipt().hash())
        );
        assert_ne!(assigned.0.view, view.view().base());
        assigned
    }

    #[allow(
        dead_code,
        reason = "The executable harness tests durable local duties"
    )]
    pub(crate) fn with_registered_edit(test: impl FnOnce(&mut Node<'_>, &Path, Hash)) {
        let archive = Scratch::new();
        let objects = fixture_genesis_objects(repository()).unwrap();
        let (mut node, _) = base(&archive.0, &objects);
        let pending = register(&mut node, 1, false, None);
        test(&mut node, &archive.0, pending.id());
    }

    pub(crate) fn with_structural_registered_edit(test: impl FnOnce(&Node<'_>, Hash)) {
        let archive = Scratch::new();
        let objects = fixture_genesis_objects(repository()).unwrap();
        let (mut node, _) = base(&archive.0, &objects);
        let pin = node.read(Select::Head).unwrap();
        let manifest = pin.manifest().unwrap();
        let nacre_model::FeedForward::Dense { width } = manifest.config().layers[0].feed_forward
        else {
            panic!("expected a dense first layer");
        };
        let mut payload = edit();
        payload.operations.insert(
            0,
            Op::Widen {
                layer: nacre_edit::LayerRef::Main(0),
                new_intermediate: width as u32 + 16,
            },
        );
        let pending = register_edit(&mut node, 1, false, None, payload);
        test(&node, pending.id());
    }

    pub(crate) fn with_large_registered_edit(test: impl FnOnce(&Node<'_>, Hash)) {
        let archive = Scratch::new();
        let objects = fixture_genesis_objects(repository()).unwrap();
        let (mut node, _) = base(&archive.0, &objects);
        let mut payload = edit();
        payload.operations = (0..16_384)
            .map(|row| Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![
                        Span {
                            lo: row,
                            hi: row + 1,
                        },
                        Span { lo: 0, hi: 1 },
                    ],
                },
                values: vec![1.0f32.to_bits()],
            })
            .collect();
        let pending = register_edit(&mut node, 1, false, None, payload);
        test(&node, pending.id());
    }

    pub(crate) fn operation_opening(
        mut completed: impl FnMut(&Node<'_>, u64) -> Option<TrialProof>,
    ) -> Prepared {
        let archive = Scratch::new();
        let objects = fixture_genesis_objects(repository()).unwrap();
        let (mut node, mut history) = base(&archive.0, &objects);
        let pending = register(&mut node, 1, false, None);
        let view = trial_view(&mut history, &pending);
        for height in 2..=6 {
            append(&mut node);
            assert!(completed(&node, height).is_none());
        }
        append(&mut node);
        let proof = completed(&node, 7).expect("completion after burial");
        let checked = checked(&node, &pending);
        let draw = assignment(&checked, &view, &proof);
        checked
            .prepare(
                draw,
                pending.opening(pending.core(draw)),
                mask(&checked, 0),
                &mut { TEST_ALLOWANCE },
            )
            .unwrap()
    }

    pub(crate) struct Disk {
        path: PathBuf,
        pub(crate) fail: bool,
        /// Fail only the append, after a successful read.
        pub(crate) fail_record: bool,
    }

    impl Disk {
        pub(crate) fn new(path: &Path) -> Self {
            Self {
                path: path.into(),
                fail: false,
                fail_record: false,
            }
        }

        pub(crate) fn decision(&self, review: Review) -> Option<Decision> {
            fs::read(self.path.join(Self::filename(review)))
                .ok()
                .map(|wire| serde_json::from_slice(&wire).unwrap())
        }

        fn filename(review: Review) -> String {
            format!(
                "{}-{}",
                blake3::Hash::from(review.commit),
                blake3::Hash::from(review.draw)
            )
        }
    }

    impl Journal for Disk {
        fn record(&mut self, decision: Decision) -> Result<(), Error> {
            if self.fail || self.fail_record {
                return Err(Error::Storage);
            }
            let target = self.path.join(Self::filename(decision.review));
            let staged = self.path.join("decision.tmp");
            let mut file = private::file(&staged).map_err(|_| Error::Storage)?;
            let result = (|| {
                file.write_all(&serde_json::to_vec(&decision).unwrap())
                    .map_err(|_| Error::Storage)?;
                file.sync_all().map_err(|_| Error::Storage)?;
                fs::hard_link(&staged, &target).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::AlreadyExists {
                        Error::Duplicate
                    } else {
                        Error::Storage
                    }
                })
            })();
            fs::remove_file(staged).map_err(|_| Error::Storage)?;
            private::sync_dir(&self.path).map_err(|_| Error::Storage)?;
            result
        }

        fn decisions(&self, commit: Hash) -> Result<Vec<Decision>, Error> {
            if self.fail {
                return Err(Error::Storage);
            }
            let prefix = format!("{}-", blake3::Hash::from(commit));
            let mut names = Vec::new();
            for entry in fs::read_dir(&self.path).map_err(|_| Error::Storage)? {
                let name = entry.map_err(|_| Error::Storage)?.file_name();
                let name = name.to_str().ok_or(Error::Storage)?.to_owned();
                if name.starts_with(&prefix) {
                    names.push(name);
                }
            }
            names.sort();
            names
                .into_iter()
                .map(|name| {
                    let wire = fs::read(self.path.join(name)).map_err(|_| Error::Storage)?;
                    let decision: Decision =
                        serde_json::from_slice(&wire).map_err(|_| Error::Storage)?;
                    if decision.review.commit != commit {
                        return Err(Error::Storage);
                    }
                    Ok(decision)
                })
                .collect()
        }
    }

    /// The human approval of one exact review, as the terminal shows it.
    pub(crate) fn approved(review: Review) -> Approval {
        Approval(review)
    }

    fn first_disclosure(prepared: &Prepared, disk: &mut Disk) -> Approval {
        let review = prepared.review();
        assert!(matches!(prepared.approve(|_| false), Err(Error::Approval)));
        let approved = prepared.approve(|shown| shown == review).unwrap();
        let attempt = Attempt {
            id: [1; 32],
            grant: [2; 32],
            job: [3; 32],
        };
        // The opening is staged before the decision. A journal
        // failure after the stage records nothing, and the staged bytes stay
        // unconsumed because no decision permits them.
        disk.fail_record = true;
        let mut staged = 0;
        assert!(matches!(
            prepared.disclose(approved, attempt, disk, |_, _, _| {
                staged += 1;
                Ok(())
            }),
            Err(Error::Storage)
        ));
        assert_eq!((staged, disk.decision(review)), (1, None));
        disk.fail_record = false;
        // An unreadable journal is never taken as no disclosure.
        disk.fail = true;
        assert!(matches!(
            prepared.disclose(approved, attempt, disk, |_, _, _| panic!("unread journal")),
            Err(Error::Storage)
        ));
        disk.fail = false;
        // A failed stage, as after a crash before its file is installed,
        // records no decision. The retry is still a first attempt.
        let reopen = Disk::new(&disk.path);
        assert!(matches!(
            prepared.disclose(approved, attempt, disk, |decision, wire, payload| {
                assert_eq!(reopen.decision(decision), None);
                assert_eq!(h(HashContext::Reveal, wire), review.opening);
                assert_eq!(h(HashContext::EditPayload, payload), review.payload);
                Err(Error::Delivery)
            }),
            Err(Error::Delivery)
        ));
        assert_eq!(disk.decision(review), None);
        assert_eq!(
            prepared
                .disclose(approved, attempt, disk, |decision, _, _| {
                    assert_eq!(reopen.decision(decision), None);
                    Ok(())
                })
                .unwrap(),
            review.opening
        );
        let durable = reopen.decision(review).unwrap();
        assert_eq!(durable.review, review);
        assert_eq!(durable.attempt, attempt);
        assert_eq!(durable.checked_through, 7);
        assert_eq!(durable.head, prepared.head().block_id);
        // The recorded decision keeps the attempt consumed. A retry never
        // stages the secret again.
        assert!(matches!(
            prepared.disclose(approved, attempt, disk, |_, _, _| panic!(
                "duplicate disclosure staged"
            )),
            Err(Error::Duplicate)
        ));
        approved
    }

    #[test]
    fn draw_release() {
        let archive = Scratch::new();
        let state = Scratch::new();
        let objects = fixture_genesis_objects(repository()).unwrap();
        let (mut node, mut history) = base(&archive.0, &objects);
        let first = register(&mut node, 1, false, None);
        let predicted = node.read(Select::Head).unwrap().release().point.model;
        let second = register(&mut node, 2, true, Some(predicted));
        let first_view = trial_view(&mut history, &first);
        let second_view = trial_view(&mut history, &second);
        assert_eq!(first_view.view().base(), second_view.view().base());
        assert_eq!(first_view.view().hash(), second_view.view().hash());

        append(&mut node);
        let fork = append(&mut node);
        assert!(matches!(
            Checked::read(&node, 0, first.id(), &mut 1),
            Err(Error::Inactive)
        ));
        assert!(matches!(
            Checked::read(&node, 1, first.id(), &mut 1),
            Err(Error::Early)
        ));
        append(&mut node);
        let first_completion = delay_proof(&node, 1);
        assert_eq!(first_completion.draw_height, 5);
        assert!(matches!(
            Checked::read(&node, 1, first.id(), &mut 1),
            Err(Error::Early)
        ));
        append(&mut node);

        exercise_first_release(
            &mut node,
            &first_completion,
            fork,
            &first,
            &second,
            &first_view,
            &second_view,
            &state.0,
        );
        ordered_view(history, &second_view);
        // Integration targets include the pure training cases by path.
        // Only the executable test harness owns the local registry.
        if option_env!("CARGO_BIN_NAME") == Some("nacre") {
            reserved_attempts();
        }
    }

    #[test]
    fn released_opening_survives_replacement_after_its_draw() {
        let archive = Scratch::new();
        let objects = fixture_genesis_objects(repository()).unwrap();
        let (mut node, mut history) = base(&archive.0, &objects);
        let pending = register(&mut node, 1, false, None);
        let view = trial_view(&mut history, &pending);
        for _ in 2..=6 {
            append(&mut node);
        }
        let common = node.read(Select::Head).unwrap().at().block_id;
        let disclosed_at = append(&mut node);
        let proof = delay_proof(&node, 1);
        let old = checked(&node, &pending);
        let draw = assignment(&old, &view, &proof);
        let prepared = old
            .prepare_current(
                &proof,
                pending.opening(pending.core(draw)).signed,
                Arc::clone(&pending.payload),
                &mut { TEST_ALLOWANCE },
            )
            .unwrap();
        let review = prepared.review();
        let mut disk = Disk::new(&archive.0);
        let attempt = Attempt {
            id: [4; 32],
            grant: [5; 32],
            job: pending.id(),
        };
        let approved = prepared.approve(|terms| terms == review).unwrap();
        prepared
            .disclose(approved, attempt, &mut disk, |_, _, _| Ok(()))
            .unwrap();

        let mut branch = common;
        for _ in 7..review.landing {
            branch = node.stage_fixture_payment(branch, [92; 32]).unwrap();
        }
        assert_eq!(node.follow([]).unwrap().common_height, 6);
        let landing = checked(&node, &pending);
        assert_ne!(landing.head.ancestor(7).unwrap().block_id, disclosed_at);
        let saved = disk.decision(review).unwrap();
        let recheck = |review, signed| {
            Decision { review, ..saved }.recheck_landing(
                &node,
                &proof,
                signed,
                Arc::clone(&prepared.payload),
                &mut { TEST_ALLOWANCE },
            )
        };
        recheck(review, Arc::clone(&prepared.signed)).unwrap();
        assert!(matches!(
            recheck(
                Review {
                    seed: [0; 32],
                    ..review
                },
                Arc::clone(&prepared.signed)
            ),
            Err(Error::Approval),
        ));
        let mut damaged = prepared.signed.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(recheck(review, damaged.into()).is_err());
        assert_eq!(disk.decisions(review.commit).unwrap().len(), 1);
    }

    fn reserved_attempts() {
        // The operation is registered in the binary's private local table.
        // Exercise that actual dispatch path as part of this gate.
        const CASE: &str = "work_reveal_checks_the_reserved_opening_at_execution";
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([CASE, "--test-threads=1", "--format=pretty", "--color=never"])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success()
                && stdout
                    .lines()
                    .any(|line| line.starts_with("test ")
                        && line.ends_with(&format!("::{CASE} ... ok")))
                && stdout.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "The fixture advances two independently enrolled trials"
    )]
    fn exercise_first_release(
        node: &mut Node<'_>,
        proof: &TrialProof,
        fork: Hash,
        first: &Pending,
        second: &Pending,
        first_view: &TrialView<Fixture>,
        second_view: &TrialView<Fixture>,
        journal: &Path,
    ) {
        assert!(matches!(
            Checked::read(node, 1, first.id(), &mut 1),
            Err(Error::Early)
        ));
        assert!(matches!(
            Checked::read(node, 2, second.id(), &mut 1),
            Err(Error::Early)
        ));
        append(node);
        assert!(matches!(
            Checked::read(node, 2, second.id(), &mut 1),
            Err(Error::Early)
        ));
        let checked_first = checked(node, first);
        assert!(matches!(
            checked_first.assign(checked_first.input, first_view, None, &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::DelayPending)
        ));
        let draw = assignment(&checked_first, first_view, proof);
        assert_eq!(
            (
                proof.draw_height,
                checked_first.head.at().height,
                checked_first.dates.first_use
            ),
            (5, 7, 8)
        );
        assert!(matches!(
            checked_first.assign(checked_first.input, second_view, Some(proof), &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::View)
        ));
        let prepared = checked_first
            .prepare(
                draw,
                first.opening(first.core(draw)),
                mask(&checked_first, 0),
                &mut { TEST_ALLOWANCE },
            )
            .unwrap();
        assert_eq!(prepared.review().signed_length, 5597);
        wire_and_resources(&checked_first, first, first_view, draw, proof);
        let mut disk = Disk::new(journal);
        let approved = first_disclosure(&prepared, &mut disk);

        append(node);
        let checked_second = checked(node, second);
        assert!(matches!(
            checked_second.assign(checked_second.input, second_view, None, &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::DelayPending)
        ));
        let proof2 = delay_proof(node, 2);
        let draw2 = assignment(&checked_second, second_view, &proof2);
        assert_eq!(
            (
                proof2.draw_height,
                checked_second.head.at().height,
                checked_second.dates.first_use
            ),
            (6, 8, 9)
        );
        assert_ne!(draw.0.draw, draw2.0.draw);
        let core = second.core(draw2);
        let genuine = second.opening(core);
        let pre_parent = checked_second
            .prepare(draw2, genuine, mask(&checked_second, 0), &mut {
                TEST_ALLOWANCE
            })
            .unwrap();
        let review = pre_parent.review();
        assert_eq!(review.expected, checked_second.registration.expected);
        assert!(review.expected.is_some());
        assert!(!review.rebase);
        let approval = pre_parent.approve(|terms| terms == review).unwrap();
        pre_parent
            .disclose(
                approval,
                Attempt {
                    id: [7; 32],
                    grant: [2; 32],
                    job: [3; 32],
                },
                &mut disk,
                |actual, _, _| {
                    assert_eq!(actual, review);
                    assert!(pre_parent.head().height < actual.landing - 1);
                    Ok(())
                },
            )
            .unwrap();
        let edit_limits = checked_second.head.training_landing(2).unwrap().limits;
        let rebased = EditPayload {
            rebase: true,
            ..edit()
        }
        .encode(&edit_limits)
        .unwrap();
        let mut changed_rebase = second.opening(RevealCore {
            payload: h(HashContext::EditPayload, &rebased),
            length: rebased.len() as u64,
            ..core
        });
        changed_rebase.payload = Some(rebased.into());
        assert!(matches!(
            checked_second.prepare(draw2, changed_rebase, mask(&checked_second, 0), &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::Trial(TrialError::Opening))
        ));
        let other = secret(52);
        let signer = delegate(
            &second.primary,
            &other,
            second.commitment.attempt(),
            core.author,
            second.commitment.policy(),
        );
        assert!(matches!(
            checked_second.prepare(
                draw2,
                second.opening_by(core, &other, signer),
                mask(&checked_second, 0),
                &mut { TEST_ALLOWANCE }
            ),
            Err(Error::Authority(nacre_codec::Error::InvalidValue(
                "reveal delegation mismatch"
            )))
        ));

        let mut replacement = fork;
        for _ in 5..=9 {
            replacement = node.stage_fixture_payment(replacement, [92; 32]).unwrap();
        }
        assert_eq!(node.follow([]).unwrap().common_height, 4);
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, replacement);
        let fresh = checked(node, first);
        let mut wrong_view_at = fresh.input;
        wrong_view_at.block_id = proof.draw_block;
        assert!(matches!(
            fresh.assign(fresh.input, first_view, Some(proof), &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::Trial(TrialError::Draw))
        ));
        let checked_delay = delay_proof(node, 1);
        assert!(matches!(
            fresh.assign(wrong_view_at, first_view, Some(&checked_delay), &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::View)
        ));
        let changed = assignment(&fresh, first_view, &checked_delay);
        assert_eq!(changed.0.view, draw.0.view);
        assert_ne!(changed.0.seed, draw.0.seed);
        assert_ne!(changed.0.draw, draw.0.draw);
        assert!(matches!(
            fresh.prepare(
                draw,
                first.opening(first.core(draw)),
                mask(&fresh, 0),
                &mut { TEST_ALLOWANCE }
            ),
            Err(Error::Trial(TrialError::Draw))
        ));
        assert!(matches!(
            fresh.prepare(
                changed,
                first.opening(first.core(draw)),
                mask(&fresh, 0),
                &mut { TEST_ALLOWANCE }
            ),
            Err(Error::Trial(TrialError::Draw))
        ));
        let fresh = fresh
            .prepare(
                changed,
                first.opening(first.core(changed)),
                mask(&fresh, 0),
                &mut { TEST_ALLOWANCE },
            )
            .unwrap();
        disk = Disk::new(journal);
        assert!(disk.decision(prepared.review()).is_some());
        let attempt = Attempt {
            id: [4; 32],
            grant: [2; 32],
            job: [3; 32],
        };
        assert!(matches!(
            fresh.disclose(approved, attempt, &mut disk, |_, _, _| panic!(
                "stale approval"
            )),
            Err(Error::Approval)
        ));
        assert_eq!(disk.decision(fresh.review()), None);
        let approval = fresh.approve(|review| review == fresh.review()).unwrap();
        assert_eq!(
            fresh
                .disclose(approval, attempt, &mut disk, |_, _, _| Ok(()))
                .unwrap(),
            fresh.review().opening
        );
        assert!(disk.decision(prepared.review()).is_some());
        assert!(disk.decision(fresh.review()).is_some());

        for height in 10..=20 {
            append(node);
            if height == 18 {
                let parent = node.read(Select::Head).unwrap();
                parent.check_training_release(2, second.id(), 0, 0).unwrap();
                assert!(matches!(
                    parent.check_training_release(2, second.id(), 1, 0),
                    Err(Failure::Invalid("parent-position"))
                ));
                assert!(matches!(
                    parent.check_training_release(2, second.id(), 0, 1),
                    Err(Failure::Invalid("inactive proposal signals"))
                ));
            }
            for (pending, landing) in [(first, 18), (second, 19)] {
                let read = Checked::read(
                    node,
                    pending.commitment.attempt().start,
                    pending.id(),
                    &mut 1,
                );
                if height < landing {
                    assert!(read.is_ok(), "checked {height} b={landing}");
                } else {
                    assert!(
                        matches!(read, Err(Error::Expired)),
                        "checked {height} b={landing}"
                    );
                }
            }
        }
        let head = node.read(Select::Head).unwrap();
        for pending in [first, second] {
            let result = head.registration(pending.id(), &mut 1).unwrap();
            assert_eq!(result.attempt, nacre_order::node::TrainingResult::Forfeited);
            assert!(result.accepted.is_none());
        }
        schedule_bounds();
        authority_bounds(first, draw);
    }

    fn schedule_bounds() {
        let table = OrderParameters::private_tiny();
        for (start, s, burial, f, b) in [(1, 5, 7, 8, 18), (2, 6, 8, 9, 19)] {
            let order = OrderHeights::new(&table, 0, start).unwrap();
            let dates = heights(order);
            assert_eq!(
                (
                    dates.draw_input,
                    dates.buried,
                    dates.first_use,
                    dates.landing
                ),
                (s, burial, f, b)
            );
            for checked in [s - 1, s, s + 1, burial - 1] {
                assert!(matches!(
                    publication_height(checked, dates),
                    Err(Error::Early)
                ));
            }
            for publish in [f - 1, f, f + 1] {
                assert_eq!(
                    publication_height(publish - 1, dates).ok(),
                    (publish >= f).then_some(publish)
                );
            }
            for publish in [b - 1, b, b + 1] {
                assert_eq!(order.can_improve(publish), publish == b);
                assert_eq!(
                    publication_height(publish - 1, dates).ok(),
                    (publish <= b).then_some(publish)
                );
            }
        }
    }

    fn wire_and_resources(
        checked: &Checked<'_, Fixture>,
        pending: &Pending,
        view: &TrialView<Fixture>,
        assigned: Assigned,
        proof: &TrialProof,
    ) {
        let parameters = OrderParameters::from_table(checked.anchor.parameters()).unwrap();
        let (segments, steps) = DelayProof::dimensions(&parameters);
        let input = DrawInput {
            network: checked.input.network,
            fork: checked.input.fork,
            s: checked.input.height,
            block_id: checked.input.block_id,
        };
        for n in [segments - 1, segments, segments + 1] {
            let other = parameters
                .with_values(&[(6, "Segments", n as u128)])
                .unwrap();
            let (delay, _) = DelayProof::generate(&input, &other).unwrap();
            let varied = TrialProof {
                delay,
                ..proof.clone()
            };
            let result =
                checked.assign(checked.input, view, Some(&varied), &mut { TEST_ALLOWANCE });
            if n == segments {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Wire(nacre_codec::Error::InvalidValue(
                        "delay segment count"
                    )))
                ));
            }
        }
        for n in [steps - 1, steps, steps + 1] {
            let other = parameters.with_values(&[(6, "Steps", n.into())]).unwrap();
            let (delay, _) = DelayProof::generate(&input, &other).unwrap();
            let varied = TrialProof {
                delay,
                ..proof.clone()
            };
            let result =
                checked.assign(checked.input, view, Some(&varied), &mut { TEST_ALLOWANCE });
            if n == steps {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Wire(nacre_codec::Error::InvalidValue(
                        "delay segment end"
                    )))
                ));
            }
        }
        let mut ends = proof.delay.ends().to_vec();
        ends.last_mut().unwrap()[31] ^= 1;
        let varied = TrialProof {
            delay: DelayProof::new(ends, &parameters).unwrap(),
            ..proof.clone()
        };
        assert!(matches!(
            checked.assign(checked.input, view, Some(&varied), &mut { TEST_ALLOWANCE }),
            Err(Error::Wire(nacre_codec::Error::InvalidValue(
                "delay segment end"
            )))
        ));
        let misreported = TrialProof {
            seed: [0; 32],
            ..proof.clone()
        };
        assert!(matches!(
            checked.assign(checked.input, view, Some(&misreported), &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::Trial(TrialError::Delay))
        ));
        delay_and_draw_allowance(checked, view, proof, input, &parameters);

        let draw_wire = view.draw(proof.seed).unwrap().receipt().encode_to_vec();
        let row_len = nacre_exam::Row::MIN_ENCODED_LEN;
        let start = 2 + 2 * size_of::<Hash>();
        let mut row_reader = Reader::new(&draw_wire[start..]);
        assert_eq!(VarU64::decode(&mut row_reader).unwrap().0, 1544);
        let rows = row_reader.remaining_bytes();
        assert_eq!(rows.len(), 1544 * row_len);
        for n in [1543, 1544, 1545] {
            let mut wire = draw_wire[..start].to_vec();
            VarU64(n).encode(&mut wire);
            wire.extend(&rows[..(n.min(1544) as usize * row_len)]);
            if n == 1545 {
                wire.extend(&rows[..row_len]);
            }
            assert_eq!(DrawReceipt::decode_exact(&wire).is_ok(), n == 1544);
        }

        let core = pending.core(assigned);
        let wire = core.wire();
        for n in [229, 230, 231] {
            let mut candidate = wire.clone();
            candidate.resize(n, 0);
            assert_eq!(
                RevealCore::decode_exact(&candidate).ok(),
                (n == 230).then_some(core)
            );
        }
        let live = AuthorityPolicy::from_table(checked.head.parameters()).unwrap();
        for n in [
            live.reveal_bytes - 1,
            live.reveal_bytes,
            live.reveal_bytes + 1,
        ] {
            assert_eq!(
                reveal_size(n, live.reveal_bytes).is_ok(),
                n <= live.reveal_bytes
            );
        }
        let opening = pending.opening(core);
        for n in [5596, 5597, 5598] {
            let mut wire = opening.signed.to_vec();
            wire.resize(n, 0);
            let result = verify_opening_authority(
                checked.head.ledger().ledger(),
                checked.dates.landing,
                &opening.commitment,
                &wire[..230],
                Reader::new(&wire[230..]),
                live,
            );
            match n {
                5596 => assert!(matches!(
                    result,
                    Err(Error::Authority(nacre_codec::Error::UnexpectedEof { .. }))
                )),
                5597 => assert!(result.is_ok()),
                _ => assert!(matches!(
                    result,
                    Err(Error::Wire(nacre_codec::Error::TrailingBytes(1)))
                )),
            }
        }
        let prepare = |core, available: &mut Allowance| {
            checked.prepare(
                assigned,
                pending.opening(core),
                mask(checked, u32::MAX),
                available,
            )
        };
        for length in [core.length - 1, core.length, core.length + 1] {
            let result = prepare(RevealCore { length, ..core }, &mut { TEST_ALLOWANCE });
            if length == core.length {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::Trial(TrialError::Opening))));
            }
        }
        let mut missing = pending.opening(core);
        missing.payload = None;
        assert!(matches!(
            checked.prepare(assigned, missing, mask(checked, 0), &mut { TEST_ALLOWANCE }),
            Err(Error::MissingPayload)
        ));
        for changed in [
            RevealCore {
                commit: [9; 32],
                ..core
            },
            RevealCore {
                author: [9; 32],
                ..core
            },
            RevealCore {
                salt: [9; 32],
                ..core
            },
            RevealCore {
                payload: [9; 32],
                ..core
            },
        ] {
            assert!(matches!(
                prepare(changed, &mut { TEST_ALLOWANCE }),
                Err(Error::Trial(TrialError::Opening))
            ));
        }
        let high_bit = 1u32 << 31;
        for signals in [high_bit - 1, high_bit, high_bit + 1, u32::MAX] {
            let opening = pending.opening(RevealCore { signals, ..core });
            assert!(matches!(
                checked.prepare(assigned, opening, mask(checked, u32::MAX), &mut {
                    TEST_ALLOWANCE
                }),
                Err(Error::Signals)
            ));
        }
        let mut stale = mask(checked, 0);
        stale.at.height -= 1;
        assert!(matches!(
            checked.prepare(assigned, pending.opening(core), stale, &mut {
                TEST_ALLOWANCE
            }),
            Err(Error::Signals)
        ));
        let mut oversize_signal = wire[..226].to_vec();
        oversize_signal.extend_from_slice(&(u64::from(u32::MAX) + 1).to_le_bytes()[..5]);
        assert!(matches!(
            RevealCore::decode_exact(&oversize_signal),
            Err(nacre_codec::Error::LengthLimit { .. })
        ));

        let mut available = TEST_ALLOWANCE;
        let opening = pending.opening(core);
        let scratch = opening_demand(
            opening.registration.len(),
            opening.signed.len(),
            core.length,
        )
        .unwrap()
        .scratch;
        let expected = checked
            .prepare(assigned, opening, mask(checked, 0), &mut available)
            .unwrap()
            .review();
        let work = TEST_ALLOWANCE.work - available.work;
        for (work_delta, scratch_delta) in [(-1, 0), (0, 0), (1, 0), (0, -1), (0, 1)] {
            let mut available = Allowance {
                work: work.checked_add_signed(work_delta).unwrap(),
                scratch: scratch.checked_add_signed(scratch_delta).unwrap(),
            };
            let result = prepare(core, &mut available);
            if work_delta < 0 || scratch_delta < 0 {
                assert!(matches!(
                    result,
                    Err(Error::Capacity(super::super::Error::Capacity { .. }))
                ));
            } else {
                let review = result.unwrap().review();
                // Randomized signatures produce different signed IDs for the same core.
                assert_eq!(
                    Review {
                        opening: expected.opening,
                        ..review
                    },
                    expected
                );
            }
        }
        let mut cumulative = Allowance {
            work: 2 * work,
            scratch,
        };
        for remaining in [work, 0] {
            assert!(prepare(core, &mut cumulative).is_ok());
            assert_eq!(cumulative.work, remaining);
        }
        assert!(matches!(
            prepare(core, &mut cumulative),
            Err(Error::Capacity(_))
        ));
        assert!(matches!(
            opening_demand(1, 1, u64::MAX),
            Err(Error::Overflow)
        ));
        assert!(matches!(delay_demand(u64::MAX, 2), Err(Error::Overflow)));

        for count in [0, 1, 2] {
            let mut left = count;
            let result = checked.head.registration(pending.id(), &mut left);
            if count == 0 {
                assert!(matches!(result, Err(Failure::RateLimited)));
            } else {
                assert!(result.unwrap().occupied());
                assert_eq!(left, count - 1);
            }
        }
        assert!(matches!(
            checked.head.registration([55; 32], &mut 1),
            Err(Failure::NotFound)
        ));
    }

    fn delay_and_draw_allowance(
        checked: &Checked<'_, Fixture>,
        view: &TrialView<Fixture>,
        proof: &TrialProof,
        input: DrawInput,
        parameters: &OrderParameters,
    ) {
        let mut available = TEST_ALLOWANCE;
        let expected = checked
            .assign(checked.input, view, Some(proof), &mut available)
            .unwrap()
            .0;
        let work = TEST_ALLOWANCE.work - available.work;
        for n in [work - 1, work, work + 1] {
            let mut budget = Allowance {
                work: n,
                ..TEST_ALLOWANCE
            };
            let result = checked.assign(checked.input, view, Some(proof), &mut budget);
            if n < work {
                assert!(matches!(result, Err(Error::Capacity(_))));
            } else {
                assert_eq!(result.unwrap().0, expected);
                assert_eq!(budget.work, n - work);
            }
        }
        let (segments, steps) = DelayProof::dimensions(parameters);
        let larger = parameters
            .with_values(&[(6, "Steps", u128::from(steps) * 2)])
            .unwrap();
        let (long, seed) = DelayProof::generate(&input, &larger).unwrap();
        let demand = (segments as u64) * 2 * steps + 2;
        for n in [demand - 1, demand, demand + 1] {
            let mut budget = Allowance {
                work: n,
                ..TEST_ALLOWANCE
            };
            let result = verify_delay(&long, &input, &larger, &mut budget);
            if n < demand {
                assert!(matches!(result, Err(Error::Capacity(_))));
                assert_eq!(budget.work, n);
            } else {
                assert_eq!(result.unwrap(), seed.hash());
                assert_eq!(budget.work, n - demand);
            }
        }
    }

    fn install(ledger: &mut Ledger, rule: AuthRule, balance: u128) -> Hash {
        let id = h(HashContext::Account, &rule.encode_to_vec());
        ledger
            .insert(
                nacre_ledger::LedgerKey::Account(id),
                nacre_ledger::LedgerLeaf::Account(Box::new(nacre_ledger::Account {
                    balance,
                    auth: Some(rule),
                    ..nacre_ledger::Account::default()
                })),
            )
            .unwrap();
        id
    }

    fn session_action(
        ledger: &Ledger,
        net: Net,
        author: Hash,
        key: &HybridSecretKey,
        action: nacre_ledger::AuthorityAction,
        height: u64,
    ) -> Ledger {
        use nacre_ledger::{TransactionRequest, TxParticipant, TxSender, apply_authority_action};
        let policy = AuthorityPolicy::default();
        let mut core = 1u16.encode_to_vec();
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        TxSender {
            participant: TxParticipant {
                account: author,
                lane: 0,
                nonce: ledger.account(author).unwrap().unwrap().lanes[0],
                initial: None,
            },
            signer: Signer::Master,
        }
        .encode_with_caps(policy.caps, &mut core)
        .unwrap();
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        200_000u64.encode(&mut core);
        height.encode(&mut core);
        0u8.encode(&mut core); // sponsor
        1u8.encode(&mut core); // action count
        action.encode(&mut core);
        0u8.encode(&mut core); // memo
        let proof = sign(key, net, SigningPurpose::Tx, &core, Signer::Master, None).proof;
        let (mut current, verified) = TransactionRequest {
            net,
            core: &core,
            sender_proof: &proof,
            payer_proof: None,
            base_rate: 1,
        }
        .prepare_inclusion(ledger, height, policy)
        .unwrap();
        apply_authority_action(&mut current, &verified, policy).unwrap();
        current
    }

    fn authority_bounds(pending: &Pending, assigned: Assigned) {
        use nacre_codec::{List, SortedSet};
        use nacre_ledger::{AuthorityAction, SessionGrant};

        let mut ledger = Ledger::default();
        let author = install(&mut ledger, initial(&pending.primary), 10_000_000);
        let sponsor = secret(61);
        let payer = install(&mut ledger, initial(&sponsor), 100);
        let attempt = pending.commitment.attempt();
        let policy = AuthorityPolicy::default();
        let core = decode_registration(&pending.registration, &Limits::default())
            .unwrap()
            .0;
        let registration = CommitmentCore {
            payer,
            fee: 10,
            ..core
        }
        .wire();
        let sponsor_proof = sign(
            &sponsor,
            attempt.net,
            SigningPurpose::CommitPay,
            &registration,
            Signer::Master,
            None,
        );
        let proof = sign(
            &pending.primary,
            attempt.net,
            SigningPurpose::CommitSign,
            &registration,
            Signer::Master,
            None,
        );
        let paid = verify_commitment(
            &ledger,
            attempt,
            &registration,
            &proof,
            Some(&sponsor_proof),
            policy,
        )
        .unwrap();
        let core = RevealCore {
            commit: paid.id(),
            ..pending.core(assigned)
        }
        .wire();
        let reveal = sign(
            &pending.primary,
            attempt.net,
            SigningPurpose::RevealSign,
            &core,
            Signer::Master,
            None,
        );
        let bytes = reveal.to_nbe(policy.caps).unwrap();
        assert_eq!(core.len() + bytes.len(), 3611);
        let mut account = ledger.account(payer).unwrap().unwrap();
        account.balance = 0;
        ledger.update_account(payer, account).unwrap();
        let root = ledger.root();
        for n in [bytes.len() - 1, bytes.len(), bytes.len() + 1] {
            let mut proof = bytes.clone();
            proof.resize(n, 0);
            let result =
                verify_opening_authority(&ledger, 8, &paid, &core, Reader::new(&proof), policy);
            match n.cmp(&bytes.len()) {
                std::cmp::Ordering::Less => assert!(matches!(
                    result,
                    Err(Error::Authority(nacre_codec::Error::UnexpectedEof { .. }))
                )),
                std::cmp::Ordering::Equal => assert!(result.is_ok()),
                std::cmp::Ordering::Greater => assert!(matches!(
                    result,
                    Err(Error::Wire(nacre_codec::Error::TrailingBytes(1)))
                )),
            }
        }
        assert_eq!(ledger.root(), root);
        assert_eq!(ledger.spendable(payer).unwrap(), 0);

        let key = secret(64);
        let scoped = SessionGrant {
            key: Box::new(key.public_key().unwrap()),
            co_key: None,
            expiry_height: 19,
            max_per_day: List::new(vec![]).unwrap(),
            recipients: None,
            actions: (1 << 48) | (1 << 49),
            lane: 1,
            calls: SortedSet::new(vec![]).unwrap(),
        };
        let ledger = session_action(
            &ledger,
            attempt.net,
            author,
            &pending.primary,
            AuthorityAction::AddSessionKey(Box::new(scoped)),
            1,
        );
        let signer = Signer::Session { key_id: 0 };
        let registration = pending.core(assigned);
        let (commitment, _, _) =
            decode_registration(&pending.registration, &Limits::default()).unwrap();
        let raw = commitment.wire();
        let proof = sign(
            &key,
            attempt.net,
            SigningPurpose::CommitSign,
            &raw,
            signer.clone(),
            None,
        );
        let commit = verify_commitment(&ledger, attempt, &raw, &proof, None, policy).unwrap();
        let core = RevealCore {
            commit: commit.id(),
            ..registration
        }
        .wire();
        let proof = sign(
            &key,
            attempt.net,
            SigningPurpose::RevealSign,
            &core,
            signer,
            None,
        )
        .to_nbe(policy.caps)
        .unwrap();
        for height in [18, 19, 20] {
            assert_eq!(
                verify_opening_authority(
                    &ledger,
                    height,
                    &commit,
                    &core,
                    Reader::new(&proof),
                    policy
                )
                .is_ok(),
                height == 18
            );
        }
        let revoked = session_action(
            &ledger,
            attempt.net,
            author,
            &pending.primary,
            AuthorityAction::RevokeSessionKey {
                account: author,
                key_id: 0,
            },
            7,
        );
        assert!(matches!(
            verify_opening_authority(&revoked, 8, &commit, &core, Reader::new(&proof), policy),
            Err(Error::Authority(nacre_codec::Error::InvalidValue(
                "missing session grant"
            )))
        ));
    }

    fn opening_tx(base: Hash, author: u8, ids: Vec<u32>) -> Vec<u8> {
        use nacre_codec::{BoundedBytes, BoundedString, List, hash_object};

        fn text<const N: usize>(s: &str) -> BoundedString<N> {
            BoundedString::new(s.to_owned()).unwrap()
        }
        let blob = |text: Vec<u8>| nacre_exam::Blob {
            data: BoundedBytes::new(text).unwrap(),
        };
        let original = blob(format!("Isolated view material number {author}.").into_bytes());
        let notices = blob(b"Private test material".to_vec());
        let provenance = blob(b"Synthetic opening".to_vec());
        let source = nacre_exam::Source {
            corpus: text("fixture"),
            uri: text("urn:nacre:opening"),
            revision: text("1"),
            license: text("CC0-1.0"),
            license_uri: text("urn:nacre:license"),
            transform: text("verbatim"),
            notices: hash_object(HashContext::ExamBlob, &notices),
            provenance: hash_object(HashContext::ExamBlob, &provenance),
            original: hash_object(HashContext::ExamBlob, &original),
        };
        let mut tx = 1u16.encode_to_vec();
        tx.extend([0; 8 + 32 + 2 + 8]); // Domain and sender fields before the Master tag.
        tx.extend([0; 2 + 16 + 16 + 8 + 8 + 1]); // Master, no initial rule or sponsor.
        tx.extend([1, 57]);
        tx.extend([author; 64]); // Seal ID and salt validated by the checked replay owner.
        base.encode(&mut tx);
        0u8.encode(&mut tx);
        source.encode(&mut tx);
        original.encode(&mut tx);
        notices.encode(&mut tx);
        provenance.encode(&mut tx);
        List::<u32, 4096>::new(ids).unwrap().encode(&mut tx);
        0u128.encode(&mut tx);
        0u8.encode(&mut tx);
        tx
    }

    fn ordered_view(mut history: ExamHistory<Fixture>, earlier: &TrialView<Fixture>) {
        let base = earlier.view().base();
        let trial = ExamTrial {
            anchor: [80; 32],
            start: 3,
            trial: 0,
            draw_height: 7,
        };
        let first = opening_tx(base, 1, vec![91; 200]);
        let second = opening_tx(base, 2, vec![92; 200]);
        let a = h(HashContext::Tx, &first);
        let b = h(HashContext::Tx, &second);
        let lookup = |id| {
            let (index, tx) = if id == b {
                (0, second.as_slice())
            } else {
                assert_eq!(id, a);
                (1, first.as_slice())
            };
            Ok(Some(nacre_exam::Opening {
                height: 6,
                index,
                tx,
                tx_version: 1,
            }))
        };
        assert!(matches!(
            history.record_view(trial, &[a, b], lookup),
            Err(nacre_exam::Error::Invalid("opening order"))
        ));
        let with_posts = history.record_view(trial, &[b, a], lookup).unwrap();
        check_view(with_posts, trial, base, &[b, a]).unwrap();
        assert!(matches!(
            check_view(with_posts, trial, base, &[a, b]),
            Err(Error::View)
        ));
        assert_eq!(with_posts.view().posts(), [b, a]);
        assert!(
            with_posts
                .openings()
                .iter()
                .map(|post| post.tx_id)
                .eq([b, a])
        );
        assert_eq!(with_posts.count(0), earlier.count(0).map(|size| size + 2));
        let receipt = with_posts.draw([55; 32]).unwrap();
        assert_eq!(receipt.pool(), View::new(base, &[b, a]).unwrap().hash());
        assert_ne!(receipt.hash(), earlier.draw([55; 32]).unwrap().hash());
    }
}
