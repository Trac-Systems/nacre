use std::{cell::RefCell, collections::BTreeMap, sync::Arc};

use nacre_codec::{Decode, Hash, HashContext, Reader, h};
use nacre_crypto::Secret;
use nacre_order::{
    Trial, TrialProof,
    node::{At, Select},
};
use nacre_rules::trials::{TrialHeights, hiding_preimage_for};
use serde::{Deserialize, Serialize};

use crate::training::{Allowance, enroll, enroll::Journal as _, reveal as release};

use super::{
    super::{
        admit::{
            Attempt, Authorized, Check, Hosting, JobBinding,
            budget::{Cost, MeteredEffect, Resource},
        },
        branch::read_code,
        codec::Value,
        daemon::Node,
        head::Intent,
        journal::Debit,
        obligations::{Assignment, Enrollment, Kind, Observation},
        registry::Start,
        spend::Training,
        units::BaseAmount,
    },
    Code, MAX_INPUT, commit_operation as commit_op, input, name, optional_json, principal, private,
    producer, reveal_core, reveal_operation as reveal_op, snapshot, trial_version,
};

const JOURNAL: &str = "enrollments.json";
const MAX_RECORDS: usize = 4096;
const JOURNAL_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Row {
    pub(super) terms: enroll::Terms,
    pub(super) progress: enroll::Progress,
    pub(super) id: Hash,
}

pub(super) struct Enrollments {
    store: RefCell<Store>,
}

#[derive(Clone)]
struct Store {
    root: Option<super::Root>,
    rows: BTreeMap<Hash, Row>,
    poisoned: bool,
    preview: bool,
}

impl Enrollments {
    pub(super) fn open(root: Option<&super::Root>) -> Result<Self, Code> {
        let saved: Vec<Row> = match root {
            Some(root) => optional_json(root, JOURNAL, JOURNAL_BYTES)?.unwrap_or_default(),
            None => Vec::new(),
        };
        let count = saved.len();
        let rows: BTreeMap<_, _> = saved.into_iter().map(|row| (row.id, row)).collect();
        if count > MAX_RECORDS
            || count != rows.len()
            || rows.values().any(|row| row.id != row.terms.id())
        {
            return Err(Code::Unverified);
        }
        Ok(Self {
            store: RefCell::new(Store {
                root: root.cloned(),
                rows,
                poisoned: false,
                preview: false,
            }),
        })
    }

    pub(super) fn rows(&self) -> Result<Vec<Row>, Code> {
        let store = self.store.borrow();
        store.ready().map_err(commit_op::code)?;
        Ok(store.rows.values().copied().collect())
    }

    /// Whether a filing this node holds occupies `author`'s turn at `next`
    /// as the filing's own turn check reads it.
    pub(super) fn turn_occupied(&self, author: Hash, next: u64) -> Result<bool, Code> {
        let store = self.store.borrow();
        store.ready().map_err(commit_op::code)?;
        Ok(store
            .rows
            .values()
            .any(|row| row.terms.author() == author && row.progress.occupies(row.terms, next)))
    }

    /// Whether this node holds a filing of `id`.
    fn contains(&self, id: Hash) -> Result<bool, Code> {
        let store = self.store.borrow();
        store.ready().map_err(commit_op::code)?;
        Ok(store.rows.contains_key(&id))
    }

    pub(in crate::local) fn release_settled_openings(
        &self,
        duties: &crate::local::obligations::Obligations,
        journal: &mut crate::local::journal::Journal,
        filing_grants: &[Hash],
    ) -> Result<(), Code> {
        use crate::local::{
            journal::{EffectId, GrantId},
            spend::journal_error,
        };

        if duties.reopen_required() {
            return Err(Code::Unavailable);
        }
        let usage = journal.metered_mut().map_err(journal_error)?;
        for row in self.rows()? {
            if !duties.final_edit_settled(row.id) {
                continue;
            }
            // The original enrollment intent survives policy changes and restarts.
            let intent = row.progress.intent;
            if intent.job != row.id {
                return Err(Code::Unverified);
            }
            let grant = GrantId(intent.grant);
            let opening = EffectId(row.id);
            if usage
                .opening(grant, intent.job, opening)
                .map_err(journal_error)?
                .is_some()
            {
                usage
                    .resolve(grant, intent.job, opening)
                    .map_err(journal_error)?;
            }
        }
        // A hold left by a filing that never started, with no
        // attempt still outstanding on it, no filing and no obligation, is
        // released too, as after a stop before its failed start released it.
        for &filing in filing_grants {
            let grant = GrantId(filing);
            if !usage.contains(grant) {
                continue;
            }
            for (job, effect) in usage.unclaimed_openings(grant).map_err(journal_error)? {
                if job == effect.0 && !self.contains(effect.0)? && !duties.contains(effect.0) {
                    usage.resolve(grant, job, effect).map_err(journal_error)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn recover(
        &self,
        id: Hash,
        pin: &nacre_order::node::ReadPin<'_>,
    ) -> Result<(), Code> {
        enroll::recover(&mut *self.store.borrow_mut(), id, pin, &mut 2)
            .map(|_| ())
            .map_err(commit_op::code)
    }
}

impl Store {
    fn ready(&self) -> Result<(), enroll::Error> {
        if self.poisoned {
            Err(enroll::Error::Storage)
        } else {
            Ok(())
        }
    }

    fn put(&mut self, row: Row) -> Result<(), enroll::Error> {
        self.ready()?;
        if !self.rows.contains_key(&row.id) && self.rows.len() >= MAX_RECORDS {
            return Err(enroll::Error::Capacity);
        }
        if self.preview {
            self.rows.insert(row.id, row);
            return Ok(());
        }
        let root = self.root.as_ref().ok_or(enroll::Error::Storage)?;
        let rows: Vec<_> = self
            .rows
            .values()
            .filter(|old| old.id != row.id)
            .copied()
            .chain(std::iter::once(row))
            .collect();
        let bytes = serde_json::to_vec(&rows).map_err(|_| enroll::Error::Storage)?;
        if private::replace(root, JOURNAL, &bytes).is_err() {
            self.poisoned = true;
            return Err(enroll::Error::Storage);
        }
        self.rows.insert(row.id, row);
        Ok(())
    }
}

impl enroll::Journal for Store {
    fn state(&self, id: Hash) -> Result<Option<(enroll::Terms, enroll::Progress)>, enroll::Error> {
        self.ready()?;
        Ok(self.rows.get(&id).map(|row| (row.terms, row.progress)))
    }

    fn other_turn(&self, author: Hash, except: Hash, next: u64) -> Result<bool, enroll::Error> {
        self.ready()?;
        Ok(self.rows.values().any(|row| {
            row.id != except
                && row.terms.author() == author
                && row.progress.occupies(row.terms, next)
        }))
    }

    fn begin(
        &mut self,
        signed: &enroll::Signed,
        progress: enroll::Progress,
    ) -> Result<(), enroll::Error> {
        if !self.preview {
            let root = self.root.as_ref().ok_or(enroll::Error::Storage)?;
            private::replace(root, &name("reserved", signed.id(), "nbe"), signed.bytes())
                .map_err(|_| enroll::Error::Storage)?;
        }
        self.put(Row {
            terms: signed.terms(),
            progress,
            id: signed.id(),
        })
    }

    fn update(&mut self, id: Hash, progress: enroll::Progress) -> Result<(), enroll::Error> {
        let row = self.rows.get(&id).ok_or(enroll::Error::Mismatch)?;
        self.put(Row { progress, ..*row })
    }
}

#[derive(Eq, PartialEq)]
pub(in crate::local) struct CommitPlan {
    plan: commit_op::Plan,
    review: CommitReview,
}

/// The operator's approval of one signed commitment: `commit-<id>.json`,
/// provisioned with the signed record for the external signer path, or
/// written by the node from its own prepared record (spec 13 §2).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CommitReview {
    pub(super) principal: String,
    pub(super) grant: Hash,
    pub(super) start: u64,
    pub(super) fee: u128,
    pub(super) payload: Hash,
    pub(super) payload_bytes: u64,
    pub(super) opening_millis: u64,
}

fn commit_review(node: &Node, id: Hash) -> Result<CommitReview, Code> {
    optional_json(node.13.root()?, &name("commit", id, "json"), 4096)?
        .ok_or(Code::HumanActionRequired)
}

/// `expired`, with a message that names the passed registration window
/// (spec 13 §2).
pub(super) fn window_passed() -> Code {
    crate::failure::Failure::Refused(crate::failure::RefusalReason::WindowPassed).request_code()
}

/// Where a `work/commit` request's signed record and opening come from.
enum Source {
    /// The `signed-`, `protected-` and `commit-` files: provisioned by a
    /// trusted local owner under `training/`, or written there when this
    /// attempt was admitted from the node's prepared record.
    Files,
    /// The node's own prepared record and the isolated signer's authority.
    Prepared {
        record: Box<super::prepare::Reviewed>,
        authority: Vec<u8>,
    },
}

/// The approval for `reference` and where its record comes from. Only the
/// review is read here.
fn signed_source(
    node: &Node,
    owner: &str,
    check: &Check<'_, (), commit_op::Plan>,
    reference: crate::local::objects::Reference,
) -> Result<(CommitReview, Source), Code> {
    let id = reference.id();
    match (check.input.get("prepared"), check.input.get("authority")) {
        (None, None) => Ok((commit_review(node, id)?, Source::Files)),
        (Some(prepared), Some(_)) => {
            let prepared = prepared
                .as_str()
                .and_then(|hex| blake3::Hash::from_hex(hex).ok())
                .ok_or(Code::InvalidArgument)?;
            let authority = crate::local::human_tx::wire(check.input, "authority")?;
            // The execution recheck of an admitted filing reads
            // the record its admission wrote for exactly this ID, so a newer
            // preparation between the two cannot strand the attempt.
            if check.pinned.is_some_and(|plan| plan.signed.id() == id) {
                return Ok((commit_review(node, id)?, Source::Files));
            }
            let record = super::prepare::reviewed(node, owner, *prepared.as_bytes())?;
            if record.signed_bytes(&authority) != reference.bytes() {
                return Err(Code::StaleReference);
            }
            let review = record.review().clone();
            Ok((
                review,
                Source::Prepared {
                    record: Box::new(record),
                    authority,
                },
            ))
        }
        _ => Err(Code::InvalidArgument),
    }
}

/// The protected salt, length and payload must open the signed
/// core's hiding binding for exactly the reviewed payload. It is checked
/// before anything is reserved or copied, and again before transmission.
/// A version 8 record binds them under the version 8 tag.
fn check_opening(
    core: &nacre_rules::admission::CommitmentCore<'_>,
    version: nacre_rules::trials::TrainingVersion,
    pledged: bool,
    opening: &[u8],
    review: &CommitReview,
) -> Result<(), Code> {
    let salt = opening
        .get(..32)
        .and_then(|salt| salt.try_into().ok())
        .ok_or(Code::Unverified)?;
    let length = opening
        .get(32..40)
        .and_then(|length| length.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(Code::Unverified)?;
    let payload = h(HashContext::EditPayload, &opening[40..]);
    let preimage = Secret::from_owned(if pledged {
        nacre_rules::trials::pledged_hiding_preimage(core.context, core.author, salt, payload)
    } else {
        hiding_preimage_for(core.context, core.author, salt, payload, version)
    });
    if core.hidden != h(HashContext::CommitHide, preimage.expose())
        || payload != review.payload
        || length != review.payload_bytes
        || opening.len() as u64 - 40 != length
    {
        return Err(Code::Unverified);
    }
    Ok(())
}

pub(in crate::local) fn authorize_commit(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Training>, Code> {
    let owner = principal(check)?;
    let grant = node.13.grant(owner, check.net)?;
    let pin = snapshot(node)?;
    let payout = node.13.payout.ok_or(Code::Unavailable)?;
    let pinned = check.pinned.and_then(|intent| match intent {
        Intent::Commit(plan) => Some(&plan.plan),
        _ => None,
    });
    let mut reviewed = None;
    let allowed = commit_op::authorize_with(&check.with_pin(pinned), |check, reference| {
        let id = reference.id();
        let root = node.13.root()?;
        let (review, source) = signed_source(node, owner, check, reference)?;
        if review.principal != owner
            || review.grant != grant.filing
            || review.opening_millis > grant.device_millis
            || review.payload_bytes > MAX_INPUT - 40
        {
            return Err(Code::PermissionDenied);
        }
        // A commitment this node is not already filing is refused at once
        // once its registration window has passed (spec 13 §2). The review
        // alone names the trial, so this is decided before the
        // record or its opening is read, and only past the trial's known
        // close. A missing or future trial keeps its lookup error.
        let next = pin.at().height.checked_add(1).ok_or(Code::Expired)?;
        let trial = pin
            .training_trial(review.start)
            .map_err(|error| read_code(&error))?;
        if next > heights(trial).close
            && node
                .13
                .enrollment
                .store
                .borrow()
                .state(id)
                .map_err(commit_op::code)?
                .is_none()
        {
            return Err(window_passed());
        }
        let fresh = matches!(source, Source::Prepared { .. });
        let (raw, opening): (Arc<[u8]>, Secret<Vec<u8>>) = match source {
            Source::Files => (
                input(root, "signed", id, reference.bytes())?.into(),
                Secret::from_owned(input(root, "protected", id, review.payload_bytes + 40)?),
            ),
            Source::Prepared { record, authority } => record.load(&authority)?,
        };
        if raw.len() as u64 != reference.bytes() || h(HashContext::Commit, &raw) != id {
            return Err(Code::StaleReference);
        }
        // The trial's frozen rules select the commitment grammar. A version
        // 8 record carries its own pledge authority: the author's Master
        // rule or an author session with the pledge permission, checked by
        // the producer's replay below like every other authority.
        trial_version(&pin, &raw)?;
        let context = super::record_context(&raw)?;
        if context.start != review.start {
            return Err(Code::StaleReference);
        }
        let wire = pin
            .training_wire(context.start)
            .map_err(|error| read_code(&error))?;
        let (core, _, _) =
            release::decode_registration(&raw, &wire.edit).map_err(reveal_op::code)?;
        if core.author != grant.account || core.payer != grant.account || core.fee != review.fee {
            return Err(Code::PermissionDenied);
        }
        check_opening(
            &core,
            wire.authority.training_version,
            crate::training::pledged(&raw),
            opening.expose(),
            &review,
        )?;
        let signed = enroll::Signed::selected(Arc::clone(&raw), core, heights(trial))
            .map_err(commit_op::code)?;
        let mut checked =
            enroll::Checked::read(&pin, signed.terms(), None, &mut 2).map_err(commit_op::code)?;
        let still_live = heights(trial).registers(checked.next)
            || matches!(
                checked.inclusion,
                enroll::Inclusion::Registered { occupied: true, .. }
            );
        if still_live
            && let Some((terms, progress)) = node
                .13
                .enrollment
                .store
                .borrow()
                .state(id)
                .map_err(commit_op::code)?
            && terms == signed.terms()
            && progress.intent.grant == grant.filing
            && progress.delivery != enroll::Delivery::TimedOut
        {
            return Err(Code::FilingInProgress);
        }
        if !heights(trial).registers(checked.next) {
            return Err(if checked.next > heights(trial).close {
                window_passed()
            } else {
                Code::NotFound
            });
        }
        if checked.inclusion == enroll::Inclusion::Unindexed {
            // Absence from the success index alone says nothing about a
            // skipped registration. Refuse on missing or over-budget blocks,
            // or if the exact signed bytes appear anywhere in a carrying body.
            let mut remaining = MAX_INPUT;
            for height in context.start..checked.next {
                let block = node
                    .0
                    .read_on(pin.snapshot(), Select::Height(height))
                    .map_err(|error| read_code(&error))?;
                let carried = &block.inputs().map_err(|error| read_code(&error))?.body;
                remaining = remaining
                    .checked_sub(carried.len() as u64)
                    .ok_or(Code::LimitExceeded)?;
                if carried
                    .windows(raw.len())
                    .any(|bytes| bytes == raw.as_ref())
                {
                    return Err(Code::PermissionDenied);
                }
            }
            checked.inclusion = enroll::Inclusion::Absent;
        }
        if checked.author_occupied {
            return Err(Code::Busy);
        }
        // The ordinary producer checks canonical framing, stamp, declaration,
        // trial, start authority, live funds and same-turn admission.
        let (_, _, _, selected) = node
            .0
            .prepare_registration_block_with_budget(
                pin.snapshot(),
                payout,
                producer::next_time(&pin)?,
                [raw.as_ref()],
                1,
                raw.len(),
            )
            .map_err(|error| read_code(&error))?;
        if !selected.contains(&id) {
            return Err(Code::Unverified);
        }
        let Attempt::Work { id: attempt, .. } = check.attempt else {
            return Err(Code::Internal);
        };
        let mut cost = Cost::default();
        cost.set(Resource::Requests, 1);
        cost.set(Resource::DeviceMillis, review.opening_millis.into());
        let job = job(check.net, grant.filing, id);
        let mut debit = Debit::default();
        debit.fees = BaseAmount::new(core.fee);
        if fresh {
            // The checked record becomes the owner-provisioned files the
            // filing, metering and inclusion owners read, with the salt and
            // payload stored together before transmission (13:888-890).
            private::replace_durable(root, &name("protected", id, "nbe"), opening.expose())
                .map_err(super::storage)?;
            private::replace_durable(root, &name("signed", id, "nbe"), &raw)
                .map_err(super::storage)?;
            let json = serde_json::to_vec(&review).map_err(|_| Code::Internal)?;
            private::replace_durable(root, &name("commit", id, "json"), &json)
                .map_err(super::storage)?;
        }
        reviewed = Some(review);
        Ok(Authorized {
            intent: commit_op::Plan {
                signed,
                checked,
                job,
                domain: pin.at(),
                intent: enroll::Intent {
                    attempt: attempt.0,
                    grant: grant.filing,
                    job: id,
                    parent: pin.at().block_id,
                },
                live: grant.ceiling(true),
                upper: Cost::default(),
                opening: cost,
            },
            authority: Training::Submission {
                account: grant.account,
                authority: id,
            },
            limits: grant.limits(true),
            debit,
        })
    })?;
    let review = reviewed.ok_or(Code::Internal)?;
    if let Some(Intent::Commit(saved)) = check.pinned
        && saved.review != review
    {
        return Err(Code::StaleReference);
    }
    Ok(allowed.map_intent(|plan| Intent::Commit(Box::new(CommitPlan { plan, review }))))
}

/// A `work/commit` start failed before or after it began. When
/// no filing of the record and no obligation exist, nothing was queued or
/// sent: a started attempt settles at zero and the opening hold that only
/// this filing needed is released, unless another attempt still needs it.
pub(in crate::local) fn release_failed_start(
    node: &Node,
    prepared: &CommitPlan,
    journal: &mut crate::local::journal::Journal,
    started: Option<crate::local::journal::usage::Receipt>,
) -> Result<(), Code> {
    use crate::local::{journal::GrantId, spend::journal_error};

    let plan = &prepared.plan;
    let id = plan.signed.id();
    if node.5.reopen_required() || node.5.contains(id) || node.13.enrollment.contains(id)? {
        return Ok(());
    }
    let usage = journal.metered_mut().map_err(journal_error)?;
    if let Some(receipt) = started {
        usage
            .settle(receipt, Cost::default())
            .map_err(journal_error)?;
    }
    let grant = GrantId(plan.intent.grant);
    for (job, effect) in usage.unclaimed_openings(grant).map_err(journal_error)? {
        if (job, effect.0) == (plan.job.id, id) {
            usage.resolve(grant, job, effect).map_err(journal_error)?;
        }
    }
    Ok(())
}

pub(in crate::local) fn meter_commit(
    node: &Node,
    check: &Check<'_, (), Intent>,
    prepared: &CommitPlan,
    hosting: Hosting,
) -> Result<Option<MeteredEffect>, Code> {
    if hosting != Hosting::Standalone {
        return Err(Code::PermissionDenied);
    }
    let CommitPlan { plan, review } = prepared;
    let id = plan.signed.id();
    let file =
        private::open(node.13.root()?, &name("protected", id, "nbe")).map_err(super::storage)?;
    if file.metadata().map_err(super::storage)?.len() != review.payload_bytes + 40 {
        return Err(Code::StaleReference);
    }
    // Admission may still reject this request. Preview the one-turn transition
    // without writing an intent that would occupy that turn on rejection.
    let mut preview = node.13.enrollment.store.borrow().clone();
    preview.preview = true;
    commit_op::meter(&check.with_pin(None), plan, &mut preview)
}

pub(in crate::local) fn commit(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Intent::Commit(prepared) = intent else {
        return Err(Code::Internal);
    };
    let CommitPlan { plan, review } = prepared.as_ref();
    let id = plan.signed.id();
    let root = node.13.root()?;
    let protected = Secret::from_owned(input(root, "protected", id, review.payload_bytes + 40)?);
    let raw = protected.expose();
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let trial = pin
        .training_trial(review.start)
        .map_err(|error| read_code(&error))?;
    let wire = pin
        .training_wire(review.start)
        .map_err(|error| read_code(&error))?;
    let (core, _, _) =
        release::decode_registration(plan.signed.bytes(), &wire.edit).map_err(reveal_op::code)?;
    check_opening(
        &core,
        wire.authority.training_version,
        crate::training::pledged(plan.signed.bytes()),
        raw,
        review,
    )?;
    let principal = &review.principal;
    node.5.prepare(
        principal,
        &pin,
        Enrollment {
            id,
            submission: id,
            kind: Kind::Edit,
            at: pin.at(),
        },
        Some(Assignment {
            at: pin.at(),
            deadline: trial,
        }),
        raw,
    )?;
    let mut store = node.13.enrollment.store.borrow_mut();
    enroll::begin(&mut *store, &plan.signed, plan.intent, plan.checked).map_err(commit_op::code)?;
    enroll::check_start(&*store, plan.signed.terms(), plan.intent, plan.checked)
        .map_err(commit_op::code)?;
    let sent = node.5.transmit(
        principal,
        &pin,
        id,
        |_| Ok(()),
        |_| {
            commit_op::send(plan, &mut *store, |id, _, signed| {
                private::replace(root, &name("queued", id, "nbe"), signed)
                    .map_err(|_| enroll::Error::Storage)?;
                Ok(enroll::Acknowledgment::Observed)
            })
        },
    );
    if sent.is_ok() {
        node.13.advance();
    }
    sent
}

#[derive(Eq, PartialEq)]
pub(in crate::local) struct RevealPlan {
    plan: reveal_op::Plan,
    principal: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevealReview {
    principal: String,
    grant: Hash,
    review: release::Review,
    device_millis: u64,
    work: u64,
    scratch: u64,
}

pub(in crate::local) fn authorize_reveal(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Training>, Code> {
    let owner = principal(check)?;
    let grant = node.13.grant(owner, check.net)?;
    let pin = snapshot(node)?;
    let root = node.13.root()?;
    let pinned = check.pinned.and_then(|intent| match intent {
        Intent::Reveal(plan) => Some(&plan.plan),
        _ => None,
    });
    // An explicit signed opening and payload, or the commitment alone for
    // an opening the node signs itself with the installed session.
    let request = check.input;
    let signed = match (
        request.get("opening"),
        request.get("payload"),
        request.get("commit"),
    ) {
        (Some(_), Some(_), None) => None,
        (None, None, Some(commit)) => {
            let commit = commit
                .as_str()
                .and_then(|hex| blake3::Hash::from_hex(hex).ok())
                .ok_or(Code::InvalidArgument)?;
            Some(super::opening::provision(
                node,
                owner,
                &grant,
                &pin,
                check.net,
                *commit.as_bytes(),
            )?)
        }
        _ => return Err(Code::InvalidArgument),
    };
    reveal_op::authorize_signed(
        &check.with_pin(pinned),
        pin.snapshot(),
        signed,
        |check, opening, payload| {
            let approval: RevealReview =
                optional_json(root, &name("reveal", opening.id(), "json"), 8192)?
                    .ok_or(Code::HumanActionRequired)?;
            if approval.principal != owner
                || approval.grant != grant.filing
                || approval.review.author != grant.account
                || approval.review.opening != opening.id()
                || approval.review.payload != payload.id()
                || approval.device_millis > grant.device_millis
            {
                return Err(Code::PermissionDenied);
            }
            if approval.review.signed_length != opening.bytes()
                || approval.review.length != payload.bytes()
            {
                return Err(Code::StaleReference);
            }
            if node.13.payout.is_none() {
                return Err(Code::Unavailable);
            }
            let signed: Arc<[u8]> = input(root, "opening", opening.id(), opening.bytes())?.into();
            let core = reveal_core(&pin, &signed)?;
            let commit = core.commit;
            if approval.review.commit != commit {
                return Err(Code::StaleReference);
            }
            let start = core.context.start;
            let checked =
                release::Checked::read(&node.0, start, commit, &mut 2).map_err(reveal_op::code)?;
            if node.5.disclosures(owner, commit)?.iter().any(|decision| {
                decision.review == approval.review && decision.attempt.grant == grant.filing
            }) {
                let trial = pin
                    .training_trial(start)
                    .map_err(|error| read_code(&error))?;
                let draw_input = pin
                    .ancestor(trial.heights.s)
                    .map_err(|error| read_code(&error))?;
                if draw_input.block_id == approval.review.input {
                    return Err(Code::FilingInProgress);
                }
            }
            let proof = proof(root, opening.id())?;
            let memory = nacre_host::available_memory().map_err(|_| Code::Unavailable)? / 8;
            let mut allowance = Allowance {
                work: approval.work.min(memory),
                scratch: approval.scratch.min(memory),
            };
            let payload = node.5.review(owner, commit, |_, material| {
                let raw = material.get(40..).ok_or(Code::Unverified)?;
                if raw.len() as u64 != payload.bytes()
                    || h(HashContext::EditPayload, raw) != payload.id()
                {
                    return Err(Code::StaleReference);
                }
                Ok(Arc::from(raw))
            })?;
            let preference = node.18.effective(owner, grant.account, &pin)?;
            let prepared = checked
                .prepare_current_with(&proof, signed, payload, preference, &mut allowance)
                .map_err(reveal_op::code)?;
            let approved = prepared
                .approve(|terms| terms == approval.review)
                .map_err(reveal_op::code)?;
            let Attempt::Work { id, .. } = check.attempt else {
                return Err(Code::Internal);
            };
            let mut upper = Cost::default();
            upper.set(Resource::DeviceMillis, approval.device_millis.into());
            let job = job(check.net, grant.filing, commit);
            Ok(Authorized {
                intent: reveal_op::Plan {
                    opening: prepared,
                    approval: approved,
                    attempt: release::Attempt {
                        id: id.0,
                        grant: grant.filing,
                        job: commit,
                    },
                    job,
                    upper,
                },
                authority: Training::Submission {
                    account: grant.account,
                    authority: opening.id(),
                },
                limits: grant.limits(true),
                debit: Debit::default(),
            })
        },
    )
    .map(|allowed| {
        allowed.map_intent(|plan| {
            Intent::Reveal(Box::new(RevealPlan {
                plan,
                principal: owner.to_owned(),
            }))
        })
    })
}

pub(in crate::local) fn meter_reveal(
    node: &Node,
    check: &Check<'_, (), Intent>,
    prepared: &RevealPlan,
    hosting: Hosting,
) -> Result<Option<MeteredEffect>, Code> {
    let plan = &prepared.plan;
    let grant = node.13.grant(principal(check)?, check.net)?;
    let pin = snapshot(node)?;
    let commit = plan.opening.review().commit;
    let (history, _) = node
        .5
        .edit_outcome(principal(check)?, commit)?
        .ok_or(Code::MissingData)?;
    let domain = history.enrollment.at;
    if pin.ancestor(domain.height).ok() != Some(domain) {
        return Err(Code::WrongBranch);
    }
    reveal_op::meter(plan, hosting, grant.ceiling(true), domain)
}

pub(in crate::local) fn reveal(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, _) = call.into_parts::<Node>()?;
    let Intent::Reveal(prepared) = intent else {
        return Err(Code::Internal);
    };
    let RevealPlan { plan, principal } = prepared.as_ref();
    let root = node.13.root()?;
    let mut journal = node.5.disclosure_journal(principal);
    // 13:924–929: the signed opening is durable in protected storage before
    // the decision that permits the producer to consume it. A crash or a
    // failed write here records no decision, so a retry is a first attempt.
    let released = reveal_op::disclose(plan, &mut journal, |review, signed, _| {
        private::replace_durable(root, &name("released", review.opening, "nbe"), signed)
            .map_err(|_| release::Error::Delivery)
    });
    if released.is_ok() {
        node.13.advance();
    }
    released
}

pub(super) fn proof(root: &super::Root, id: Hash) -> Result<TrialProof, Code> {
    let raw = private::read(root, &name("proof", id, "nbe"), MAX_INPUT).map_err(super::storage)?;
    let mut reader = Reader::new(&raw);
    let read = |r: &mut Reader<'_>| -> Result<TrialProof, nacre_codec::Error> {
        Ok(TrialProof {
            anchor: Hash::decode(r)?,
            start: u64::decode(r)?,
            trial: u64::decode(r)?,
            draw_height: u64::decode(r)?,
            draw_block: Hash::decode(r)?,
            seed: Hash::decode(r)?,
            delay: nacre_order::DelayProof::decode(r)?,
        })
    };
    let proof = read(&mut reader).map_err(|_| Code::Unverified)?;
    if reader.remaining() != 0 {
        return Err(Code::Unverified);
    }
    Ok(proof)
}

fn job(net: nacre_crypto::Net, grant: Hash, id: Hash) -> JobBinding {
    JobBinding {
        id,
        net,
        grant: Some(super::GrantId(grant)),
        hosting: Hosting::Standalone,
    }
}

fn heights(trial: Trial) -> TrialHeights {
    let h = trial.heights;
    TrialHeights {
        start: h.a,
        close: h.c,
        draw_input: h.s,
        buried: h.f - 1,
        first_use: h.f,
        landing: h.b,
    }
}

pub(super) fn observe(node: &mut Node, included: &[Hash], at: At) -> Result<(), Code> {
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    for &id in included {
        node.13.enrollment.recover(id, &pin)?;
        let review = commit_review(node, id)?;
        node.5
            .observe(&review.principal, &pin, id, Observation::Included(at))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        local::{
            journal::{
                AttemptId, EffectId, Error, GrantId, Journal,
                usage::{AdmissionCheck, Ceiling, Intent as UsageIntent, Opening, Owner},
            },
            obligations::{Kind, Obligations},
            recovered::{Checked, settle_final},
            roots::Root,
        },
        training::reveal::tests::with_registered_edit,
    };

    #[test]
    fn restart_releases_the_original_grants_unused_reveal_hold() {
        with_registered_edit(|node, path, id| {
            let data = Root::approve_data(path.to_str().unwrap()).unwrap();
            let training = data.create_dir("training").unwrap();
            let mut duties = Obligations::open(&data).unwrap();
            let pin = node.read(Select::Head).unwrap();
            let at = pin.at();
            let deadline = pin.trial(1).unwrap();
            let (bytes, verified) = pin.signed_training_registration(1, id).unwrap();
            let wire = pin.training_wire(1).unwrap();
            let (core, _, _) = release::decode_registration(&bytes, &wire.edit).unwrap();
            let signed =
                enroll::Signed::relay(&verified, Arc::clone(&bytes), core, heights(deadline))
                    .unwrap();
            let enrollments = Enrollments::open(Some(&training)).unwrap();
            let original = GrantId([9; 32]);
            let attempt = AttemptId([8; 32]);
            enrollments
                .store
                .borrow_mut()
                .put(Row {
                    id,
                    terms: signed.terms(),
                    progress: enroll::Progress {
                        intent: enroll::Intent {
                            attempt: attempt.0,
                            grant: original.0,
                            job: id,
                            parent: at.block_id,
                        },
                        delivery: enroll::Delivery::Acknowledged,
                        exposed: true,
                        inclusion: enroll::Inclusion::Unindexed,
                        ever_included: false,
                    },
                })
                .unwrap();
            duties
                .prepare(
                    "operator",
                    &pin,
                    Enrollment {
                        id,
                        submission: id,
                        kind: Kind::Edit,
                        at,
                    },
                    Some(Assignment { at, deadline }),
                    b"fixture duty",
                )
                .unwrap();
            duties
                .transmit("operator", &pin, id, |_| Ok(()), |_| Ok(()))
                .unwrap();

            duties
                .observe("operator", &pin, id, Observation::Included(at))
                .unwrap();

            let mut cap = Cost::default();
            cap.set(Resource::Requests, 3);
            cap.set(Resource::DeviceMillis, 100);
            let ceiling = Ceiling {
                expiry: 100,
                cost: cap,
            };
            let mut upper = Cost::default();
            upper.set(Resource::Requests, 1);
            let mut opening_cost = upper.clone();
            opening_cost.set(Resource::DeviceMillis, 75);
            let reserve = |journal: &mut Journal, id, attempt, at: At, through| {
                journal.metered_mut()?.reserve_checked::<Error>(
                    original,
                    attempt,
                    AdmissionCheck {
                        intent: UsageIntent {
                            job: id,
                            domain: at.into(),
                            effect: id,
                            operation: "work/commit".into(),
                            kind: 4,
                            checked_intent: id,
                            upper: upper.clone(),
                            opening: Opening::Protect {
                                id,
                                through,
                                cost: opening_cost.clone(),
                            },
                        },
                        ceiling: ceiling.clone(),
                        live_grant: None,
                        height: at.height,
                        clock: at.height,
                    },
                    || Ok(()),
                )
            };
            let mut journal = Journal::open(&data).unwrap();
            journal
                .provision_metered(
                    original,
                    Owner {
                        principal: "operator".into(),
                        account: verified.author(),
                        key_id: 0,
                        network: at.network,
                        fork: at.fork,
                    },
                    ceiling.clone(),
                )
                .unwrap();
            reserve(&mut journal, id, attempt, at, deadline.heights.b).unwrap();
            let usage = journal.metered_mut().unwrap();
            let receipt = usage.start(original, attempt, at.height).unwrap();
            usage.settle(receipt, Cost::default()).unwrap();
            let next = [7; 32];
            let next_attempt = AttemptId([6; 32]);
            assert!(matches!(
                reserve(&mut journal, next, next_attempt, at, 90),
                Err(Error::LimitExceeded)
            ));

            node.fixture_advance(deadline.heights.b + 24, [77; 32])
                .unwrap();
            let pin = node.read(Select::Head).unwrap();
            assert_eq!(
                settle_final(&mut duties, &Checked::new(node, &pin).unwrap()).unwrap(),
                [id]
            );
            drop(duties);
            drop(enrollments);
            drop(journal);

            // Simulate a crash after the duty update, before the journal release.
            let duties = Obligations::open(&data).unwrap();
            let enrollments = Enrollments::open(Some(&training)).unwrap();
            let mut journal = Journal::open(&data).unwrap();
            for _ in 0..2 {
                enrollments
                    .release_settled_openings(&duties, &mut journal, &[original.0])
                    .unwrap();
                let usage = journal.metered().unwrap();
                assert!(usage.opening(original, id, EffectId(id)).unwrap().is_none());
                assert_eq!(
                    usage.resources(original).unwrap().get(Resource::Requests),
                    1
                );
            }
            reserve(&mut journal, next, next_attempt, pin.at(), 90).unwrap();
        });
    }

    #[test]
    fn version_8_records_decode_with_their_pledge_terms() {
        // A version 8 record keeps the shared fields, adds its pledge terms
        // to the core it signs and binds the opening under the version 8
        // tag. Only a founding-profile trial takes it.
        use nacre_rules::{
            PledgedCore, pledged_reveal_wire,
            trials::{RevealCore, pledged_hiding_preimage},
        };

        with_registered_edit(|node, _, id| {
            let pin = node.read(Select::Head).unwrap();
            let (bytes, _) = pin.signed_training_registration(1, id).unwrap();
            let wire = pin.training_wire(1).unwrap();
            assert!(!wire.authority.safety);
            let (core, declaration, _) = release::decode_registration(&bytes, &wire.edit).unwrap();
            let salt = [4; 32];
            let raw_payload = b"nine byte";
            let payload = h(HashContext::EditPayload, raw_payload);
            let hidden = h(
                HashContext::CommitHide,
                &pledged_hiding_preimage(core.context, core.author, salt, payload),
            );
            let pledged = PledgedCore {
                context: core.context,
                rules: core.rules,
                pool: core.pool,
                author: core.author,
                payer: core.payer,
                hidden,
                bounty: core.bounty,
                expected: core.expected,
                declaration: core.declaration,
                fee: core.fee,
                deposit: 4_000_000,
                repair_only: true,
                stamp: core.stamp,
            };
            let mut signed = pledged.wire();
            // Stands in for author_auth, the sponsor flag and risk_auth.
            signed.extend_from_slice(&[0xaa; 40]);
            let (view, decoded, prefix) =
                release::decode_registration(&signed, &wire.edit).unwrap();
            assert_eq!(prefix, pledged.wire().as_slice());
            assert!(view.hidden == hidden && view.context == core.context);
            assert!(view.declaration == core.declaration && decoded == declaration);
            assert_eq!(
                crate::training::core_wire(&signed, &view),
                Some(pledged.wire())
            );
            assert_eq!(crate::training::core_wire(&signed, &core), None);
            let trial = heights(pin.trial(1).unwrap());
            let selected =
                enroll::Signed::selected(Arc::from(signed.clone()), view, trial).unwrap();
            assert_eq!(selected.terms().id(), h(HashContext::Commit, &signed));
            assert_eq!(
                serde_json::to_value(selected.terms()).unwrap()["core_id"],
                serde_json::to_value(pledged.core_id()).unwrap()
            );
            assert!(enroll::Signed::selected(Arc::from(signed.clone()), core, trial).is_err());

            // This trial is not a founding-profile trial.
            assert_eq!(trial_version(&pin, &signed), Err(Code::Unverified));
            let opening_core = RevealCore {
                context: core.context,
                commit: id,
                author: core.author,
                draw: [3; 32],
                salt,
                payload,
                length: raw_payload.len() as u64,
                signals: 0,
            };
            assert_eq!(
                reveal_core(&pin, &pledged_reveal_wire(opening_core)),
                Err(Code::Unverified)
            );

            // The protected opening binds under the version 8 tag only.
            let review = CommitReview {
                principal: "author".into(),
                grant: [0; 32],
                start: 1,
                fee: core.fee,
                payload,
                payload_bytes: raw_payload.len() as u64,
                opening_millis: 0,
            };
            let mut opening = salt.to_vec();
            opening.extend((raw_payload.len() as u64).to_le_bytes());
            opening.extend(raw_payload);
            let version = wire.authority.training_version;
            check_opening(&view, version, true, &opening, &review).unwrap();
            assert_eq!(
                check_opening(&view, version, false, &opening, &review),
                Err(Code::Unverified)
            );
        });
    }

    #[test]
    fn trial_records_decode_under_their_frozen_training_version() {
        // The leading u16 only locates the trial.
        // The frozen rules select the grammar and the two must agree.
        use nacre_rules::trials::{RevealCore, TrainingVersion};

        with_registered_edit(|node, _, id| {
            let pin = node.read(Select::Head).unwrap();
            let (bytes, _) = pin.signed_training_registration(1, id).unwrap();
            let wire = pin.training_wire(1).unwrap();
            assert_eq!(wire.authority.training_version, TrainingVersion::Prepared);
            assert_eq!(trial_version(&pin, &bytes), Ok(TrainingVersion::Prepared));
            let mut active = bytes.to_vec();
            active[..2].copy_from_slice(&7u16.to_le_bytes());
            assert_eq!(trial_version(&pin, &active), Err(Code::Unverified));
            for unknown in [&[8, 0][..], &[7][..], &[]] {
                assert_eq!(trial_version(&pin, unknown), Err(Code::Unverified));
            }

            // Registration decoding, the signed terms and hiding follow the
            // claimed v7 grammar instead of failing as prepared.
            let (core, _, prefix) = release::decode_registration(&bytes, &wire.edit).unwrap();
            let (seven, _, prefix7) = release::decode_registration(&active, &wire.edit).unwrap();
            assert!(seven.context == core.context && seven.hidden == core.hidden);
            assert_eq!((&prefix7[..2], &prefix7[2..]), (&[7, 0][..], &prefix[2..]));
            let trial = heights(pin.trial(1).unwrap());
            let prepared = enroll::Signed::selected(Arc::clone(&bytes), core, trial).unwrap();
            let signed = enroll::Signed::selected(Arc::from(active.clone()), seven, trial).unwrap();
            assert_eq!(prepared.terms().id(), id);
            assert_eq!(signed.terms().id(), h(HashContext::Commit, &active));

            // An opening decodes only under the trial's version.
            let opening = RevealCore {
                context: core.context,
                commit: id,
                author: core.author,
                draw: [3; 32],
                salt: [4; 32],
                payload: [5; 32],
                length: 9,
                signals: 0,
            };
            for (version, expected) in [
                (TrainingVersion::Prepared, Ok(opening)),
                (TrainingVersion::Active, Err(Code::Unverified)),
            ] {
                let wire = opening.wire_for(version);
                assert_eq!(reveal_core(&pin, &wire), expected, "{version:?}");
                assert_eq!(
                    RevealCore::decode_for(&mut Reader::new(&wire), version).unwrap(),
                    opening
                );
            }
        });
    }
}
