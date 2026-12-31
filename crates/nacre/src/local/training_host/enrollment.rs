use std::{cell::RefCell, collections::BTreeMap, sync::Arc};

use nacre_codec::{Decode, Hash, HashContext, Reader, h};
use nacre_crypto::Secret;
use nacre_order::{
    Trial, TrialProof,
    node::{At, ReadPin, Select},
};
use nacre_rules::trials::{TrialHeights, hiding_preimage_for};
use serde::{Deserialize, Serialize};

use crate::training::{
    Allowance, commit as preparation, enroll, enroll::Journal as _, reveal as release,
};

use super::{
    super::{
        admit::{
            Attempt, Authorized, Check, Hosting, JobBinding,
            budget::{Cost, MeteredEffect, Resource},
        },
        branch::read_code,
        capacity::{EditCapacity, payload_error, payload_size},
        codec::{Value, write_value},
        daemon::Node,
        head::Intent,
        journal::Debit,
        objects::Reference,
        obligations::{Assignment, Enrollment, Kind, Observation},
        registry::Start,
        spend::Training,
        units::BaseAmount,
    },
    Code, FilingTerms, Grant, commit_operation as commit_op, name, optional_json, principal,
    private, producer, reveal_core, reveal_operation as reveal_op, snapshot, teacher,
    trial_version,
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
            .any(|row| row.terms.author() == author && row.occupies(next)))
    }

    /// Whether this node holds a filing of `id`.
    pub(super) fn contains(&self, id: Hash) -> Result<bool, Code> {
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

    /// Once the close is finalized, a queue with checked non-registration
    /// has no remaining opening to reserve. Keep its saved bytes and history.
    pub(super) fn settle_unregistered(
        &self,
        pin: &ReadPin<'_>,
        duties: &mut crate::local::obligations::Obligations,
        journal: &mut super::Journal,
        author: Hash,
    ) -> Result<(), Code> {
        use super::super::journal::{EffectId, GrantId};

        let finalized = pin.finalized().map_err(|error| read_code(&error))?;
        let rows = self.rows()?;
        let usage = journal.metered_mut().map_err(super::journal_error)?;
        let mut store = self.store.borrow_mut();
        for row in rows
            .into_iter()
            .filter(|row| row.terms.author() == author && row.terms.closes() <= finalized.height)
        {
            let grant = GrantId(row.progress.intent.grant);
            let effect = EffectId(row.id);
            if !usage.contains(grant)
                || usage
                    .opening(grant, row.id, effect)
                    .map_err(super::journal_error)?
                    .is_none()
            {
                continue;
            }
            let mut checked =
                enroll::Checked::read(pin, row.terms, Some(row.progress.inclusion), &mut 2)
                    .map_err(commit_op::code)?;
            checked
                .complete_carrying(pin, row.terms, &mut history_scan_bytes()?)
                .map_err(commit_op::code)?;
            if matches!(checked.inclusion, enroll::Inclusion::Registered { .. }) {
                continue;
            }
            enroll::reconcile(&mut *store, row.terms, checked).map_err(commit_op::code)?;
            if duties.contains(row.id) && !duties.final_edit_settled(row.id) {
                let close = pin
                    .ancestor(row.terms.closes())
                    .map_err(|error| read_code(&error))?;
                duties.settle_checked(pin, row.id, close)?;
            }
            usage
                .resolve(grant, row.id, effect)
                .map_err(super::journal_error)?;
        }
        Ok(())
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
        if private::replace_durable(root, JOURNAL, &bytes).is_err() {
            self.poisoned = true;
            return Err(enroll::Error::Storage);
        }
        self.rows.insert(row.id, row);
        Ok(())
    }
}

impl Row {
    fn occupies(self, next: u64) -> bool {
        // The checked registration index accounts for live on-chain turns.
        // A local queue can add a turn only while it can still register.
        next <= self.terms.closes() && self.progress.occupies(self.terms, next)
    }
}

impl enroll::Journal for Store {
    fn state(&self, id: Hash) -> Result<Option<(enroll::Terms, enroll::Progress)>, enroll::Error> {
        self.ready()?;
        Ok(self.rows.get(&id).map(|row| (row.terms, row.progress)))
    }

    fn other_turn(&self, author: Hash, except: Hash, next: u64) -> Result<bool, enroll::Error> {
        self.ready()?;
        Ok(self
            .rows
            .values()
            .any(|row| row.id != except && row.terms.author() == author && row.occupies(next)))
    }

    fn begin(
        &mut self,
        signed: &enroll::Signed,
        progress: enroll::Progress,
    ) -> Result<(), enroll::Error> {
        if !self.preview {
            let root = self.root.as_ref().ok_or(enroll::Error::Storage)?;
            private::replace_durable(root, &name("reserved", signed.id(), "nbe"), signed.bytes())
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
    charge: Option<SendCharge>,
    retry: bool,
    gate: Option<teacher::gate::Binding>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SendCharge {
    grant: Hash,
    budget: Hash,
    attempt: Hash,
    held: bool,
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(super) session_opening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) teacher: Option<TeacherFiling>,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TeacherFiling {
    pub(super) binding: super::teacher::gate::Binding,
    pub(super) signed: Hash,
}

impl CommitReview {
    fn accounting_point(&self, current: At) -> At {
        self.teacher
            .map_or(current, |filing| filing.binding.at(current))
    }

    fn opening_bytes(&self, authority: nacre_ledger::AuthorityPolicy) -> Result<u64, Code> {
        if self.session_opening || self.teacher.is_some() {
            super::opening::session_reveal_bytes(authority)
        } else {
            Ok(authority.reveal_bytes as u64)
        }
    }
}

fn duty_points<D>(review: &CommitReview, pin: &ReadPin<'_, D>) -> Result<(At, At), Code> {
    let retry = pin.at();
    let accounting = review.accounting_point(retry);
    if pin.ancestor(accounting.height).ok() != Some(accounting) {
        return Err(Code::WrongBranch);
    }
    Ok((accounting, retry))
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
            if record.signed_bytes(&authority)? != reference.bytes() {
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
pub(super) fn check_opening(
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
    protected_payload(opening, review.payload_bytes, review.payload)?;
    let payload = review.payload;
    let preimage = Secret::from_owned(if pledged {
        nacre_rules::trials::pledged_hiding_preimage(core.context, core.author, salt, payload)
    } else {
        hiding_preimage_for(core.context, core.author, salt, payload, version)
    });
    if core.hidden != h(HashContext::CommitHide, preimage.expose()) {
        return Err(Code::Unverified);
    }
    Ok(())
}

pub(super) fn protected_payload(opening: &[u8], declared: u64, id: Hash) -> Result<&[u8], Code> {
    let expected = preparation::protected_length(declared).map_err(payload_error)?;
    let length = opening
        .get(32..40)
        .and_then(|length| length.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or(Code::Unverified)?;
    let bytes = opening
        .get(preparation::PROTECTED_HEADER as usize..)
        .ok_or(Code::Unverified)?;
    if length != declared
        || u64::try_from(opening.len()).ok() != Some(expected)
        || h(HashContext::EditPayload, bytes) != id
    {
        return Err(Code::Unverified);
    }
    Ok(bytes)
}

pub(super) fn read_protected(
    root: &super::Root,
    id: Hash,
    protected_bytes: u64,
) -> Result<Secret<Vec<u8>>, Code> {
    private::read_checked(
        root,
        &name("protected", id, "nbe"),
        protected_bytes,
        protected_bytes,
        None,
    )
    .map(Secret::from_owned)
    .map_err(private::edit_io_code)
}

pub(super) fn read_signed(
    root: &super::Root,
    prefix: &str,
    id: Hash,
    size: u64,
    max: u128,
    context: HashContext,
) -> Result<Vec<u8>, Code> {
    private::read_checked(
        root,
        &name(prefix, id, "nbe"),
        size,
        u64::try_from(max).unwrap_or(u64::MAX),
        Some((context, id)),
    )
    .map_err(private::edit_io_code)
}

/// Carrying history is independent of the detached opening.
pub(super) fn history_scan_bytes() -> Result<u64, Code> {
    nacre_host::available_memory().map_err(|_| Code::Unavailable)
}

fn direct_route(
    node: &Node,
    pin: &ReadPin<'_>,
    review: &CommitReview,
    wire: &nacre_order::node::TrainingWire,
    commitment: u64,
) -> Result<bool, Code> {
    let reveal = review.opening_bytes(wire.authority)?;
    Ok(super::super::relay::commitment_bytes(commitment).is_err()
        || producer::Landing::requires_direct_access(
            node,
            pin,
            review.start,
            reveal,
            review.payload_bytes,
        )?)
}

pub(in crate::local) fn require_route(
    node: &Node,
    pin: &ReadPin<'_>,
    start: u64,
    (commitment, payload): (u64, u64),
    direct: bool,
    repair_only: bool,
) -> Result<(), Code> {
    use super::super::host_state::{self, Activity};

    if !direct && node.16.local_view().running {
        return Ok(());
    }
    let host = host_state::read(&node.2)
        .map_err(|_| Code::Unavailable)?
        .filter(|host| !matches!(host.activity, Activity::Stopped));
    match host {
        Some(host) => {
            if matches!(host.activity, Activity::IdleWarning(_)) {
                return Err(Code::Unavailable);
            }
            if let Some(id) = host.configured {
                if matches!(host.activity, Activity::Candidate(candidate) if candidate.warning.is_some())
                {
                    return Err(Code::Unavailable);
                }
                let ledger = pin.ledger().ledger();
                let grant = ledger
                    .mining_grant(host.payout)
                    .map_err(|_| Code::Unverified)?;
                let account = ledger.account(host.payout).map_err(|_| Code::Unverified)?;
                let reward = if repair_only {
                    0
                } else {
                    pin.ledger()
                        .next_improvement_subsidy()
                        .map_err(|_| Code::Unverified)?
                };
                let minimum = pin
                    .mining_grant_parameters()
                    .required(reward, 0)
                    .map_err(|_| Code::Unverified)?;
                return if grant.zip(account).is_some_and(|(grant, account)| {
                    grant.id == id
                        && grant.epoch == account.auth_epoch
                        && !grant.revoked
                        && grant.free >= minimum
                }) {
                    Ok(())
                } else {
                    Err(Code::Unavailable)
                };
            }
        }
        None if node.13.payout.is_none() => return Err(Code::Unavailable),
        None => {}
    }
    let anchor = start.checked_sub(1).ok_or(Code::Unverified)?;
    let anchor = node
        .0
        .read_on(pin.snapshot(), Select::Height(anchor))
        .map_err(|error| read_code(&error))?;
    let unit_commitment = |pin: &ReadPin<'_>| {
        pin.parameters()
            .value(6, "CommitBytes")
            .ok_or(Code::Unverified)
    };
    if u128::from(commitment) > unit_commitment(&anchor)?.min(unit_commitment(pin)?) {
        return Err(Code::TooLarge);
    }
    payload_size(payload, &anchor.unit_edit_limits(), 0, 0)?;
    payload_size(payload, &pin.unit_edit_limits(), 0, 0).map(|_| ())
}

pub(super) fn check_bounty_tag(
    pin: &ReadPin<'_>,
    bounty: Option<Hash>,
    landing: u64,
) -> Result<(), Code> {
    let Some(id) = bounty else {
        return Ok(());
    };
    if !pin
        .ledger()
        .ledger()
        .bounty(id)
        .map_err(|_| Code::Unverified)?
        .is_some_and(|record| record.accepts_tag(landing))
    {
        return Err(Code::StaleReference);
    }
    let history = pin
        .bounty_history(id, &mut 0)
        .map_err(|error| read_code(&error))?;
    let earliest = history
        .opened
        .height
        .checked_add(history.trial_blocks)
        .ok_or(Code::Unverified)?;
    if landing < earliest {
        return Err(Code::StaleReference);
    }
    Ok(())
}

fn verified_filing(
    node: &Node,
    grant: &Grant,
    pin: &ReadPin<'_>,
    review: &CommitReview,
    core: &nacre_rules::admission::CommitmentCore<'_>,
    declared: (&nacre_edit::Declaration, FilingTerms),
    resuming: bool,
) -> Result<teacher::gate::Binding, Code> {
    let (declaration, terms) = declared;
    let filing = review.teacher.ok_or(Code::PermissionDenied)?;
    if !filing.binding.authority(grant)
        || terms != filing.binding.terms()
        || declaration.rebase != filing.binding.rebase()
    {
        return Err(Code::PermissionDenied);
    }
    let at = pin.at();
    let origin = filing.binding.at(at);
    if at != origin && !resuming {
        return Err(Code::StaleReference);
    }
    let payload = Reference::declared("EditPayload", review.payload_bytes, review.payload)?;
    let (build, _) = if at == origin {
        node.7.build_receipt_for(
            &review.principal,
            &node.0,
            pin,
            payload,
            Some(filing.binding.build_id()),
        )?
    } else {
        teacher::applicable_build(node, &review.principal, grant, pin, payload)?
    };
    let current = teacher::gate::verify(node, &review.principal, grant, build, pin, payload)?;
    if current.terms() != terms || current.rebase() != declaration.rebase {
        return Err(Code::StaleReference);
    }
    let trial = pin
        .training_trial(review.start)
        .map_err(|error| read_code(&error))?;
    if grant.expiry <= trial.heights.b {
        return Err(Code::Expired);
    }
    let wire = pin
        .training_wire(review.start)
        .map_err(|error| read_code(&error))?;
    let mut permissions = vec![48, 49];
    let pledge = if wire.authority.safety {
        permissions.push(47);
        pin.ledger()
            .ledger()
            .safety_terms()
            .ok_or(Code::Unverified)?
            .author_pledge
    } else {
        0
    };
    let gross = pledge.checked_add(review.fee).ok_or(Code::LimitExceeded)?;
    let net = nacre_crypto::Net::new(at.network, at.fork).map_err(|_| Code::WrongBranch)?;
    crate::local::session::training::installed_through(
        node,
        pin,
        net,
        &grant.principal,
        grant.account,
        &permissions,
        (trial.heights.b, gross),
    )?;
    if at == origin {
        return if current == filing.binding {
            Ok(current)
        } else {
            Err(Code::StaleReference)
        };
    }

    let anchor = node
        .0
        .read_on(pin.snapshot(), Select::At(origin))
        .map_err(|error| read_code(&error))?;
    if current.training_review() != filing.binding.training_review() {
        return Err(Code::StaleReference);
    }
    let mut reads = 16_384;
    let activity = pin
        .edit_activity(origin.height, &mut reads)
        .map_err(|error| read_code(&error))?;
    if At::from(activity.after) != origin
        || activity.after_rules != core.rules
        || activity
            .blocks
            .iter()
            .any(|block| block.scheduled_transition || block.rules != core.rules)
    {
        return Err(Code::StaleReference);
    }
    let context = nacre_edit::TrialContext {
        anchor: anchor.release(),
        rules: core.rules,
        start: review.start,
        trial: trial.heights.j,
        first_inclusion: trial.heights.b,
        last_inclusion: trial.heights.b,
    };
    let manifest = anchor.manifest().map_err(|error| read_code(&error))?;
    let signed = declaration
        .check_manifest(&manifest, context, &wire.edit)
        .map_err(|_| Code::Unverified)?;
    for target in activity.blocks.into_iter().flat_map(|block| block.targets) {
        let landed = pin
            .activity_terms(target.commit, Some(&target), &mut reads)
            .map_err(|error| read_code(&error))?;
        if !landed.changes.is_empty() {
            return Err(Code::StaleReference);
        }
        let accesses = pin
            .activity_accesses(&landed, 0..landed.access_count(), &mut reads)
            .map_err(|error| read_code(&error))?;
        for (mode, _, binding) in &accesses {
            let binding = std::slice::from_ref(binding);
            let result = match mode {
                nacre_edit::Mode::Read => signed.check_intervening([], [binding]),
                nacre_edit::Mode::Write => signed.check_intervening([binding], []),
            };
            result.map_err(|_| Code::StaleReference)?;
        }
    }
    Ok(current)
}

fn queue_exists(root: &super::Root, id: Hash, max: u128) -> Result<bool, Code> {
    let file = name("queued", id, "nbe");
    let length = match private::open(root, &file) {
        Ok(file) => file.metadata().map_err(private::edit_io_code)?.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(private::edit_io_code(error)),
    };
    read_signed(root, "queued", id, length, max, HashContext::Commit).map(|_| true)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Retirement {
    signed: Hash,
    height: u64,
    block: Hash,
}

/// Debits of still registerable local records which the checked ledger
/// has not yet collected. Existing registrations are already in its balance.
pub(in crate::local) fn pending_debits(
    node: &Node,
    pin: &ReadPin<'_>,
    account: Hash,
    author_pledge: u128,
) -> Result<(u128, u128), Code> {
    let root = node.13.root()?;
    let mut fees = 0u128;
    let mut pledges = 0u128;
    for row in node.13.enrollment.rows()? {
        if row.terms.closes() <= pin.at().height
            || (row.terms.author() != account && row.terms.payer() != account)
            || retired(root, row.id)?
        {
            continue;
        }
        match pin.registration(row.id, &mut 1) {
            Ok(_) => continue,
            Err(nacre_order::node::Failure::NotFound) => {}
            Err(error) => return Err(read_code(&error)),
        }
        if row.terms.payer() == account {
            fees = fees.saturating_add(row.terms.fee());
        }
        if row.terms.author() == account {
            let wire = pin
                .training_wire(row.terms.starts())
                .map_err(|error| read_code(&error))?;
            if wire.authority.safety {
                pledges = pledges.saturating_add(author_pledge);
            }
        }
    }
    Ok((fees, pledges))
}

pub(super) fn retired(root: &super::Root, id: Hash) -> Result<bool, Code> {
    let Some(marker) =
        optional_json::<Retirement>(root, &name("commit-retired", id, "json"), 4096)?
    else {
        return Ok(false);
    };
    if marker.signed != id {
        return Err(Code::Unverified);
    }
    Ok(true)
}

/// Check the signed intent before preparing a replacement under the admission lock.
pub(super) fn can_retire_preparation(
    node: &Node,
    pin: &ReadPin<'_>,
    journal: &super::Journal,
    saved: &super::prepare::Reviewed,
    id: Hash,
    trial: Trial,
    filing_grant: Hash,
) -> Result<bool, Code> {
    use super::super::journal::{EffectId, GrantId};
    use nacre_order::node::Failure;

    let root = node.13.root()?;
    if retired(root, id)? {
        return Ok(true);
    }
    if saved.review().grant != filing_grant || saved.review().start != trial.heights.a {
        return Err(Code::Unverified);
    }
    if node.5.reopen_required() {
        return Err(Code::Unavailable);
    }
    let held = journal
        .metered()
        .map_err(super::journal_error)?
        .opening(GrantId(filing_grant), id, EffectId(id))
        .map_err(super::journal_error)?
        .is_some();
    let registered = match pin.registration(id, &mut 1) {
        Ok(status) => {
            if status.deadline != trial {
                return Err(Code::Unverified);
            }
            if status.occupied() {
                return Ok(false);
            }
            Some(status)
        }
        Err(Failure::NotFound) => None,
        Err(error) => return Err(read_code(&error)),
    };
    let mut bytes = history_scan_bytes()?;
    let carried = registered.is_some()
        || pin
            .carried_training_registration(trial.heights.a, trial.heights.c, id, &mut bytes)
            .map_err(|error| read_code(&error))?
            .is_some();
    let closed = pin.at().height >= trial.heights.c
        || window_cancelled(pin, trial.heights.a, trial.heights.b);
    if closed {
        // Checked carrying history and the registration index decide closure.
        // Keep the earlier hold and disclosure history for a possible rollback.
        return Ok(true);
    }
    let possible_send = carried
        || node.13.enrollment.contains(id)?
        || node.5.contains(id)
        || send_charge(root, id)?.is_some()
        || queue_exists(root, id, u128::from(saved.signed_length()?))?
        || optional_json::<CommitReview>(root, &name("commit", id, "json"), 4096)?.is_some();
    if held || possible_send {
        return Ok(false);
    }
    Ok(true)
}

/// Record the retirement durably before reserving a different signature.
/// The marker also closes every local send path for this ID.
pub(super) fn mark_retired(root: &super::Root, at: At, id: Hash) -> Result<(), Code> {
    let marker = Retirement {
        signed: id,
        height: at.height,
        block: at.block_id,
    };
    let raw = serde_json::to_vec(&marker).map_err(|_| Code::Internal)?;
    private::publish_new_durable(root, &name("commit-retired", id, "json"), &raw)
        .map_err(super::storage)
}

fn send_charge(root: &super::Root, id: Hash) -> Result<Option<SendCharge>, Code> {
    optional_json(root, &name("commit-send", id, "json"), 4096)
}

fn save_charge(root: &super::Root, id: Hash, charge: SendCharge) -> Result<(), Code> {
    let json = serde_json::to_vec(&charge).map_err(|_| Code::Internal)?;
    private::replace_durable(root, &name("commit-send", id, "json"), &json).map_err(super::storage)
}

/// Reuse the initial attempt's durable reservation even if the process
/// stopped before publishing an enrollment intent.
pub(in crate::local) fn reconcile_send_hold(
    node: &Node,
    check: &Check<'_, (), Intent>,
    journal: &super::super::journal::Journal,
) -> Result<(), Code> {
    use super::super::{
        journal::{EffectId, GrantId},
        spend::journal_error,
    };
    if check.operation != "work/commit" {
        return Ok(());
    }
    let owner = principal(check)?;
    let grant = node.13.grant(owner, check.net)?;
    if grant.teacher_build.is_none() {
        return Ok(());
    }
    let reference = Reference::from_value(
        check.input.get("commit").ok_or(Code::InvalidArgument)?,
        "Commitment",
    )?;
    let id = reference.id();
    let root = node.13.root()?;
    let Some(mut charge) = send_charge(root, id)? else {
        return Ok(());
    };
    if charge.grant != grant.filing {
        return Err(Code::PermissionDenied);
    }
    let usage = journal.metered().map_err(journal_error)?;
    let held = usage
        .opening(GrantId(grant.filing), id, EffectId(id))
        .map_err(journal_error)?
        .is_some();
    if charge.held != held {
        charge.held = held;
        save_charge(root, id, charge)?;
    }
    Ok(())
}

pub(super) fn recovery_value(
    at: At,
    state: &str,
    carried: Option<At>,
    absent: bool,
    retry: bool,
) -> Value {
    use super::super::{branch::at_value, daemon::object};
    object([
        ("at", at_value(at)),
        ("state", Value::String(state.into())),
        ("carried_at", carried.map_or(Value::Null, at_value)),
        ("queue_absent", Value::Bool(absent)),
        ("retry_remaining", Value::Bool(retry)),
    ])
}

pub(super) fn recovery_status(
    node: &Node,
    pin: &ReadPin<'_>,
    grant: &Grant,
    owner: &str,
    id: Hash,
    trial: Trial,
    signed_length: u64,
) -> Result<Value, Code> {
    use nacre_order::node::Failure;
    let at = pin.at();
    match pin.registration(id, &mut 1) {
        Ok(status) => {
            if status.deadline != trial || status.registration.author != grant.account {
                return Err(Code::Unverified);
            }
            let disclosed = if at.height >= trial.heights.s {
                let input = pin
                    .ancestor(trial.heights.s)
                    .map_err(|error| read_code(&error))?;
                node.5.disclosures(owner, id)?.iter().find(|decision| {
                    decision.attempt.grant == grant.filing
                        && decision.review.input == input.block_id
                })
            } else {
                None
            };
            let state = match (status.attempt, disclosed) {
                (nacre_order::node::TrainingResult::Forfeited, _) => "forfeited",
                (nacre_order::node::TrainingResult::Cancelled, _) => "cancelled",
                (nacre_order::node::TrainingResult::Landed, _) => "landed",
                (_, Some(decision))
                    if producer::Landing::requires_direct_access(
                        node,
                        pin,
                        trial.heights.a,
                        decision.review.signed_length,
                        decision.review.length,
                    )? =>
                {
                    "disclosed-direct-access"
                }
                (_, Some(_)) => "disclosed",
                (_, None) => "registered",
            };
            return Ok(recovery_value(
                at,
                state,
                Some(status.registered_at.into()),
                false,
                false,
            ));
        }
        Err(Failure::NotFound) => {}
        Err(error) => return Err(read_code(&error)),
    }
    let mut bytes = history_scan_bytes()?;
    if let Some(carried) = pin
        .carried_training_registration(trial.heights.a, trial.heights.c, id, &mut bytes)
        .map_err(|error| read_code(&error))?
    {
        return Ok(recovery_value(at, "skipped", Some(carried), false, false));
    }
    let root = node.13.root()?;
    if retired(root, id)? {
        return Ok(recovery_value(at, "retired", None, true, false));
    }
    let mut store = node.13.enrollment.store.borrow_mut();
    let Some((terms, progress)) = store.state(id).map_err(commit_op::code)? else {
        if queue_exists(root, id, signed_length.into())? {
            return Err(Code::Unverified);
        }
        return Ok(recovery_value(at, "signed-unsent", None, true, false));
    };
    if terms.author() != grant.account || progress.intent.grant != grant.filing {
        return Err(Code::PermissionDenied);
    }
    if (terms.starts(), terms.closes()) != (trial.heights.a, trial.heights.c) {
        return Err(Code::Unverified);
    }
    if at.height >= terms.closes() || window_cancelled(pin, terms.starts(), trial.heights.b) {
        let mut checked = enroll::Checked::read(pin, terms, Some(progress.inclusion), &mut 2)
            .map_err(commit_op::code)?;
        checked.inclusion = enroll::Inclusion::Absent;
        enroll::reconcile(&mut *store, terms, checked).map_err(commit_op::code)?;
        // The closed entry cannot dispatch on this branch. Retain its exact
        // bytes and exposure record in case a rollback reopens the window.
        return Ok(recovery_value(at, "retired", None, true, false));
    }
    if queue_exists(root, id, signed_length.into())? {
        let wire = pin
            .training_wire(trial.heights.a)
            .map_err(|error| read_code(&error))?;
        let review = commit_review(node, id)?;
        let state = if direct_route(node, pin, &review, &wire, signed_length)? {
            "pending-direct-access"
        } else {
            "pending"
        };
        return Ok(recovery_value(at, state, None, false, false));
    }
    let confirmed_absent = send_charge(root, id)?.is_some()
        && progress.delivery != enroll::Delivery::Acknowledged
        && !progress.ever_included;
    let retry = confirmed_absent
        && !progress.resend_started
        && at
            .height
            .checked_add(1)
            .is_some_and(|next| trial.heights.registers(next));
    let state = if confirmed_absent {
        "timed-out"
    } else {
        "unconfirmed"
    };
    Ok(recovery_value(at, state, None, confirmed_absent, retry))
}

pub(in crate::local) fn authorize_commit(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Training>, Code> {
    let owner = principal(check)?;
    let grant = node.13.grant(owner, check.net)?;
    super::dedicated_cli(check, &grant)?;
    let pin = snapshot(node)?;
    let payout = producer::preview_payout(node);
    let pinned = check.pinned.and_then(|intent| match intent {
        Intent::Commit(plan) => Some(&plan.plan),
        _ => None,
    });
    let mut reviewed = None;
    let allowed = commit_op::authorize_with(&check.with_pin(pinned), |check, reference| {
        let id = reference.id();
        let root = node.13.root()?;
        if grant.teacher_build.is_some() && retired(root, id)? {
            return Err(Code::StaleReference);
        }
        let (review, source) = signed_source(node, owner, check, reference)?;
        if review.principal != owner
            || review.grant != grant.filing
            || review.opening_millis > grant.device_millis
        {
            return Err(Code::PermissionDenied);
        }
        let budget = match (grant.teacher_build.is_some(), review.teacher) {
            (true, Some(teacher)) if teacher.signed == id && teacher.binding.authority(&grant) => {
                if matches!(source, Source::Files) && check.pinned.is_none() {
                    return Err(Code::PermissionDenied);
                }
                let mut bytes = Vec::new();
                write_value(
                    &mut bytes,
                    check.input.get("budget").ok_or(Code::InvalidArgument)?,
                    0,
                )
                .map_err(|_| Code::InvalidArgument)?;
                Some(*blake3::hash(&bytes).as_bytes())
            }
            (false, None) => None,
            _ => return Err(Code::PermissionDenied),
        };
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
        let capacity = EditCapacity::read(&pin, review.start)?;
        payload_size(review.payload_bytes, &capacity.landing, 0, 0)?;
        let wire = capacity.wire;
        let protected_bytes = payload_size(review.payload_bytes, &wire.edit, 0, 0)?;
        if u128::from(reference.bytes()) > wire.commitment_bytes {
            return Err(Code::TooLarge);
        }
        let fresh = matches!(source, Source::Prepared { .. });
        let commitment_buffers = reference
            .bytes()
            .checked_mul(2)
            .ok_or(Code::LimitExceeded)?;
        let memory = protected_bytes
            .max(commitment_buffers)
            .checked_add(protected_bytes)
            .ok_or(Code::LimitExceeded)?;
        let configured = if review.teacher.is_some() {
            super::super::contributor::training_memory(&node.2)?
        } else {
            private::duty_memory_limit(&node.2)?
        };
        let mut reservation =
            private::reserve_edit_memory(memory, configured).map_err(private::edit_io_code)?;
        reservation.reduce(protected_bytes + commitment_buffers);
        let (raw, opening): (Arc<[u8]>, Secret<Vec<u8>>) = match source {
            Source::Files => (
                read_signed(
                    root,
                    "signed",
                    id,
                    reference.bytes(),
                    wire.commitment_bytes,
                    HashContext::Commit,
                )?
                .into(),
                read_protected(root, id, protected_bytes)?,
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
        let (core, declaration, prefix, repair_only) =
            release::decode_registration_with_repair(&raw, &wire.edit).map_err(reveal_op::code)?;
        if review.session_opening
            && let Some(id) =
                crate::local::training_keys::install::training_id(&node.2, grant.account)?
        {
            crate::local::session::training::check_tail(&raw[prefix.len()..], id, wire.authority)?;
        }
        let filing_terms = FilingTerms::from_core(&core, repair_only);
        if core.author != grant.account || core.payer != grant.account || core.fee != review.fee {
            return Err(Code::PermissionDenied);
        }
        if review.session_opening && review.teacher.is_none() {
            use crate::local::session::training::{OPEN, installed_through};
            installed_through(
                node,
                &pin,
                check.net,
                &grant.principal,
                grant.account,
                &[OPEN],
                (trial.heights.b, 0),
            )?;
        }
        require_route(
            node,
            &pin,
            review.start,
            (reference.bytes(), review.payload_bytes),
            direct_route(node, &pin, &review, &wire, reference.bytes())?,
            repair_only,
        )?;
        check_bounty_tag(&pin, filing_terms.bounty, trial.heights.b)?;
        check_opening(
            &core,
            wire.authority.training_version,
            crate::training::pledged(&raw),
            opening.expose(),
            &review,
        )?;
        let signed = enroll::Signed::selected(Arc::clone(&raw), core, heights(trial))
            .map_err(commit_op::code)?;
        let terms = signed.terms();
        let mut store = node.13.enrollment.store.borrow_mut();
        let prior = store.state(id).map_err(commit_op::code)?;
        if prior.is_some_and(|(saved, progress)| {
            saved != terms || progress.intent.grant != grant.filing
        }) {
            return Err(Code::Unverified);
        }
        let mut checked = enroll::Checked::read(
            &pin,
            terms,
            prior.map(|(_, progress)| progress.inclusion),
            &mut 2,
        )
        .map_err(commit_op::code)?;
        let mut body_bytes = history_scan_bytes()?;
        checked
            .complete_carrying(&pin, terms, &mut body_bytes)
            .map_err(commit_op::code)?;
        let prior = enroll::reconcile(&mut *store, terms, checked).map_err(commit_op::code)?;
        if matches!(
            checked.inclusion,
            enroll::Inclusion::Registered { occupied: true, .. }
        ) {
            return Err(Code::FilingInProgress);
        }
        if matches!(checked.inclusion, enroll::Inclusion::Skipped { .. }) {
            return Err(Code::PermissionDenied);
        }
        if !heights(trial).registers(checked.next) {
            return Err(if checked.next > heights(trial).close {
                window_passed()
            } else {
                Code::NotFound
            });
        }
        let saved_charge = budget.map(|_| send_charge(root, id)).transpose()?.flatten();
        if saved_charge
            .is_some_and(|charge| Some(charge.budget) != budget || charge.grant != grant.filing)
        {
            return Err(Code::PermissionDenied);
        }
        if let Some(prior) = prior {
            if prior.ever_included || (budget.is_some() && prior.resend_started) {
                return Err(Code::FilingInProgress);
            }
            if saved_charge.is_none() {
                if prior.delivery != enroll::Delivery::TimedOut || budget.is_some() {
                    return Err(Code::FilingInProgress);
                }
            } else if queue_exists(root, id, wire.commitment_bytes)? {
                if prior.delivery != enroll::Delivery::Intent {
                    enroll::acknowledge(&mut *store, id, prior.intent).map_err(commit_op::code)?;
                }
                return Err(Code::FilingInProgress);
            } else if prior.delivery == enroll::Delivery::Acknowledged {
                return Err(Code::FilingUnconfirmed);
            } else {
                // This host transmits by publishing the durable queue entry.
                // Its checked absence, under the lock, proves non-delivery
                // for this version of the send intent.
                enroll::timeout(&mut *store, id, prior.intent).map_err(commit_op::code)?;
            }
        }
        drop(store);
        let Attempt::Work { id: attempt, .. } = check.attempt else {
            return Err(Code::Internal);
        };
        let charge = budget.map(|budget| {
            saved_charge
                .filter(|charge| charge.held || charge.attempt == attempt.0)
                .unwrap_or(SendCharge {
                    grant: grant.filing,
                    budget,
                    attempt: attempt.0,
                    held: false,
                })
        });
        let retry = charge.is_some_and(|charge| charge.held && charge.attempt != attempt.0);
        if budget.is_some() && prior.is_some() && !retry {
            return Err(Code::FilingUnconfirmed);
        }
        let gate = if budget.is_some() {
            crate::local::contributor::training_memory(&node.2)?;
            Some(verified_filing(
                node,
                &grant,
                &pin,
                &review,
                &core,
                (&declaration, filing_terms),
                retry,
            )?)
        } else {
            None
        };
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
        let mut cost = Cost::default();
        cost.set(Resource::Requests, 1);
        cost.set(Resource::DeviceMillis, review.opening_millis.into());
        let job = job(check.net, grant.filing, id);
        let mut debit = Debit::default();
        debit.fees = BaseAmount::new(core.fee);
        let review_json = fresh
            .then(|| serde_json::to_vec(&review).map_err(|_| Code::Internal))
            .transpose()?;
        let files = [
            reference.bytes(),
            JOURNAL_BYTES,
            protected_bytes,
            reference.bytes(),
            review_json.as_ref().map_or(0, |json| json.len() as u64),
        ];
        node.5.check_edit_handoff(
            root,
            if fresh { &files } else { &files[..2] },
            protected_bytes,
        )?;
        if let Some(json) = review_json {
            // The checked record becomes the owner-provisioned files the
            // filing, metering and inclusion owners read, with the salt and
            // payload stored together before transmission (13:888-890).
            private::replace_durable(root, &name("protected", id, "nbe"), opening.expose())
                .map_err(private::edit_io_code)?;
            private::replace_durable(root, &name("signed", id, "nbe"), &raw)
                .map_err(private::edit_io_code)?;
            private::replace_durable(root, &name("commit", id, "json"), &json)
                .map_err(private::edit_io_code)?;
        }
        if let Some(charge) = charge
            && saved_charge != Some(charge)
        {
            save_charge(root, id, charge)?;
        }
        reviewed = Some((
            review,
            charge.map(|mut charge| {
                // The reservation becomes held between admission and execution.
                charge.held = retry;
                charge
            }),
            retry,
            gate,
        ));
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
    let (review, charge, retry, gate) = reviewed.ok_or(Code::Internal)?;
    if let Some(Intent::Commit(saved)) = check.pinned
        && saved.review != review
    {
        return Err(Code::StaleReference);
    }
    let mut allowed = allowed.map_intent(|plan| {
        Intent::Commit(Box::new(CommitPlan {
            plan,
            review,
            charge,
            retry,
            gate,
        }))
    });
    if retry {
        // Retain the original fee reservation on an identical send.
        allowed.debit = Debit::default();
    }
    Ok(allowed)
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
    let CommitPlan { plan, review, .. } = prepared;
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
    let mut metered = commit_op::meter(&check.with_pin(None), plan, &mut preview)?;
    if let Some(effect) = &mut metered {
        effect.domain = review.accounting_point(plan.domain);
    }
    Ok(metered)
}

pub(in crate::local) fn commit(call: Start<'_>) -> Result<Value, Code> {
    use super::super::{
        journal::{AttemptId, EffectId, GrantId},
        spend::journal_error,
    };
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::Commit(prepared) = intent else {
        return Err(Code::Internal);
    };
    let CommitPlan {
        plan,
        review,
        charge,
        retry,
        gate: _,
    } = prepared.as_ref();
    let id = plan.signed.id();
    let root = node.13.root()?;
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    if pin.at() != plan.domain || pin.at().block_id != plan.checked.head {
        return Err(Code::StaleReference);
    }
    let trial = pin
        .training_trial(review.start)
        .map_err(|error| read_code(&error))?;
    let capacity = EditCapacity::read(&pin, review.start)?;
    payload_size(review.payload_bytes, &capacity.landing, 0, 0)?;
    let wire = capacity.wire;
    let protected_bytes = payload_size(review.payload_bytes, &wire.edit, 0, 0)?;
    node.5.check_edit_handoff(
        root,
        &[plan.signed.bytes().len() as u64, JOURNAL_BYTES],
        protected_bytes,
    )?;
    let configured = private::duty_memory_limit(&node.2)?;
    let peak = protected_bytes.checked_mul(2).ok_or(Code::LimitExceeded)?;
    let mut memory =
        private::reserve_edit_memory(peak, configured).map_err(private::edit_io_code)?;
    memory.reduce(protected_bytes);
    let protected = read_protected(root, id, protected_bytes)?;
    let raw = protected.expose();
    let (core, declaration, _, repair_only) =
        release::decode_registration_with_repair(plan.signed.bytes(), &wire.edit)
            .map_err(reveal_op::code)?;
    if let Some(teacher) = review.teacher
        && (retired(root, id)?
            || teacher.binding.terms() != FilingTerms::from_core(&core, repair_only)
            || teacher.binding.rebase() != declaration.rebase)
    {
        return Err(Code::StaleReference);
    }
    require_route(
        node,
        &pin,
        review.start,
        (plan.signed.bytes().len() as u64, review.payload_bytes),
        direct_route(node, &pin, review, &wire, plan.signed.bytes().len() as u64)?,
        repair_only,
    )?;
    check_bounty_tag(&pin, core.bounty, trial.heights.b)?;
    check_opening(
        &core,
        wire.authority.training_version,
        crate::training::pledged(plan.signed.bytes()),
        raw,
        review,
    )?;
    let principal = &review.principal;
    let (domain, assignment) = duty_points(review, &pin)?;
    if let Some(charge) = charge {
        let saved = send_charge(root, id)?.ok_or(Code::FilingUnconfirmed)?;
        if saved.grant != charge.grant
            || saved.budget != charge.budget
            || saved.attempt != charge.attempt
            || !saved.held
        {
            return Err(Code::FilingUnconfirmed);
        }
        if *retry {
            let usage = control.journal.metered_mut().map_err(journal_error)?;
            let grant = GrantId(charge.grant);
            let attempt = AttemptId(charge.attempt);
            if usage.receipt(grant, id, attempt, EffectId(id)).is_err() {
                usage
                    .start(grant, attempt, super::clock()?)
                    .map_err(journal_error)?;
                usage
                    .receipt(grant, id, attempt, EffectId(id))
                    .map_err(journal_error)?;
            }
        }
    }
    if *retry && node.5.contains(id) {
        let digest = blake3::hash(raw);
        drop(protected);
        drop(memory);
        node.5
            .review_edit(principal, id, review.payload_bytes, |history, saved| {
                if blake3::hash(saved) != digest
                    || history.enrollment.kind != Kind::Edit
                    || history.assignment.is_none_or(|assignment| {
                        assignment.deadline != trial
                            || pin.ancestor(assignment.at.height).ok() != Some(assignment.at)
                    })
                {
                    return Err(Code::Unverified);
                }
                Ok(())
            })?;
    } else {
        node.5.prepare(
            principal,
            &pin,
            Enrollment {
                id,
                submission: id,
                kind: Kind::Edit,
                at: domain,
            },
            Some(Assignment {
                at: assignment,
                deadline: trial,
            }),
            raw,
        )?;
        drop(protected);
        drop(memory);
    }
    let mut store = node.13.enrollment.store.borrow_mut();
    enroll::begin(&mut *store, &plan.signed, plan.intent, plan.checked).map_err(commit_op::code)?;
    enroll::check_start(&*store, plan.signed.terms(), plan.intent, plan.checked)
        .map_err(commit_op::code)?;
    let queue = |_: &[u8]| {
        commit_op::send(plan, &mut *store, |id, _, signed| {
            private::replace_durable(root, &name("queued", id, "nbe"), signed)
                .map_err(|_| enroll::Error::Storage)?;
            Ok(enroll::Acknowledgment::Observed)
        })
    };
    let sent = if *retry {
        node.5.transmit_edit_retry(principal, &pin, id, queue)
    } else {
        node.5.transmit(principal, &pin, id, |_| Ok(()), queue)
    };
    if sent.is_ok() {
        node.13.advance();
    }
    sent
}

pub(in crate::local) struct RevealPlan {
    plan: reveal_op::Plan,
    principal: String,
    proof: Hash,
    _memory: private::EditMemory,
}

impl PartialEq for RevealPlan {
    fn eq(&self, other: &Self) -> bool {
        self.plan == other.plan && self.principal == other.principal && self.proof == other.proof
    }
}

impl Eq for RevealPlan {}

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
    super::dedicated_cli(check, &grant)?;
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
        (Some(_), Some(_), None) if grant.teacher_build.is_none() => None,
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
                super::opening::Request {
                    net: check.net,
                    commit: *commit.as_bytes(),
                    budget: request.get("budget").ok_or(Code::InvalidArgument)?,
                },
            )?)
        }
        _ => return Err(Code::InvalidArgument),
    };
    let mut held = None;
    let allowed = reveal_op::authorize_signed(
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
            let live = nacre_ledger::AuthorityPolicy::from_table(pin.parameters())
                .map_err(|_| Code::Unavailable)?;
            let signed: Arc<[u8]> = read_signed(
                root,
                "opening",
                opening.id(),
                opening.bytes(),
                live.reveal_bytes as u128,
                HashContext::Reveal,
            )?
            .into();
            let core = reveal_core(&pin, &signed)?;
            let commit = core.commit;
            if approval.review.commit != commit {
                return Err(Code::StaleReference);
            }
            let start = core.context.start;
            let capacity = EditCapacity::read(&pin, start)?;
            let protected = payload_size(core.length, &capacity.landing, 0, 0)?;
            if core.length != payload.bytes() || core.payload != payload.id() {
                return Err(Code::StaleReference);
            }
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
            let (proof, proof_digest) = checked_proof(root, opening.id())?;
            let direct = super::super::relay::opening_bytes(
                opening.bytes(),
                proof.delay.ends().len() as u64,
                core.length,
            )
            .is_err();
            let (registered, registration) = pin
                .signed_training_registration(start, commit)
                .map_err(|error| read_code(&error))?;
            require_route(
                node,
                &pin,
                start,
                (registered.len() as u64, core.length),
                direct,
                registration.repair_only().unwrap_or_default(),
            )?;
            node.5
                .check_edit_handoff(root, &[opening.bytes()], protected)?;
            let workspace = preparation::payload_workspace(core.length, &capacity.landing)
                .map_err(payload_error)?
                .checked_add(opening.bytes())
                .ok_or(Code::LimitExceeded)?;
            let configured = private::duty_memory_limit(&node.2)?.unwrap_or(approval.scratch);
            let mut reservation =
                private::reserve_edit_memory(workspace, Some(approval.scratch.min(configured)))
                    .map_err(private::edit_io_code)?;
            let memory = nacre_host::available_memory().map_err(|_| Code::Unavailable)? / 8;
            let mut allowance = Allowance {
                work: approval.work.min(memory),
                scratch: approval.scratch.min(memory),
            };
            let payload = node
                .5
                .review_edit(owner, commit, core.length, |_, material| {
                    let raw = protected_payload(material, core.length, core.payload)?;
                    Ok(Arc::from(raw))
                })?;
            let preference = node.18.effective(owner, grant.account, &pin)?;
            let prepared = checked
                .prepare_current_with(&proof, signed, payload, preference, &mut allowance)
                .map_err(reveal_op::code)?;
            let approved = prepared
                .approve(|terms| terms == approval.review)
                .map_err(reveal_op::code)?;
            let retained = core
                .length
                .checked_add(opening.bytes())
                .ok_or(Code::LimitExceeded)?;
            reservation.reduce(retained);
            held = Some((reservation, proof_digest));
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
    )?;
    let (memory, proof) = held.ok_or(Code::Internal)?;
    Ok(allowed.map_intent(|plan| {
        Intent::Reveal(Box::new(RevealPlan {
            plan,
            principal: owner.to_owned(),
            proof,
            _memory: memory,
        }))
    }))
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
    let enrolled = history.enrollment.at;
    let domain = if grant.teacher_build.is_some() {
        let review = commit_review(node, commit)?;
        if review.grant != grant.filing
            || review.teacher.is_none_or(|filing| filing.signed != commit)
        {
            return Err(Code::Unverified);
        }
        review.accounting_point(enrolled)
    } else {
        enrolled
    };
    if [domain, enrolled]
        .into_iter()
        .any(|at| pin.ancestor(at.height).ok() != Some(at))
        || history
            .assignment
            .is_none_or(|assignment| pin.ancestor(assignment.at.height).ok() != Some(assignment.at))
    {
        return Err(Code::WrongBranch);
    }
    reveal_op::meter(plan, hosting, grant.ceiling(true), domain)
}

pub(in crate::local) fn reveal(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::Reveal(prepared) = intent else {
        return Err(Code::Internal);
    };
    let RevealPlan {
        plan,
        principal,
        proof,
        ..
    } = prepared.as_ref();
    let root = node.13.root()?;
    let review = plan.opening.review();
    if checked_proof(root, review.opening)?.1 != *proof {
        return Err(Code::StaleReference);
    }
    let protected = preparation::protected_length(review.length).map_err(payload_error)?;
    node.5
        .check_edit_handoff(root, &[review.signed_length], protected)?;
    if crate::local::training_keys::install::training_id(&node.2, review.author)?.is_some() {
        let pin = snapshot(node)?;
        crate::local::session::training::charge(
            node,
            &pin,
            principal,
            review.author,
            control.journal,
            review.opening,
            None,
        )?;
    }
    let mut journal = node.5.disclosure_journal(principal, Some(*proof));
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

pub(super) const PROOF_BYTES: u64 = 120 + nacre_order::DelayProof::MAX_ENCODED_LEN as u64;

pub(super) fn proof(root: &super::Root, id: Hash) -> Result<TrialProof, Code> {
    checked_proof(root, id).map(|(proof, _)| proof)
}

pub(super) fn checked_proof(root: &super::Root, id: Hash) -> Result<(TrialProof, Hash), Code> {
    let raw = private::read(root, &name("proof", id, "nbe"), PROOF_BYTES)
        .map_err(private::edit_io_code)?;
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
    Ok((proof, *blake3::hash(&raw).as_bytes()))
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

pub(super) fn window_cancelled<D>(pin: &ReadPin<'_, D>, start: u64, until: u64) -> bool {
    start
        .checked_sub(1)
        .and_then(|anchor| pin.training_cancellation_height(anchor, until))
        .is_some()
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
    fn a_prepared_session_opening_fits_the_relay_boundary() {
        let mut review = CommitReview {
            principal: "operator".into(),
            grant: [1; 32],
            start: 1,
            fee: 0,
            payload: [2; 32],
            payload_bytes: 4_120_000,
            opening_millis: 100,
            session_opening: true,
            teacher: None,
        };
        let authority = nacre_ledger::AuthorityPolicy::default();
        let size = |review: &CommitReview| {
            let opening = review.opening_bytes(authority).unwrap();
            crate::local::relay::opening_bytes(opening, 1024, review.payload_bytes)
        };
        assert_eq!(size(&review), Ok(4_156_516));
        review.session_opening = false;
        assert!(size(&review).is_err());
    }

    #[test]
    fn a_retried_send_retains_its_signing_point_for_the_duty() {
        use serde_json::json;

        with_registered_edit(|node, path, id| {
            let data = Root::approve_data(path.to_str().unwrap()).unwrap();
            let mut duties = Obligations::open(&data).unwrap();
            let pin = node.read(Select::Head).unwrap();
            let trial = pin.trial(1).unwrap();
            let origin = pin.ancestor(0).unwrap();
            let binding = serde_json::from_value(json!({
                "method":"gradient","work":vec![2u8;32],"build":vec![3u8;32],
                "review":vec![4u8;32],"check":vec![5u8;32],"height":origin.height,
                "block":origin.block_id,"measurements":vec![6u8;32],
            }))
            .unwrap();
            let review = CommitReview {
                principal: "operator".into(),
                grant: [1; 32],
                start: 1,
                fee: 0,
                payload: [7; 32],
                payload_bytes: 10,
                opening_millis: 100,
                session_opening: true,
                teacher: Some(TeacherFiling {
                    binding,
                    signed: id,
                }),
            };
            let (at, checked) = duty_points(&review, &pin).unwrap();
            duties
                .prepare(
                    &review.principal,
                    &pin,
                    Enrollment {
                        id,
                        submission: id,
                        kind: Kind::Edit,
                        at,
                    },
                    Some(Assignment {
                        at: checked,
                        deadline: trial,
                    }),
                    b"protected edit",
                )
                .unwrap();
            drop(duties);
            let duties = Obligations::open(&data).unwrap();
            let (saved, _) = duties.edit_outcome(&review.principal, id).unwrap().unwrap();
            assert_eq!(saved.enrollment.at, origin);
            assert_eq!(saved.assignment.unwrap().at, pin.at());
            assert_ne!(saved.enrollment.at, saved.assignment.unwrap().at);
        });
    }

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
                        resend_started: false,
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
                session_opening: false,
                teacher: None,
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
