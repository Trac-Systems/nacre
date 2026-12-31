use std::{collections::BTreeMap, sync::Arc, time::Duration};

use nacre_codec::{Hash, HashContext, h};
use nacre_order::{
    HeaderEnvelope, TrialProof,
    node::{
        BlockInput, BranchSnapshot, LandingDecision, LandingPin, ReadPin, Select, Staging,
        TransactionOutcome, TrialCheck,
    },
};

use crate::{
    status::Objects,
    training::{Allowance, commit::payload_workspace},
};

use super::{
    super::{
        admit::Admission,
        capacity::{EditCapacity, payload_error, payload_size},
        codec::Value,
        measured,
        objects::Reference,
        relay,
    },
    Code, Node, enrollment, name, private, read_code, snapshot,
};

struct Candidate {
    input: BlockInput,
    parent: BranchSnapshot,
    key: Hash,
    registered: Vec<Hash>,
    paid_filing: bool,
    _memory: Option<private::EditMemory>,
}

pub(super) fn next_time(pin: &ReadPin<'_>) -> Result<u64, Code> {
    pin.next_training_block_time()
        .map_err(|error| read_code(&error))
}

/// One producer input for the child of the published head.
pub(in crate::local) enum Request<'a> {
    Landing(Landing),
    Registration {
        id: Hash,
        signed: &'a [u8],
    },
    Transactions {
        signed: &'a [&'a [u8]],
        kind: TransactionKind,
    },
}

pub(in crate::local) struct Landing {
    /// The principal whose released opening this is, empty for an opening
    /// a peer relayed (11 §2.2).
    pub principal: String,
    pub proof: TrialProof,
    pub signed: Vec<u8>,
    pub payloads: BTreeMap<Hash, Vec<u8>>,
    pub(in crate::local) memory: Option<private::EditMemory>,
}

#[derive(Clone, Copy)]
pub(in crate::local) enum TransactionKind {
    Filing,
    Upgrade(Hash),
    Exam,
    Payment,
}

impl TransactionKind {
    pub(in crate::local) fn included(self, outcome: &TransactionOutcome) -> bool {
        match self {
            Self::Filing | Self::Exam | Self::Payment => !outcome.included.is_empty(),
            Self::Upgrade(id) => outcome.included.contains(&id),
        }
    }
}

/// Try the queued filing, checked landings, reviewed upgrades, registrations,
/// exam posts and payments in order. Each producer prepares its own template.
pub(in crate::local) fn first<T>(
    node: &Node,
    mut prepare: impl FnMut(&Node, BranchSnapshot, Request<'_>) -> Result<Option<T>, Code>,
) -> Result<Option<T>, Code> {
    let pin = snapshot(node)?;
    let parent = pin.snapshot();
    let next = parent.head.height.checked_add(1).ok_or(Code::Expired)?;
    let pending = crate::local::human_tx::pending(&node.2, &pin);
    // Signed items relayed by peers (11 §2.2) join each class. Local items
    // keep no right beyond their fee: filings are tried by tip per byte and
    // queued transactions share one preview under the consensus order.
    let relayed = node.16.relayed(next);
    let local_claim = pending
        .as_ref()
        .ok()
        .and_then(|pending| pending.claim.clone());
    for claim in by_tip(&pin, local_claim.into_iter().chain(relayed.claims)) {
        if let Some(found) = prepare(
            node,
            parent,
            Request::Transactions {
                signed: &[claim.as_slice()],
                kind: TransactionKind::Filing,
            },
        )? {
            return Ok(Some(found));
        }
    }
    let openings = node.16.relayed_openings(&pin, next);
    for landing in super::local_landings(node, next)?
        .into_iter()
        .chain(openings)
    {
        if let Some(found) = prepare(node, parent, Request::Landing(landing))? {
            return Ok(Some(found));
        }
    }

    // Reviewed human tag 50 submissions, until each lands on the branch.
    for (id, wire) in node.18.queued()? {
        if !pin.history_matches(id).is_empty() {
            node.18.dequeue(id)?;
            continue;
        }
        let request = Request::Transactions {
            signed: &[wire.as_slice()],
            kind: TransactionKind::Upgrade(id),
        };
        if let Ok(Some(found)) = prepare(node, parent, request) {
            return Ok(Some(found));
        }
    }

    for (id, signed) in local_registrations(node, &pin, next)? {
        let request = Request::Registration {
            id,
            signed: &signed,
        };
        if let Some(found) = prepare(node, parent, request)? {
            return Ok(Some(found));
        }
    }
    for (id, signed) in crate::local::human_tx::safety::training::pending(&node.2, &pin)?
        .into_iter()
        .chain(relayed.registrations)
    {
        let request = Request::Registration {
            id,
            signed: &signed,
        };
        if let Ok(Some(found)) = prepare(node, parent, request) {
            return Ok(Some(found));
        }
    }
    let mut pending = pending?;
    crate::local::human_tx::openings::release(&node.0, &pin, &node.5, &mut pending)?;
    pending.exams.extend(relayed.exams);
    // Node-local upgrade policy: while exam posting is paused this node's
    // templates omit every 56 and 57, queued, scheduled or relayed.
    crate::local::exam_pause::retain(crate::local::exam_pause::paused(), &mut pending.exams);
    pending.payments.extend(relayed.payments);
    if !pending.exams.is_empty() {
        let signed: Vec<_> = pending.exams.iter().map(Vec::as_slice).collect();
        if let Some(found) = prepare(
            node,
            parent,
            Request::Transactions {
                signed: &signed,
                kind: TransactionKind::Exam,
            },
        )? {
            return Ok(Some(found));
        }
    }
    // Human submissions and session relays share one preview. Included
    // transactions pay their actual fees even when their actions revert.
    if pending.payments.is_empty() {
        return Ok(None);
    }
    let signed: Vec<_> = pending.payments.iter().map(Vec::as_slice).collect();
    prepare(
        node,
        parent,
        Request::Transactions {
            signed: &signed,
            kind: TransactionKind::Payment,
        },
    )
}

/// This node's queued training commitments open for registration at
/// `next` and not yet registered on `pin`, in enrollment order.
pub(in crate::local) fn local_registrations(
    node: &Node,
    pin: &ReadPin<'_>,
    next: u64,
) -> Result<Vec<(Hash, Vec<u8>)>, Code> {
    use crate::training::enroll::Delivery;
    let Some(root) = node.13.root.as_ref() else {
        return Ok(Vec::new());
    };
    let mut registrations = Vec::new();
    for row in node.13.enrollment.rows()? {
        if !matches!(
            row.progress.delivery,
            Delivery::Acknowledged | Delivery::Uncertain
        ) || !(row.terms.starts()..=row.terms.closes()).contains(&next)
        {
            continue;
        }
        if enrollment::retired(root, row.id)? || pin.registration(row.id, &mut 1).is_ok() {
            continue;
        }
        if enrollment::window_cancelled(pin, row.terms.starts(), row.terms.closes()) {
            continue;
        }
        // A crash between publishing the queue file and recording the
        // acknowledgment can leave a complete, already exposed submission.
        let wire = match pin.training_wire(row.terms.starts()) {
            Ok(wire) => wire,
            Err(nacre_order::node::Failure::NotFound | nacre_order::node::Failure::WrongBranch) => {
                continue;
            }
            Err(error) => return Err(read_code(&error)),
        };
        let maximum = u64::try_from(wire.commitment_bytes).unwrap_or(u64::MAX);
        let signed = match private::read(root, &name("queued", row.id, "nbe"), maximum) {
            Ok(signed) => signed,
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && row.progress.delivery == Delivery::Uncertain =>
            {
                continue;
            }
            Err(error) => return Err(super::storage(error)),
        };
        if h(HashContext::Commit, &signed) != row.id {
            return Err(Code::Unverified);
        }
        registrations.push((row.id, signed));
    }
    Ok(registrations)
}

/// The payout a preview of the next block names. A node without one
/// previews with the zero account: no relay check reads the payout.
pub(in crate::local) fn preview_payout(node: &Node) -> Hash {
    node.13.payout.unwrap_or([0; 32])
}

/// Filings in decreasing tip per byte, the earlier first among equals.
fn by_tip(pin: &ReadPin<'_>, claims: impl Iterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
    let mut ranked: Vec<_> = claims
        .map(|raw| {
            let tip = crate::local::human_tx::tx_facts(&raw, pin).map_or(0, |facts| facts.tip);
            (tip, raw)
        })
        .collect();
    ranked.sort_by(|(a, x), (b, y)| {
        b.saturating_mul(x.len() as u128)
            .cmp(&a.saturating_mul(y.len() as u128))
    });
    ranked.into_iter().map(|(_, raw)| raw).collect()
}

/// This node's released openings that land at `next`, each rechecked
/// against its recorded decision. A relayed opening of a peer takes its
/// turn after them: openings carry no fee.
pub(in crate::local) fn local_landings(node: &Node, next: u64) -> Result<Vec<Landing>, Code> {
    Landing::local(node, next, false)
}

impl Landing {
    /// The delivery route of a released opening, using its complete signed
    /// length and the proof dimensions frozen at the checked trial anchor.
    pub(in crate::local) fn requires_direct_access(
        node: &Node,
        pin: &ReadPin<'_>,
        start: u64,
        signed: u64,
        payload: u64,
    ) -> Result<bool, Code> {
        let anchor = start.checked_sub(1).ok_or(Code::Unavailable)?;
        let anchor = node
            .0
            .read_on(pin.snapshot(), Select::Height(anchor))
            .map_err(|_| Code::Unavailable)?;
        let segments = anchor
            .parameters()
            .value(6, "Segments")
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(Code::Unavailable)?;
        Ok(relay::opening_bytes(signed, segments, payload).is_err())
    }

    pub(in crate::local) fn local(
        node: &Node,
        next: u64,
        pending_relay: bool,
    ) -> Result<Vec<Self>, Code> {
        let Some(root) = node.13.root.as_ref() else {
            return Ok(Vec::new());
        };
        let pin = snapshot(node)?;
        let authority = nacre_ledger::AuthorityPolicy::from_table(pin.parameters())
            .map_err(|_| Code::Unavailable)?;
        let candidates = node
            .5
            .landing_disclosures(next)
            .map(|(principal, decision)| {
                let review = decision.review;
                let signed = enrollment::read_signed(
                    root,
                    "released",
                    review.opening,
                    review.signed_length,
                    authority.reveal_bytes as u128,
                    HashContext::Reveal,
                )?;
                let core = super::reveal_core(&pin, &signed)?;
                if (core.commit, core.payload, core.length)
                    != (review.commit, review.payload, review.length)
                {
                    return Err(Code::Unverified);
                }
                let proof = enrollment::proof(root, review.opening)?;
                if pending_relay
                    && relay::opening_bytes(
                        review.signed_length,
                        proof.delay.ends().len() as u64,
                        core.length,
                    )
                    .is_err()
                {
                    return Ok(None);
                }
                if pin.ancestor(proof.draw_height).ok().map(|at| at.block_id) != Some(review.input)
                {
                    return Ok(None);
                }
                let capacity = EditCapacity::read(&pin, core.context.start)?;
                payload_size(core.length, &capacity.landing, 0, 0)?;
                let workspace = landing_workspace(core.length, &capacity.landing)?;
                let configured = private::duty_memory_limit(&node.2)?;
                let reservation = private::reserve_edit_memory(workspace, configured)
                    .map_err(private::edit_io_code)?;
                let payload =
                    node.5
                        .review_edit(principal, review.commit, core.length, |_, material| {
                            let raw =
                                enrollment::protected_payload(material, core.length, core.payload)?;
                            copy_payload(raw)
                        })?;
                let memory = nacre_host::available_memory().map_err(|_| Code::Unavailable)? / 8;
                let rechecked = decision.recheck_landing(
                    &node.0,
                    &proof,
                    signed.as_slice().into(),
                    payload.as_slice().into(),
                    &mut Allowance {
                        work: memory,
                        scratch: memory,
                    },
                );
                rechecked.map_err(super::reveal_operation::code)?;
                let payloads = BTreeMap::from([(review.payload, payload)]);
                Ok(Some(Landing {
                    principal: principal.to_owned(),
                    proof,
                    signed,
                    payloads,
                    memory: Some(reservation),
                }))
            });
        ready_landings(candidates)
    }
}

fn ready_landings<T>(
    candidates: impl Iterator<Item = Result<Option<T>, Code>>,
) -> Result<Vec<T>, Code> {
    let mut landings = Vec::new();
    for candidate in candidates {
        match candidate {
            Ok(Some(landing)) => landings.push(landing),
            Ok(None)
            | Err(
                Code::WrongBranch
                | Code::Expired
                | Code::Unverified
                | Code::PermissionDenied
                | Code::MissingData
                | Code::TooLarge
                | Code::LimitExceeded,
            ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(landings)
}

#[cfg(test)]
#[test]
fn a_landing_that_exhausts_memory_preserves_ready_landings() {
    let ready = ready_landings([Ok(Some(1)), Err(Code::LimitExceeded), Ok(Some(3))].into_iter());
    assert_eq!(ready, Ok(vec![1, 3]));
}

fn landing_workspace(length: u64, limits: &nacre_edit::Limits) -> Result<u64, Code> {
    payload_workspace(length, limits)
        .map_err(payload_error)?
        .checked_add(length)
        .ok_or(Code::LimitExceeded)
}

fn copy_payload(raw: &[u8]) -> Result<Vec<u8>, Code> {
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(raw.len())
        .map_err(|_| Code::LimitExceeded)?;
    payload.extend_from_slice(raw);
    Ok(payload)
}

/// The landing decisions one producer pass reached, by principal.
pub(in crate::local) type Decided = Vec<(String, LandingDecision)>;

fn repair_only(pin: &ReadPin<'_>, commit: Hash) -> Result<bool, Code> {
    if pin.ledger().ledger().safety_terms().is_none() {
        return Ok(false);
    }
    let status = pin
        .registration(commit, &mut 1)
        .map_err(|error| read_code(&error))?;
    let (_, signed) = pin
        .signed_training_registration(status.registration.start, commit)
        .map_err(|error| read_code(&error))?;
    Ok(signed.repair_only().unwrap_or_default())
}

/// Keep each decision as that principal's private measurement of its signed
/// edit (spec 05 Private measurements). A record that has gone stale on this
/// branch, or a store that is stopping, keeps no measurement.
pub(in crate::local) fn record_decisions(node: &mut Node, decided: Decided) -> Result<(), Code> {
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    for (principal, decision) in decided {
        // A relayed opening belongs to no local principal.
        if principal.is_empty() {
            continue;
        }
        let repair = node
            .0
            .read_on(pin.snapshot(), Select::At(decision.parent))
            .map_err(|error| read_code(&error))
            .and_then(|parent| repair_only(&parent, decision.commitment));
        let repair = match repair {
            Ok(repair) => repair,
            Err(Code::WrongBranch | Code::StaleReference | Code::NotFound | Code::MissingData) => {
                continue;
            }
            Err(code) => return Err(code),
        };
        let measured = crate::local::measured::measured(&decision, repair);
        match node
            .5
            .record_measurement(&principal, &pin, decision.commitment, measured)
        {
            Ok(()) | Err(Code::Busy | Code::StaleReference | Code::NotFound) => {}
            Err(code) => return Err(code),
        }
    }
    Ok(())
}

/// The foreground producer's next input on the published head. Released
/// landings are scored on an owned pin with the admission lock released
/// (spec 03 Backends and node scoring), as the `mining run` feed scores them
/// (spec 13 §2). Every other input is prepared under the lock, as before.
enum Captured {
    Ready(Option<Box<Candidate>>),
    Score(Box<Landings>),
}

/// The released landings in the producer's order, and the first other
/// ready candidate on the same parent, used if none of them lands.
struct Landings {
    pin: LandingPin<Objects>,
    payout: Hash,
    time: u64,
    landings: Vec<Landing>,
    ordinary: Result<Option<Candidate>, Code>,
}

impl Landings {
    /// Score the landings in order with no lock held. Each landing decision
    /// goes to `decided` as soon as its comparison is decided.
    fn score(
        mut self,
        decided: &mut Decided,
        stopping: &dyn Fn() -> bool,
    ) -> Result<Option<Candidate>, Code> {
        for landing in self.landings {
            if stopping() {
                return Ok(None);
            }
            let principal = landing.principal;
            let prepared = self
                .pin
                .prepare_block_explained(
                    self.payout,
                    self.time,
                    &landing.proof,
                    &[&landing.signed],
                    &landing.payloads,
                    &mut |decision| decided.push((principal.clone(), decision)),
                )
                .map_err(|error| read_code(&error))?;
            if let Some((input, parent, key)) = prepared {
                return Ok(Some(Candidate {
                    input,
                    parent,
                    key,
                    registered: Vec::new(),
                    paid_filing: false,
                    _memory: landing.memory,
                }));
            }
        }
        self.ordinary
    }
}

fn capture(node: &Node, payout: Option<Hash>) -> Result<Captured, Code> {
    let Some(payout) = payout.or(node.13.payout) else {
        return Ok(Captured::Ready(None));
    };
    node.6.check_open()?;
    if node.check_writable().is_err() {
        return Ok(Captured::Ready(None));
    }
    let pin = snapshot(node)?;
    let (head, time) = (pin.snapshot(), next_time(&pin)?);
    let code = |error: nacre_order::node::Failure| read_code(&error);
    if pin.next_exam_transition() {
        let (input, parent, key) = node
            .0
            .prepare_empty_block(head, payout, time)
            .map_err(code)?;
        return Ok(Captured::Ready(Some(Box::new(Candidate {
            input,
            parent,
            key,
            registered: Vec::new(),
            paid_filing: false,
            _memory: None,
        }))));
    }
    let mut landings = Vec::new();
    let ordinary = first(node, |node, parent, request| match request {
        Request::Landing(landing) => {
            landings.push(landing);
            Ok(None)
        }
        Request::Registration { id, signed } => {
            let (input, parent, key, registered) = node
                .0
                .prepare_registration_block_with_budget(
                    parent,
                    payout,
                    time,
                    [signed],
                    1,
                    signed.len(),
                )
                .map_err(code)?;
            Ok(registered.contains(&id).then_some(Candidate {
                input,
                parent,
                key,
                registered,
                paid_filing: false,
                _memory: None,
            }))
        }
        Request::Transactions { signed, kind } => {
            let template = node
                .0
                .prepare_transaction_block(parent, payout, time, [], signed.iter().copied())
                .map_err(code)?;
            Ok(kind.included(&template.transactions).then_some(Candidate {
                input: template.input,
                parent: template.parent,
                key: template.work_key,
                registered: template.registered,
                paid_filing: matches!(kind, TransactionKind::Filing),
                _memory: None,
            }))
        }
    });
    if landings.is_empty() {
        return ordinary.map(|ready| Captured::Ready(ready.map(Box::new)));
    }
    let pin = node.0.pin_landing(head).map_err(code)?;
    Ok(Captured::Score(Box::new(Landings {
        pin,
        payout,
        time,
        landings,
        ordinary,
    })))
}

/// The next candidate: the cached paid filing while its parent is the head,
/// else a fresh capture. Landings score with the lock released, and their
/// decisions are recorded under the lock that rechecks the head, before the
/// result is used or dropped (spec 13 §2).
fn next_candidate(
    owner: &Admission<Node>,
    cached: Option<Candidate>,
    stopping: &dyn Fn() -> bool,
) -> Result<Option<Candidate>, Code> {
    next_candidate_for(owner, cached, None, stopping)
}

fn next_candidate_for(
    owner: &Admission<Node>,
    cached: Option<Candidate>,
    payout: Option<Hash>,
    stopping: &dyn Fn() -> bool,
) -> Result<Option<Candidate>, Code> {
    let captured = owner.update(|_, node| {
        if let Some(work) = cached
            && snapshot(node)?.snapshot() == work.parent
        {
            return Ok(Captured::Ready(Some(Box::new(work))));
        }
        capture(node, payout)
    })??;
    let landings = match captured {
        Captured::Ready(work) => return Ok(work.map(|work| *work)),
        Captured::Score(landings) => landings,
    };
    let parent = landings.pin.parent();
    let mut decided = Decided::new();
    let result = landings.score(&mut decided, stopping);
    let current = owner.update(|_, node| {
        record_decisions(node, decided)?;
        Ok::<_, Code>(snapshot(node)?.snapshot() == parent)
    })??;
    if !current || stopping() {
        return Ok(None);
    }
    result
}

/// One `work/check-trial` job: this principal's signed opening and trial proof
/// with an owned pin of the checked head. It is taken under the admission lock,
/// and [`PinnedTrial::score`] runs with the node released, as the miner scores
/// its landings. The opening and trial proof are the owner-provisioned files
/// `work/reveal` reads, or the released copy. The payload is the principal's
/// own record. Nothing is disclosed, signed or spent and no block is built.
pub(in crate::local) struct PinnedTrial {
    pin: LandingPin<Objects>,
    proof: TrialProof,
    signed: Vec<u8>,
    payloads: BTreeMap<Hash, Vec<u8>>,
    commit: Hash,
    landing: u64,
    _memory: private::EditMemory,
}

/// The validated target of a `work/check-trial` job: the
/// principal's signed opening on `parent`, decoded under its trial's frozen
/// version, the commitment it opens, the trial's landing height and that
/// version. The job's timing is associated with it at enqueue time.
pub(in crate::local) struct TrialTarget {
    pub(in crate::local) signed: Vec<u8>,
    pub(in crate::local) commit: Hash,
    pub(in crate::local) payload: Hash,
    pub(in crate::local) landing: u64,
    pub(in crate::local) version: nacre_rules::trials::TrainingVersion,
    length: u64,
    start: u64,
}

pub(in crate::local) fn trial_target(
    node: &Node,
    parent: BranchSnapshot,
    opening: Reference,
) -> Result<TrialTarget, Code> {
    let root = node.13.root()?;
    // An active trial's v7 opening decodes under its frozen rules.
    let head = node
        .0
        .read_on(parent, nacre_order::node::Select::Head)
        .map_err(|error| read_code(&error))?;
    let maximum = nacre_ledger::AuthorityPolicy::from_table(head.parameters())
        .map_err(|_| Code::Unavailable)?
        .reveal_bytes as u128;
    let read = |prefix| {
        enrollment::read_signed(
            root,
            prefix,
            opening.id(),
            opening.bytes(),
            maximum,
            HashContext::Reveal,
        )
    };
    let signed = match read("opening") {
        Err(Code::MissingData) => read("released")?,
        result => result?,
    };
    let version = super::trial_version(&head, &signed)?;
    let core = super::reveal_core(&head, &signed)?;
    let landing = head
        .trial(core.context.start)
        .map_err(|error| read_code(&error))?
        .heights
        .b;
    Ok(TrialTarget {
        signed,
        commit: core.commit,
        payload: core.payload,
        landing,
        version,
        length: core.length,
        start: core.context.start,
    })
}

pub(in crate::local) fn pin_trial(
    node: &Node,
    principal: &str,
    parent: BranchSnapshot,
    opening: Reference,
) -> Result<PinnedTrial, Code> {
    let TrialTarget {
        signed,
        commit,
        payload: payload_id,
        landing,
        length,
        start,
        ..
    } = trial_target(node, parent, opening)?;
    let root = node.13.root()?;
    let head = node
        .0
        .read_on(parent, Select::Head)
        .map_err(|error| read_code(&error))?;
    let capacity = EditCapacity::read(&head, start)?;
    payload_size(length, &capacity.landing, 0, 0)?;
    let configured = private::duty_memory_limit(&node.2)?;
    let memory =
        private::reserve_edit_memory(landing_workspace(length, &capacity.landing)?, configured)
            .map_err(private::edit_io_code)?;
    let payload = node
        .5
        .review_edit(principal, commit, length, |_, material| {
            copy_payload(enrollment::protected_payload(material, length, payload_id)?)
        })?;
    let proof = enrollment::proof(root, opening.id())?;
    let pin = node
        .0
        .pin_landing(parent)
        .map_err(|error| read_code(&error))?;
    Ok(PinnedTrial {
        pin,
        proof,
        signed,
        payloads: BTreeMap::from([(payload_id, payload)]),
        commit,
        landing,
        _memory: memory,
    })
}

impl PinnedTrial {
    /// The commitment the checked opening reveals.
    pub(in crate::local) fn commit(&self) -> Hash {
        self.commit
    }

    /// The trial's sole landing height.
    pub(in crate::local) fn landing(&self) -> u64 {
        self.landing
    }

    /// Score on `backend` instead of the node's backend (spec 13 §2,
    /// work/check-trial).
    pub(in crate::local) fn use_backend(&mut self, backend: &str) {
        self.pin.use_scoring_backend(backend);
    }

    /// The producer's paired test with guards against the trial's current
    /// draw on the pinned head. It reads only the pin, and counts its rows
    /// in `progress` as they complete.
    pub(in crate::local) fn score(
        mut self,
        progress: Option<&nacre_order::node::RowProgress>,
    ) -> Result<TrialCheck, Code> {
        #[cfg(test)]
        trial_hold::scoring();
        self.pin
            .check_trial_observed(&self.proof, &self.signed, &self.payloads, progress)
            .map_err(|error| read_code(&error))
    }
}

/// The `check.*` rows of one finished check, reported against the node's
/// current head: `check.exact` is 1 only on the landing parent and only
/// while that parent is still the head.
pub(in crate::local) fn trial_rows(node: &Node, checked: TrialCheck) -> Result<Vec<Value>, Code> {
    let head = snapshot(node)?.snapshot();
    let checked = checked.against(head);
    let decision = &checked.decision;
    let at = decision.parent;
    let mut rows = measured::summary("check", decision);
    rows.extend([
        (
            at,
            "check.exact".into(),
            i128::from(checked.exact),
            "boolean",
        ),
        (at, "check.landing".into(), checked.landing.into(), "height"),
    ]);
    let parent = node
        .0
        .read_on(checked.parent, Select::At(at))
        .map_err(|error| read_code(&error))?;
    rows.extend(measured::metrics(
        "check",
        decision,
        repair_only(&parent, decision.commitment)?,
    ));
    Ok(rows.into_iter().map(measured::metric_value).collect())
}

/// The training producer of a node with a training payout. It makes no
/// block while a host miner the page started holds the turn, and starts
/// again from a fresh candidate once that miner has stopped.
pub(super) fn start(admission: &Arc<Admission<Node>>) -> tokio::task::JoinHandle<()> {
    let admission = Arc::clone(admission);
    tokio::spawn(async move {
        let Ok((Some(_), mut shutdown, turn)) =
            admission.update(|_, node| (node.13.payout, node.6.subscribe(), node.13.turn()))
        else {
            return;
        };
        let mut next_nonce = 0u128;
        let mut previous = None;
        let mut filing = None::<Candidate>;
        let mut timer = tokio::time::interval(Duration::from_millis(250));
        loop {
            // A stop accepted before this task first ran is the current
            // value already, so it ends the loop too.
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|requested| *requested) => break,
                _ = timer.tick() => {}
            }
            let owner = Arc::clone(&admission);
            let stop = shutdown.clone();
            let turn = Arc::clone(&turn);
            // The paid filing's one-row check is already reflected in this
            // template. Reuse it for nonce search while its parent stays current.
            let cached = filing.take();
            let step = tokio::task::spawn_blocking(
                move || -> Result<(Option<Hash>, u128, Option<Candidate>), Code> {
                    // A host miner mines this node's work meanwhile.
                    let Some(_step) = turn.step() else {
                        return Ok((None, 0, None));
                    };
                    let stopping = || *stop.borrow();
                    let Some(mut work) = next_candidate(&owner, cached, &stopping)? else {
                        return Ok((None, 0, None));
                    };
                    match try_nonce(
                        &work.input.header,
                        &work.key,
                        (previous, next_nonce),
                        || !*stop.borrow(),
                    )? {
                        Attempt::Hit(wire) => {
                            work.input.header = wire;
                            publish(&owner, work.input, work.parent, &work.registered, &stopping)?;
                            Ok((None, 0, None))
                        }
                        Attempt::Miss { template, next } => {
                            Ok((Some(template), next, work.paid_filing.then_some(work)))
                        }
                    }
                },
            )
            .await;
            if let Ok(Ok((template, nonce, cached))) = step {
                previous = template;
                next_nonce = nonce;
                filing = cached;
            }
        }
    })
}

/// One pass of the foreground producer paying `payout`: prepare the next
/// candidate from local and relayed items, mine it and publish it. Returns
/// the published block, or None when nothing was ready.
#[cfg(all(test, unix))]
pub(in crate::local) fn produce_once(
    owner: &Admission<Node>,
    payout: Hash,
) -> Result<Option<Hash>, Code> {
    let Some(mut work) = next_candidate_for(owner, None, Some(payout), &|| false)? else {
        return Ok(None);
    };
    let mut state = (None, 0);
    let wire = loop {
        match try_nonce(&work.input.header, &work.key, state, || true)? {
            Attempt::Hit(wire) => break wire,
            Attempt::Miss { template, next } => state = (Some(template), next),
        }
    };
    let id = h(HashContext::BlockHeader, &wire);
    work.input.header = wire;
    publish(owner, work.input, work.parent, &work.registered, &|| false)?;
    Ok(Some(id))
}

/// One block of the foreground producer, made and published on the calling
/// thread as its worker makes them: the next filing or landing, else the
/// given transactions, else an empty block. A test whose fixture state is
/// held per thread stages every height on its own thread with it.
#[cfg(all(test, unix))]
pub(in crate::local) fn produce_here(
    owner: &Admission<Node>,
    transactions: &[Vec<u8>],
) -> Result<(), Code> {
    produce_fixture_block(owner, transactions, transactions.is_empty())
}

#[cfg(all(test, unix))]
pub(in crate::local) fn produce_empty_here(owner: &Admission<Node>) -> Result<(), Code> {
    produce_fixture_block(owner, &[], false)
}

#[cfg(all(test, unix))]
fn produce_fixture_block(
    owner: &Admission<Node>,
    transactions: &[Vec<u8>],
    include_training: bool,
) -> Result<(), Code> {
    let stopping = || false;
    let work = if include_training {
        next_candidate(owner, None, &stopping)?
    } else {
        None
    };
    let mut work = match work {
        Some(work) => work,
        None => owner.update(|_, node| {
            let payout = node.13.payout.ok_or(Code::Unavailable)?;
            let pin = snapshot(node)?;
            let (head, time) = (pin.snapshot(), next_time(&pin)?);
            let code = |error: nacre_order::node::Failure| read_code(&error);
            let template = node
                .0
                .prepare_transaction_block(
                    head,
                    payout,
                    time,
                    [],
                    transactions.iter().map(Vec::as_slice),
                )
                .map_err(code)?;
            if !template.transactions.omitted.is_empty() {
                return Err(Code::Unverified);
            }
            Ok::<_, Code>(Candidate {
                input: template.input,
                parent: template.parent,
                key: template.work_key,
                registered: template.registered,
                paid_filing: false,
                _memory: None,
            })
        })??,
    };
    let mut state = (None, 0);
    loop {
        match try_nonce(&work.input.header, &work.key, state, || true)? {
            Attempt::Hit(wire) => {
                work.input.header = wire;
                return publish(owner, work.input, work.parent, &work.registered, &stopping);
            }
            Attempt::Miss { template, next } => state = (Some(template), next),
        }
    }
}

/// One nonce of the foreground producer on a checked candidate.
#[derive(Debug, PartialEq)]
enum Attempt {
    /// The candidate's bytes with the solving nonce.
    Hit(Vec<u8>),
    /// The candidate's template ID and the nonce to try next.
    Miss { template: Hash, next: u128 },
}

/// Hash one nonce of the zero-nonce candidate `header` under its checked
/// version: the next nonce of the same template after `previous`, else 0.
/// The template ID is the hash of the candidate's original bytes, and only
/// the trailing nonce field changes for hashing and publication (spec 10
/// §4, spec 16 Blocks and signatures).
fn try_nonce(
    header: &[u8],
    key: &Hash,
    (previous, next): (Option<Hash>, u128),
    keep_running: impl FnMut() -> bool,
) -> Result<Attempt, Code> {
    let envelope = HeaderEnvelope::decode_framed(header).map_err(|_| Code::Unverified)?;
    if envelope.fields().nonce != 0 {
        return Err(Code::Unverified);
    }
    let template = h(HashContext::BlockHeader, header);
    let nonce = if previous == Some(template) { next } else { 0 };
    let mut wire = header.to_vec();
    let at = wire.len() - size_of::<u128>();
    wire[at..].copy_from_slice(&nonce.to_le_bytes());
    let digest =
        nacre_rules::work_hash_while(key, &wire, keep_running).map_err(|_| Code::Unavailable)?;
    if nacre_rules::check_work_digest(digest, envelope.fields().work).is_ok() {
        return Ok(Attempt::Hit(wire));
    }
    Ok(Attempt::Miss {
        template,
        next: nonce.checked_add(1).ok_or(Code::LimitExceeded)?,
    })
}

/// Stage a found block as the head. A private check that must score runs
/// between two locked passes with the lock released, as the `mining run` host
/// stages its block (spec 03 Backends and node scoring). Each pass requires
/// `parent` to be the head and repeats every check of staging. A stop requested
/// while the check scores skips the second pass.
pub(in crate::local) fn publish(
    owner: &Admission<Node>,
    input: BlockInput,
    parent: BranchSnapshot,
    registered: &[Hash],
    stopping: &dyn Fn() -> bool,
) -> Result<(), Code> {
    let mut input = Some(input);
    let mut checked = None;
    loop {
        let mut deferred = None;
        owner.update_publishing(|auth, journal, node| {
            node.6.check_open()?;
            if snapshot(node)?.snapshot() != parent {
                return Err(Code::StaleReference);
            }
            // An admitted dispute relay is adjudicated before a found block
            // can move the checkpoint. The producer prepares again (spec 06
            // Finality and recovery).
            if node.21.holds_checkpoint() {
                return Err(Code::Busy);
            }
            let staging = match checked.take() {
                Some(rows) => node.0.stage_checked(rows),
                None => node.0.stage_or_check(input.take().ok_or(Code::Internal)?),
            }
            .map_err(|error| read_code(&error))?;
            let id = match staging {
                Staging::Staged(id) => id,
                Staging::Check(check) => {
                    // Nothing is retained yet: nothing is observed for a
                    // block that is not staged.
                    deferred = Some(check);
                    return Ok(());
                }
            };
            let result = staged(node, id, registered);
            node.refresh_domain(auth, journal)?;
            result
        })??;
        let Some(check) = deferred else {
            return Ok(());
        };
        if stopping() {
            return Ok(());
        }
        checked = Some(check.run());
    }
}

fn staged(node: &mut Node, id: Hash, registered: &[Hash]) -> Result<(), Code> {
    node.0.follow([]).map_err(|error| read_code(&error))?;
    let at = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?
        .at();
    if at.block_id != id {
        return Err(Code::StaleReference);
    }
    enrollment::observe(node, registered, at)?;
    crate::local::exam_post::reconcile(&node.0, &mut node.5)
}

/// A test holds a `work/check-trial` job as it starts scoring, to show what
/// the node serves meanwhile.
#[cfg(test)]
pub(in crate::local) mod trial_hold {
    use std::sync::{Mutex, mpsc};

    static HOLD: Mutex<Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>> = Mutex::new(None);

    /// Held by each test that scores a check-trial job, so the one hold is
    /// taken by that test's job.
    pub(in crate::local) static TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Hold the next check-trial job: `started` receives once it scores,
    /// and it continues once `resume` sends.
    pub(in crate::local) fn next() -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (started, scoring) = mpsc::channel();
        let (resume, resumed) = mpsc::channel();
        *HOLD.lock().unwrap() = Some((started, resumed));
        (scoring, resume)
    }

    pub(super) fn scoring() {
        let hold = HOLD.lock().unwrap().take();
        if let Some((started, resume)) = hold {
            let _ = started.send(());
            let _ = resume.recv();
        }
    }
}

#[cfg(all(test, unix))]
mod founding {
    use std::{fs, os::unix::fs::DirBuilderExt, sync::Arc};

    use nacre_codec::{Hash, HashContext, Network, h};
    use nacre_model::Profile;
    use nacre_order::{
        BlockVersion, HeaderEnvelope,
        node::{BlockInput, Check, Coordinator, Select},
    };

    use super::{Attempt, Code, next_time, try_nonce};
    use crate::local::{
        fixture_daemon::fixture::copy_tokenizer, founding_home, roots::Root, roots::tests::TestTree,
    };

    /// The foreground producer's nonce step on a founding home: the
    /// checked candidate is BlockHeader 8, its template ID hashes those
    /// bytes, each nonce changes only the trailing field, and the solved
    /// header stages as the next head. A candidate that already carries a
    /// nonce is refused.
    #[test]
    fn founding_candidate_is_hashed_and_published_at_version_8() {
        let tree = TestTree::new();
        let data = tree.0.join("data");
        fs::DirBuilder::new().mode(0o700).create(&data).unwrap();
        let network = Network::from_id(u32::from_le_bytes(*b"NT1\0")).unwrap();
        founding_home::write_founding_definition(&data, network, Profile::NacreTiny, |path| {
            fs::create_dir(path).unwrap();
        });
        // The export's typed input, which provisioning leaves out.
        fs::remove_file(data.join(founding_home::DOCUMENTS).join("parameters.nbe")).unwrap();
        copy_tokenizer(&data);
        let root = Root::approve_data(data.to_str().unwrap()).unwrap();
        let (bundle, table, objects, _) = crate::status::local_definition(&root).unwrap();
        let tokenizer = Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap());
        let mut node = Coordinator::open(
            &data,
            &bundle,
            &table,
            tokenizer,
            objects,
            vec![],
            Check::All,
        )
        .unwrap();
        let payout: Hash = [0x73; 32];

        let (parent, time) = {
            let head = node.read(Select::Head).unwrap();
            assert!(head.parameters().is_founding());
            (head.snapshot(), next_time(&head).unwrap())
        };
        let (input, _, key) = node.prepare_empty_block(parent, payout, time).unwrap();
        let candidate = HeaderEnvelope::decode_framed(&input.header).unwrap();
        assert_eq!(candidate.version(), BlockVersion::Founding);
        let template = h(HashContext::BlockHeader, &input.header);
        assert_eq!(template, candidate.id());

        let fixed = input.header.len() - 16;
        let mut state = (None, 0);
        let solved = loop {
            match try_nonce(&input.header, &key, state, || true).unwrap() {
                Attempt::Hit(wire) => break wire,
                Attempt::Miss { template: id, next } => {
                    assert_eq!(id, template);
                    assert_eq!(next, state.1 + 1);
                    state = (Some(id), next);
                }
            }
        };
        assert_eq!(solved[..fixed], input.header[..fixed]);
        let envelope = HeaderEnvelope::decode_framed(&solved).unwrap();
        assert_eq!(envelope.version(), BlockVersion::Founding);
        assert_eq!(envelope.fields().nonce, state.1);
        envelope.verify_work(&key).unwrap();
        // A different template starts again at nonce 0.
        let other = (Some([0x55; 32]), state.1);
        match try_nonce(&input.header, &key, other, || true).unwrap() {
            Attempt::Hit(wire) => assert_eq!(wire[fixed..], 0u128.to_le_bytes()),
            Attempt::Miss { next, .. } => assert_eq!(next, 1),
        }
        let mut carried = input.header.clone();
        carried[fixed..].copy_from_slice(&1u128.to_le_bytes());
        assert_eq!(
            try_nonce(&carried, &key, (None, 0), || true),
            Err(Code::Unverified)
        );

        let id = node
            .stage(BlockInput {
                header: solved,
                ..input
            })
            .unwrap();
        node.follow([]).unwrap();
        let head = node.read(Select::Head).unwrap();
        assert_eq!(head.at().height, 1);
        assert_eq!(head.at().block_id, id);
        assert_eq!(id, envelope.id());
    }
}
