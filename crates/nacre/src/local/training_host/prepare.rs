//! `work/commit-prepare`, spec 13 §2's "for work/commit prepare the v6
//! record with a fresh secret salt" on a running node.
//!
//! The node prepares the commitment for the start at the next height on
//! its head: the principal's own verified build payload, its declaration
//! and the trial's terms, a fresh salt and its hiding binding, the fee and
//! the stamp. Salt and payload are stored together in the protected
//! training directory before the public core leaves the node. The core is
//! handed to the contributor's isolated signer, which never needs the
//! archive. `work/commit` with `prepared` and the signer's `authority`
//! then files exactly that core.
//!
//! With `sign` the node signs the core itself with the author's installed
//! automation session (permission 48, and 47 for a version 8 pledge) and
//! returns the signed commitment's reference and authority, so no outside
//! signer is needed. Without such a session it refuses before preparing.
//!
//! Unattended signing reserves the author and exact intent durably before
//! calling the signer. Each signed result is retained by its prepared ID.
//! The manual path keeps one replaceable preparation per principal.
//!
//! The record, its public core and its protected salt and
//! payload are one file published in one durable rename, so an interrupted
//! replacement leaves either the old record or the new one, never a mix.
//! Its review is read first and alone; the core and opening are read only
//! for a filing that still needs them, and the opening is checked against
//! the core before anything is reserved or copied.

use std::{
    io::{Read, Seek, SeekFrom},
    sync::Arc,
};

use nacre_codec::{Hash, HashContext, h};
use nacre_crypto::{Net, Secret};
use nacre_order::{
    Trial, TrialHeights,
    node::{At, ReadPin, Select},
};
use serde::{Deserialize, Serialize};

use crate::training::commit;

use super::{
    super::{
        admit::Check,
        capacity::{EditCapacity, payload_error, payload_size},
        codec::Value,
        daemon::{Node, object},
        head::Intent,
        objects::Reference,
        registry::Start,
    },
    Code, FilingTerms, Grant, dedicated_cli, name, principal, private, read_code, teacher,
};

pub(in crate::local) const OPERATION: &str = "work/commit-prepare";
/// The prepared record: its review, the core and the protected salt and
/// payload, in one file.
const RECORD: &str = "prepared-record";
/// The record's leading magic, then the review's u32 length.
const MAGIC: [u8; 8] = *b"NACPRP01";
const HEADER: u64 = 12;
/// The bound of the record's review.
const REVIEW_BYTES: u64 = 4096;
/// The `bytes<N>` bound of `CommitPrepared.core`: the default record limit.
pub(in crate::local) const CORE_BYTES: usize = 9 << 20;

#[derive(Clone, Eq, PartialEq)]
pub(in crate::local) struct PrepareIntent {
    principal: String,
    net: Net,
    payload: Reference,
    filing: FilingTerms,
    sign: bool,
    recover: bool,
}

/// The principal's prepared record. The review fields are exactly those an
/// owner provisions as `commit-<id>.json` for the external signer path.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    pub(super) prepared: Hash,
    pub(super) core_bytes: u64,
    pub(super) review: super::enrollment::CommitReview,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature: Option<SavedSignature>,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SavedSignature {
    id: Hash,
    bytes: u64,
    stamp_bits: u32,
}

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SigningIntent {
    principal: String,
    grant: Hash,
    network: u32,
    fork: u32,
    height: u64,
    block: Hash,
    payload: Hash,
    length: u64,
    prepared: Hash,
    deadline: [u64; 7],
    terms: ReplyTerms,
    #[serde(default, skip_serializing_if = "FilingTerms::is_ordinary")]
    filing: FilingTerms,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gate: Option<teacher::gate::Binding>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pre_sign: bool,
}

impl SigningIntent {
    fn at(&self) -> At {
        At {
            network: self.network,
            fork: self.fork,
            height: self.height,
            block_id: self.block,
        }
    }

    fn trial(&self) -> Trial {
        let [r, j, a, c, s, f, b] = self.deadline;
        Trial {
            anchor: self.block,
            heights: TrialHeights {
                r,
                j,
                a,
                c,
                s,
                f,
                b,
            },
        }
    }

    fn binding(&self) -> Result<Hash, Code> {
        let mut binding = serde_json::to_vec(&(
            &self.principal,
            self.grant,
            self.terms.author,
            self.network,
            self.fork,
            self.block,
            self.deadline[2],
            self.payload,
            self.length,
        ))
        .map_err(|_| Code::Internal)?;
        if !self.filing.is_ordinary() {
            serde_json::to_writer(&mut binding, &self.filing).map_err(|_| Code::Internal)?;
        }
        Ok(blake3::derive_key(
            "nacre/local/preparation-intent/v1",
            &binding,
        ))
    }
}

/// Admit a preparation for the scoped principal's own training grant.
pub(in crate::local) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<Intent, Code> {
    let owner = principal(check)?;
    let grant = node.13.grant(owner, check.net)?;
    dedicated_cli(check, &grant)?;
    let payload = Reference::from_value(
        check.input.get("payload").ok_or(Code::InvalidArgument)?,
        "EditPayload",
    )?;
    let optional_hash = |field| {
        check
            .input
            .get(field)
            .map(|_| super::super::branch::hash(check.input, field))
            .transpose()
    };
    let filing = FilingTerms {
        repair_only: check
            .input
            .get("repair_only")
            .and_then(Value::as_bool)
            .unwrap_or_default(),
        expected: optional_hash("expected")?,
        bounty: optional_hash("bounty")?,
    };
    filing.validate()?;
    Ok(Intent::Prepare(Box::new(PrepareIntent {
        principal: owner.into(),
        net: check.net,
        payload,
        filing,
        sign: check
            .input
            .get("sign")
            .and_then(Value::as_bool)
            .unwrap_or_default(),
        recover: check
            .input
            .get("recover")
            .and_then(Value::as_bool)
            .unwrap_or_default(),
    })))
}

/// Check an explicit predicted parent before anything is stamped. A repair
/// must name one; it lands only at position zero, so the only parent it can
/// match is the checked model at the head now. A prediction that is already
/// stale cannot land and is refused.
fn check_prediction(
    repair_only: bool,
    expected: Option<Hash>,
    current: Hash,
) -> Result<Option<Hash>, Code> {
    match expected {
        None if repair_only => Err(Code::InvalidArgument),
        Some(model) if model != current => Err(Code::StaleReference),
        expected => Ok(expected),
    }
}

pub(in crate::local) fn run(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, control) = call.into_control::<Node>()?;
    let Intent::Prepare(plan) = intent else {
        return Err(Code::Internal);
    };
    let grant = node.13.grant(&plan.principal, plan.net)?;
    let dedicated = grant.teacher_build.is_some();
    if dedicated && !(plan.sign || plan.recover) || !dedicated && plan.recover {
        return Err(Code::PermissionDenied);
    }
    // The opening reserves the operator's reviewed per-opening
    // allowance, never the grant's whole lifetime allowance, and only while
    // the grant still has that much device time left.
    let opening_millis = grant.opening_millis.ok_or(Code::HumanActionRequired)?;
    if !dedicated && u128::from(opening_millis) > remaining_device(control.journal, &grant)? {
        return Err(Code::LimitExceeded);
    }
    let pin = if plan.recover {
        node.0.read_status()
    } else {
        node.0.read(Select::Head)
    }
    .map_err(|error| read_code(&error))?;
    let at = pin.at();
    if (at.network, at.fork) != (plan.net.network_id(), plan.net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    let mut retirement = None;
    if dedicated {
        node.13.enrollment.settle_unregistered(
            &pin,
            &mut node.5,
            control.journal,
            grant.account,
        )?;
        match resume_intent(node, &pin, &grant, control.journal, plan)? {
            PriorPreparation::Ready(resumed) => return Ok(resumed),
            PriorPreparation::Retire {
                id,
                grant,
                finalized,
            } => {
                if let Some(finalized) = finalized {
                    if node.5.contains(id) && !node.5.final_edit_settled(id) {
                        node.5.settle_checked(&pin, id, finalized)?;
                    }
                    let usage = control
                        .journal
                        .metered_mut()
                        .map_err(super::journal_error)?;
                    let grant = super::GrantId(grant);
                    let opening = crate::local::journal::EffectId(id);
                    if usage
                        .opening(grant, id, opening)
                        .map_err(super::journal_error)?
                        .is_some()
                    {
                        usage
                            .resolve(grant, id, opening)
                            .map_err(super::journal_error)?;
                    }
                }
                retirement = Some(id);
            }
            PriorPreparation::None if plan.recover => {
                return resume(node, &pin, &grant, plan)?.ok_or(Code::NotFound);
            }
            PriorPreparation::None => {}
        }
        crate::local::contributor::training_memory(&node.2)?;
        if active_intent(node.13.root()?, plan.net, grant.account)?.is_none()
            && let Some(resumed) = resume(node, &pin, &grant, plan)?
        {
            return Ok(resumed);
        }
    }
    let millis = remaining_device(control.journal, &grant)?
        .checked_sub(u128::from(opening_millis))
        .filter(|millis| *millis > 0)
        .and_then(|millis| u64::try_from(millis).ok())
        .ok_or(Code::LimitExceeded)?;
    let deadline = Some(
        std::time::Instant::now()
            .checked_add(std::time::Duration::from_millis(millis))
            .ok_or(Code::LimitExceeded)?,
    );
    let next = pin.next_registration().map_err(|_| Code::Unavailable)?;
    let capacity = EditCapacity::read(&pin, next.start.context.start)?;
    let reference = plan.payload;
    let protected_bytes = payload_size(reference.bytes(), &capacity.wire.edit, 0, 0)?;
    let memory = super::super::contributor::training_memory(&node.2)?;
    let workspace =
        commit::payload_workspace(reference.bytes(), &capacity.wire.edit).map_err(payload_error)?;
    let _memory = private::reserve_edit_memory(workspace, memory).map_err(private::edit_io_code)?;
    let pledged = next.wire.authority.safety;
    // The node's own signer, found before any work so a missing session
    // refuses at once.
    let early_signer = (plan.sign && !dedicated)
        .then(|| {
            crate::local::session::training::installed(
                node,
                &pin,
                plan.net,
                &grant.principal,
                grant.account,
                crate::local::session::training::commitment_permissions(pledged),
            )
        })
        .transpose()?;
    // A filing this node still holds for the author's turn
    // occupies it as the chain does, so it is never replaced.
    if pin.training_turn_occupied(&grant.account)
        || node
            .13
            .enrollment
            .turn_occupied(grant.account, next.start.heights.start)?
    {
        return Err(Code::Busy);
    }
    let (built, _) = teacher::applicable_build(node, &plan.principal, &grant, &pin, reference)?;
    let gate = if dedicated {
        if grant.expiry <= next.trial.heights.b {
            return Err(Code::Expired);
        }
        let gate = teacher::gate::verify(node, &plan.principal, &grant, built, &pin, reference)?;
        if gate.terms() != plan.filing {
            return Err(Code::PermissionDenied);
        }
        Some(gate)
    } else {
        if built.teacher_review.is_some() {
            return Err(Code::PermissionDenied);
        }
        None
    };
    let raw = node.7.with_build_receipt_for(
        &plan.principal,
        &node.0,
        &pin,
        reference,
        Some(built.job.id),
        |receipt, objects| {
            if receipt != built {
                return Err(Code::StaleReference);
            }
            let principal = receipt.principal;
            let built = receipt.at;
            let build = node
                .0
                .read_on(receipt.snapshot(), Select::At(built))
                .map_err(|error| read_code(&error))?;
            let scope = objects.scoped_job(principal, &build);
            let object = scope
                .resolve("EditPayload", reference)
                .map_err(|error| match error {
                    Code::NotFound => Code::MissingData,
                    error => error,
                })?;
            let mut raw = Vec::new();
            raw.try_reserve_exact(
                usize::try_from(reference.bytes()).map_err(|_| Code::LimitExceeded)?,
            )
            .map_err(|_| Code::LimitExceeded)?;
            object.copy_to(&mut raw)?;
            Ok(raw)
        },
    )?;
    if h(HashContext::EditPayload, &raw) != reference.id() {
        return Err(Code::Unverified);
    }
    let edit =
        nacre_edit::EditPayload::read_sized(raw.as_slice(), reference.bytes(), &capacity.wire.edit)
            .map_err(payload_error)?;
    let rebase = edit.rebase;
    if gate.is_some_and(|binding| binding.rebase() != rebase) {
        return Err(Code::StaleReference);
    }
    if plan.filing.repair_only
        && (rebase
            || edit.operations.iter().any(|op| {
                matches!(
                    op,
                    nacre_edit::Op::Allocate { .. }
                        | nacre_edit::Op::Widen { .. }
                        | nacre_edit::Op::AddLayer
                        | nacre_edit::Op::Grow { .. }
                )
            }))
    {
        return Err(Code::InvalidArgument);
    }
    drop(edit);
    let ledger = pin.ledger().ledger();
    let checked = commit::Checked {
        anchor: pin.release(),
        start: next.start,
        carrying_height: next.start.heights.start,
        rules: next.rules,
        pool: next.pool,
        parameters: next.parameters,
        edit: &next.wire.edit,
        authority: next.wire.authority,
        // The producer rechecks funds on the carrying parent when it files.
        opening_ledger: ledger,
        carrying_ledger: ledger,
        group: &[],
    };
    let current = pin
        .header()
        .map_or(pin.genesis().zero_model, |header| header.model);
    let mut proposal = commit::Proposal::new(grant.account);
    proposal.rebase = rebase;
    proposal.expected = check_prediction(plan.filing.repair_only, plan.filing.expected, current)?;
    proposal.bounty = plan.filing.bounty;
    super::enrollment::check_bounty_tag(&pin, proposal.bounty, next.trial.heights.b)?;
    if pledged {
        proposal.pledge = Some(commit::PledgeTerms {
            deposit: ledger.safety_terms().ok_or(Code::Unverified)?.author_pledge,
            repair_only: plan.filing.repair_only,
        });
    } else if plan.filing.repair_only {
        return Err(Code::Unsupported);
    }
    let mut allowance = commit::Allowance {
        input: u128::from(reference.bytes()),
        stamps: if dedicated { u64::MAX } else { 1 << 22 },
        deadline,
    };
    let unsigned =
        commit::prepare_unsigned(&checked, proposal, &raw, &mut allowance).map_err(code)?;
    let core = unsigned.core_bytes();
    if core.len() > CORE_BYTES {
        return Err(Code::TooLarge);
    }
    let prepared = blake3::derive_key("nacre/local/prepared-commitment/v1", core);
    let signer = if dedicated {
        use crate::local::{
            journal::GrantId,
            session::training::{COMMIT, OPEN, PLEDGE, installed_through},
            spend::journal_error,
        };
        let (_, remaining) = control
            .journal
            .metered()
            .map_err(journal_error)?
            .remaining(GrantId(grant.filing), grant.ceiling(true), at.height)
            .map_err(journal_error)?;
        if !filing_capacity(&remaining, unsigned.fee) {
            return Err(Code::LimitExceeded);
        }
        let pledge = if pledged {
            ledger.safety_terms().ok_or(Code::Unverified)?.author_pledge
        } else {
            0
        };
        let gross = pledge
            .checked_add(unsigned.fee)
            .ok_or(Code::LimitExceeded)?;
        crate::local::contributor::training_memory(&node.2)?;
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(Code::LimitExceeded);
        }
        let permissions: &[u8] = if pledged || plan.net.network_id() == 1 {
            &[PLEDGE, COMMIT, OPEN]
        } else {
            &[COMMIT, OPEN]
        };
        Some(installed_through(
            node,
            &pin,
            plan.net,
            &grant.principal,
            grant.account,
            permissions,
            (next.trial.heights.b, gross),
        )?)
    } else {
        early_signer
    };
    let managed = crate::local::training_keys::install::training_id(&node.2, grant.account)?;
    let pledge = if pledged {
        ledger.safety_terms().ok_or(Code::Unverified)?.author_pledge
    } else {
        0
    };
    if let Some(id) = managed
        && let Some(signer) = signer.as_ref()
    {
        let through = next.trial.heights.b;
        if id != signer.key_id() || grant.expiry <= through || opening_millis == 0 {
            return Err(Code::PermissionDenied);
        }
        let (held_fees, held_pledges) =
            super::enrollment::pending_debits(node, &pin, grant.account, pledge)?;
        let gross = unsigned
            .fee
            .checked_add(pledge)
            .and_then(|v| v.checked_add(held_fees))
            .and_then(|v| v.checked_add(held_pledges))
            .ok_or(Code::LimitExceeded)?;
        let permissions: &[u8] = if pledged { &[47, 48, 49] } else { &[48, 49] };
        let checked = crate::local::session::training::installed_through(
            node,
            &pin,
            plan.net,
            &grant.principal,
            grant.account,
            permissions,
            (through, gross),
        )?;
        if checked.key_id() != id {
            return Err(Code::PermissionDenied);
        }
        let (_, remaining) = control.journal.metered()?.remaining(
            super::GrantId(grant.filing),
            grant.ceiling(true),
            at.height,
        )?;
        if !filing_capacity(&remaining, unsigned.fee)
            || remaining.get(super::Resource::DeviceMillis) < u128::from(opening_millis)
        {
            return Err(Code::LimitExceeded);
        }
    }
    let initial = ledger
        .account(grant.account)
        .map_err(|_| Code::Unverified)?
        .and_then(|row| row.auth)
        .is_none();
    let terms = ReplyTerms {
        author: unsigned.author,
        payer: unsigned.payer,
        stamp_bits: unsigned.stamp_bits,
        stamp: unsigned.stamp,
        rebase: unsigned.rebase,
        initial,
    };
    let root = node.13.root()?;
    let max_tail = signer.as_ref().map_or(0, |_| {
        let caps = next.wire.authority.caps.authority_bytes as u64;
        // A pledge carries a second authority, in addition to the sponsor flag.
        (caps + 10) * if pledged { 2 } else { 1 } + 1
    });
    let record_bytes = record_length(REVIEW_BYTES, core.len() as u64, protected_bytes, max_tail)?;
    if dedicated {
        private::check_edit_disk(
            root,
            &[
                record_bytes,
                record_bytes,
                REVIEW_BYTES,
                REVIEW_BYTES,
                REVIEW_BYTES,
                REVIEW_BYTES,
            ],
        )
        .map_err(private::edit_io_code)?;
    } else {
        private::check_edit_disk(root, &[record_bytes]).map_err(private::edit_io_code)?;
    }
    if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
        return Err(Code::LimitExceeded);
    }
    let mut signing = None;
    if let Some(binding) = gate {
        let (current, _) = node.7.build_receipt_for(
            &plan.principal,
            &node.0,
            &pin,
            reference,
            Some(built.job.id),
        )?;
        if current != built
            || teacher::gate::verify(node, &plan.principal, &grant, current, &pin, reference)?
                != binding
        {
            return Err(Code::StaleReference);
        }
        let TrialHeights {
            r,
            j,
            a,
            c,
            s,
            f,
            b,
        } = next.trial.heights;
        let intent = SigningIntent {
            principal: plan.principal.clone(),
            grant: grant.filing,
            network: at.network,
            fork: at.fork,
            height: at.height,
            block: at.block_id,
            payload: reference.id(),
            length: reference.bytes(),
            prepared,
            deadline: [r, j, a, c, s, f, b],
            terms,
            filing: plan.filing,
            gate: Some(binding),
            pre_sign: true,
        };
        let binding_file = name("prepare-intent", intent.binding()?, "json");
        if let Some(previous) =
            super::optional_json::<SigningIntent>(root, &binding_file, REVIEW_BYTES)?
        {
            let saved = intent_result(root, &previous)?;
            let previous_signature = saved.record.signature.ok_or(Code::Unverified)?;
            if super::enrollment::retired(root, previous_signature.id)? {
                return Err(Code::StaleReference);
            }
            return recover_result(root, &previous);
        }
        if let Some(id) = retirement {
            super::enrollment::mark_retired(root, at, id)?;
        }
        let json = serde_json::to_vec(&intent).map_err(|_| Code::Internal)?;
        publish(root, &active_name(plan.net, grant.account), &json)?;
        private::publish_new_durable(root, &binding_file, &json).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Code::FilingUnconfirmed
            } else {
                super::storage(error)
            }
        })?;
        publish(root, &recovery_name(&grant, plan.payload), &json)?;
        signing = Some((intent, binding_file));
    }
    let mut record = Prepared {
        prepared,
        core_bytes: core.len() as u64,
        signature: None,
        review: super::enrollment::CommitReview {
            principal: plan.principal.clone(),
            grant: grant.filing,
            start: next.start.context.start,
            fee: unsigned.fee,
            payload: unsigned.payload_id,
            payload_bytes: unsigned.payload_bytes,
            opening_millis,
            session_opening: dedicated
                || plan.sign
                    && crate::local::session::training::installed_through(
                        node,
                        &pin,
                        plan.net,
                        &grant.principal,
                        grant.account,
                        &[crate::local::session::training::OPEN],
                        (next.trial.heights.b, 0),
                    )
                    .is_ok(),
            teacher: None,
        },
    };
    // Salt and payload are durable together with the core and its review,
    // in one rename, before the core is returned.
    let key = if dedicated {
        prepared
    } else {
        super::super::jobs::principal_key(&plan.principal)
    };
    let file = name(RECORD, key, "nbe");
    let header = unsigned.opening_header();
    let before_signing = || {
        let live = |deadline: Option<std::time::Instant>| {
            if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
                Err(Code::LimitExceeded)
            } else {
                Ok(())
            }
        };
        live(deadline)?;
        publish_record(root, &file, &record, core, (header.expose(), &raw), &[])?;
        #[cfg(test)]
        let deadline = if tests::unsigned_deadline_elapsed() {
            Some(std::time::Instant::now())
        } else {
            deadline
        };
        live(deadline)
    };
    if let Err(code) = before_signing() {
        if let Some((_, binding_file)) = &signing {
            private::remove(root, binding_file).map_err(super::storage)?;
        }
        return Err(code);
    }
    if let Some((intent, reserved)) = signing {
        let marker = name("prepare-signing", intent.binding()?, "json");
        let prepared = serde_json::to_vec(&intent.prepared).map_err(|_| Code::Internal)?;
        private::publish_new_durable(root, &marker, &prepared).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                Code::FilingUnconfirmed
            } else {
                super::storage(error)
            }
        })?;
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            private::remove(root, &marker).map_err(super::storage)?;
            private::remove(root, &reserved).map_err(super::storage)?;
            return Err(Code::LimitExceeded);
        }
    }
    if signer.is_some() && managed.is_some() {
        crate::local::session::training::charge(
            node,
            &pin,
            &plan.principal,
            grant.account,
            control.journal,
            prepared,
            Some((unsigned.fee, pledge)),
        )?;
    }
    let authority = signer
        .as_ref()
        .map(|signer| signer.commitment_tail(core, pledged, next.wire.authority.caps))
        .transpose()?;
    if let Some(binding) = gate {
        let tail = authority.as_deref().ok_or(Code::Internal)?;
        let signed = signed_id(core, tail);
        record.signature = Some(SavedSignature {
            id: signed,
            bytes: tail.len() as u64,
            stamp_bits: unsigned.stamp_bits,
        });
        record.review.teacher = Some(super::enrollment::TeacherFiling { binding, signed });
        publish_record(root, &file, &record, core, (header.expose(), &raw), tail)?;
    }
    reply(&record, at, next.trial, core, authority.as_deref(), terms)
}

fn publish_record(
    root: &super::Root,
    file: &str,
    record: &Prepared,
    core: &[u8],
    opening: (&[u8; commit::PROTECTED_HEADER as usize], &[u8]),
    tail: &[u8],
) -> Result<(), Code> {
    #[cfg(test)]
    if tests::interrupted() {
        return Err(Code::Unavailable);
    }
    let (header, raw) = opening;
    let json = serde_json::to_vec(&record).map_err(|_| Code::Internal)?;
    let length = u32::try_from(json.len())
        .ok()
        .filter(|&length| u64::from(length) <= REVIEW_BYTES)
        .ok_or(Code::Internal)?;
    let protected_bytes = commit::protected_length(raw.len() as u64).map_err(payload_error)?;
    let record_bytes = record_length(
        length.into(),
        core.len() as u64,
        protected_bytes,
        tail.len() as u64,
    )?;
    private::check_edit_disk(root, &[record_bytes]).map_err(private::edit_io_code)?;
    private::replace_sections(
        root,
        file,
        &[
            &MAGIC,
            &length.to_le_bytes(),
            &json,
            core,
            header,
            raw,
            tail,
        ],
    )
    .map_err(private::edit_io_code)
}

fn filing_capacity(remaining: &super::Cost, fee: u128) -> bool {
    use super::Resource;
    remaining.get(Resource::Requests) >= 2 && remaining.get(Resource::Fees) >= fee
}

fn record_length(review: u64, core: u64, opening: u64, tail: u64) -> Result<u64, Code> {
    [HEADER, review, core, opening, tail]
        .into_iter()
        .try_fold(0u64, u64::checked_add)
        .ok_or(Code::TooLarge)
}

fn signed_id(core: &[u8], authority: &[u8]) -> Hash {
    let mut hasher = nacre_codec::Hasher::new(HashContext::Commit);
    hasher.update(core);
    hasher.update(authority);
    hasher.finalize()
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ReplyTerms {
    author: Hash,
    payer: Hash,
    stamp_bits: u32,
    stamp: u64,
    rebase: bool,
    initial: bool,
}

fn reply(
    record: &Prepared,
    at: At,
    trial: Trial,
    core: &[u8],
    authority: Option<&[u8]>,
    terms: ReplyTerms,
) -> Result<Value, Code> {
    let number = |value: u128| Value::String(value.to_string());
    let hash = |value: Hash| Value::String(blake3::Hash::from_bytes(value).to_hex().to_string());
    use base64::Engine as _;
    let base64 = |bytes: &[u8]| {
        Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    };
    let (commit, authority) = match authority {
        Some(tail) => {
            let length = (core.len() + tail.len()) as u64;
            let reference = Reference::declared("Commitment", length, signed_id(core, tail))?;
            (reference.into_value(), base64(tail))
        }
        None => (Value::Null, Value::Null),
    };
    Ok(object([
        ("at", super::super::branch::at_value(at)),
        ("prepared", hash(record.prepared)),
        ("deadline", super::super::trials::deadline_value(trial)),
        ("register_by", number(trial.heights.c.into())),
        ("author", hash(terms.author)),
        ("payer", hash(terms.payer)),
        ("payload", hash(record.review.payload)),
        ("payload_bytes", number(record.review.payload_bytes.into())),
        ("fee", number(record.review.fee)),
        ("stamp_bits", Value::Integer(terms.stamp_bits.into())),
        ("stamp", number(terms.stamp.into())),
        ("rebase", Value::Bool(terms.rebase)),
        ("initial", Value::Bool(terms.initial)),
        ("core", base64(core)),
        ("commit", commit),
        ("authority", authority),
    ]))
}

/// The device milliseconds the filing grant can still reserve: its
/// lifetime or current period's allowance less what is used and held.
fn remaining_device(
    journal: &crate::local::journal::Journal,
    grant: &super::Grant,
) -> Result<u128, Code> {
    use crate::local::{admit::budget::Resource, journal::GrantId, spend::journal_error};

    let usage = journal.metered().map_err(journal_error)?;
    let filing = GrantId(grant.filing);
    let committed = usage
        .resources(filing)
        .map_err(journal_error)?
        .get(Resource::DeviceMillis)
        .saturating_add(
            usage
                .held(filing)
                .map_err(journal_error)?
                .get(Resource::DeviceMillis),
        );
    Ok(u128::from(grant.allowance(true).2).saturating_sub(committed))
}

/// Publish the whole record in one durable rename. A test can interrupt a
/// preparation after a given number of publications.
fn publish(root: &super::Root, name: &str, bytes: &[u8]) -> Result<(), Code> {
    #[cfg(test)]
    if tests::interrupted() {
        return Err(Code::Unavailable);
    }
    private::replace_durable(root, name, bytes).map_err(super::storage)
}

/// The signed bytes of a prepared record and its protected opening.
pub(super) type Loaded = (Arc<[u8]>, Secret<Vec<u8>>);

/// The principal's prepared record named `prepared`, with only its review
/// read. Its core and opening are read by [`Reviewed::load`].
pub(super) struct Reviewed {
    record: Prepared,
    file: std::fs::File,
}

pub(super) fn reviewed(node: &Node, owner: &str, prepared: Hash) -> Result<Reviewed, Code> {
    let root = node.13.root()?;
    let record = match open_record(root, owner, prepared, Some(prepared)) {
        Err(Code::NotFound) => reviewed_at(root, owner, Some(prepared)),
        result => result,
    }?;
    if let Some(signature) = record.record.signature
        && super::enrollment::retired(root, signature.id)?
    {
        return Err(Code::StaleReference);
    }
    Ok(record)
}

/// Resolve the exact private opening saved for a commitment awaiting approval.
pub(in crate::local) fn pledged_opening(
    data: &super::Root,
    owner: &str,
    core: &[u8],
) -> Result<Secret<Vec<u8>>, Code> {
    let root = data.open_dir("training").map_err(super::storage)?;
    private::check_private_dir(&root).map_err(super::storage)?;
    let prepared = blake3::derive_key("nacre/local/prepared-commitment/v1", core);
    let reviewed = reviewed_at(&root, owner, Some(prepared))?;
    let bytes = commit::protected_length(reviewed.review().payload_bytes)
        .map_err(payload_error)?
        .checked_add(reviewed.record.core_bytes)
        .ok_or(Code::LimitExceeded)?;
    let _memory = private::reserve_edit_memory(bytes, None).map_err(private::edit_io_code)?;
    let (saved, opening) = reviewed.load(&[])?;
    if saved.as_ref() != core {
        return Err(Code::StaleReference);
    }
    Ok(opening)
}

fn reviewed_at(root: &super::Root, owner: &str, prepared: Option<Hash>) -> Result<Reviewed, Code> {
    let key = super::super::jobs::principal_key(owner);
    match open_record(root, owner, key, prepared) {
        Err(Code::NotFound) => Err(Code::StaleReference),
        result => result,
    }
}

fn open_record(
    root: &super::Root,
    owner: &str,
    key: Hash,
    prepared: Option<Hash>,
) -> Result<Reviewed, Code> {
    let mut file = match private::open(root, &name(RECORD, key, "nbe")) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Code::NotFound);
        }
        Err(error) => return Err(super::storage(error)),
    };
    let mut header = [0; HEADER as usize];
    file.read_exact(&mut header).map_err(|_| Code::Unverified)?;
    let length = u32::from_le_bytes(header[8..].try_into().map_err(|_| Code::Unverified)?);
    if header[..8] != MAGIC || u64::from(length) > REVIEW_BYTES {
        return Err(Code::Unverified);
    }
    let mut json = vec![0; length as usize];
    file.read_exact(&mut json).map_err(|_| Code::Unverified)?;
    let record: Prepared = serde_json::from_slice(&json).map_err(|_| Code::Unverified)?;
    if prepared.is_some_and(|id| record.prepared != id) || record.review.principal != owner {
        return Err(Code::StaleReference);
    }
    if record.signature.map(|signature| signature.id)
        != record.review.teacher.map(|teacher| teacher.signed)
        || record
            .signature
            .is_some_and(|signature| !(1..=131072).contains(&signature.bytes))
    {
        return Err(Code::Unverified);
    }
    let size = record_length(
        length.into(),
        record.core_bytes,
        commit::protected_length(record.review.payload_bytes).map_err(payload_error)?,
        record.signature.map_or(0, |signature| signature.bytes),
    )?;
    if record.core_bytes > CORE_BYTES as u64
        || file.metadata().map_err(super::storage)?.len() != size
    {
        return Err(Code::Unverified);
    }
    Ok(Reviewed { record, file })
}

impl Reviewed {
    pub(super) fn signed_length(&self) -> Result<u64, Code> {
        let saved = self.record.signature.ok_or(Code::Unverified)?;
        self.record
            .core_bytes
            .checked_add(saved.bytes)
            .ok_or(Code::Unverified)
    }

    pub(super) fn review(&self) -> &super::enrollment::CommitReview {
        &self.record.review
    }

    /// The signed bytes' length with `authority` after the core.
    pub(super) fn signed_bytes(&self, authority: &[u8]) -> Result<u64, Code> {
        self.record
            .core_bytes
            .checked_add(authority.len() as u64)
            .ok_or(Code::TooLarge)
    }

    /// The signed bytes, exactly the prepared core followed by the signer's
    /// `authority`, and the protected salt, length and payload.
    pub(super) fn load(mut self, authority: &[u8]) -> Result<Loaded, Code> {
        let opening_bytes =
            commit::protected_length(self.record.review.payload_bytes).map_err(payload_error)?;
        let mut signed = private::read_section(&mut self.file, self.record.core_bytes)
            .map_err(private::edit_io_code)?;
        if blake3::derive_key("nacre/local/prepared-commitment/v1", &signed) != self.record.prepared
        {
            return Err(Code::StaleReference);
        }
        let opening = Secret::from_owned(
            private::read_section(&mut self.file, opening_bytes).map_err(private::edit_io_code)?,
        );
        super::enrollment::protected_payload(
            opening.expose(),
            self.record.review.payload_bytes,
            self.record.review.payload,
        )?;
        if let Some(signature) = self.record.signature {
            let tail = saved_tail(&mut self.file, signature, &signed)?;
            if tail != authority {
                return Err(Code::PermissionDenied);
            }
        }
        private::require_eof(&mut self.file).map_err(private::edit_io_code)?;
        signed
            .try_reserve_exact(authority.len())
            .map_err(|_| Code::LimitExceeded)?;
        signed.extend_from_slice(authority);
        Ok((signed.into(), opening))
    }
}

fn saved_tail(
    file: &mut std::fs::File,
    signature: SavedSignature,
    core: &[u8],
) -> Result<Vec<u8>, Code> {
    let mut tail = vec![0; signature.bytes as usize];
    file.read_exact(&mut tail).map_err(|_| Code::Unverified)?;
    if signed_id(core, &tail) != signature.id {
        return Err(Code::Unverified);
    }
    Ok(tail)
}

fn active_name(net: Net, author: Hash) -> String {
    let mut scoped = Vec::from(author);
    scoped.extend(net.network_id().to_le_bytes());
    scoped.extend(net.fork_id().to_le_bytes());
    name(
        "prepare-active",
        blake3::derive_key("nacre/local/preparation-author/v1", &scoped),
        "json",
    )
}

fn recovery_name(grant: &Grant, payload: Reference) -> String {
    let mut scoped = Vec::from(grant.filing);
    scoped.extend(payload.id());
    scoped.extend(payload.bytes().to_le_bytes());
    name(
        "prepare-recovery",
        blake3::derive_key("nacre/local/preparation-recovery/v1", &scoped),
        "json",
    )
}

fn active_intent(
    root: &super::Root,
    net: Net,
    author: Hash,
) -> Result<Option<SigningIntent>, Code> {
    let active =
        super::optional_json::<SigningIntent>(root, &active_name(net, author), REVIEW_BYTES)?;
    if active.as_ref().is_some_and(|intent| {
        (intent.network, intent.fork, intent.terms.author)
            != (net.network_id(), net.fork_id(), author)
            || intent.height.checked_add(1) != Some(intent.trial().heights.a)
    }) {
        return Err(Code::Unverified);
    }
    Ok(active)
}

fn intent_result(root: &super::Root, intent: &SigningIntent) -> Result<Reviewed, Code> {
    let saved = open_record(
        root,
        &intent.principal,
        intent.prepared,
        Some(intent.prepared),
    )
    .map_err(|code| {
        if code == Code::NotFound {
            Code::FilingUnconfirmed
        } else {
            code
        }
    })?;
    let review = saved.review();
    if saved.record.signature.is_none() {
        return Err(Code::FilingUnconfirmed);
    }
    if (
        review.grant,
        review.start,
        review.payload,
        review.payload_bytes,
    ) != (
        intent.grant,
        intent.trial().heights.a,
        intent.payload,
        intent.length,
    ) || review.teacher.is_none_or(|filing| {
        filing.binding.at(intent.at()) != intent.at()
            || filing.binding.terms() != intent.filing
            || filing.binding.rebase() != intent.terms.rebase
            || intent.gate.is_some_and(|gate| gate != filing.binding)
    }) {
        return Err(Code::Unverified);
    }
    Ok(saved)
}

fn recover_result(root: &super::Root, intent: &SigningIntent) -> Result<Value, Code> {
    let mut saved = intent_result(root, intent)?;
    let signature = saved.record.signature.ok_or(Code::Unverified)?;
    let (core, tail) = saved.read_core_and_tail(signature)?;
    reply(
        &saved.record,
        intent.at(),
        intent.trial(),
        &core,
        Some(&tail),
        intent.terms,
    )
}

fn recovered_filing(
    node: &Node,
    pin: &ReadPin<'_>,
    grant: &Grant,
    intent: &SigningIntent,
) -> Result<Value, Code> {
    let root = node.13.root()?;
    let result = intent_result(root, intent)?;
    let signature = result.record.signature.ok_or(Code::Unverified)?;
    let reply = recover_result(root, intent)?;
    let Value::Object(mut fields) = reply else {
        return Err(Code::Internal);
    };
    let status = super::enrollment::recovery_status(
        node,
        pin,
        grant,
        &intent.principal,
        signature.id,
        intent.trial(),
        result.signed_length()?,
    );
    fields.insert(
        "filing".into(),
        status.unwrap_or_else(|_| {
            super::enrollment::recovery_value(pin.at(), "unconfirmed", None, false, false)
        }),
    );
    Ok(Value::Object(fields))
}

enum PriorPreparation {
    None,
    Ready(Value),
    Retire {
        id: Hash,
        grant: Hash,
        finalized: Option<At>,
    },
}

fn resume_intent(
    node: &Node,
    pin: &ReadPin<'_>,
    grant: &Grant,
    journal: &super::Journal,
    plan: &PrepareIntent,
) -> Result<PriorPreparation, Code> {
    let root = node.13.root()?;
    let active = active_intent(root, plan.net, grant.account)?;
    let previous = if plan.recover
        && active.as_ref().is_none_or(|intent| {
            (intent.payload, intent.length) != (plan.payload.id(), plan.payload.bytes())
        }) {
        super::optional_json::<SigningIntent>(
            root,
            &recovery_name(grant, plan.payload),
            REVIEW_BYTES,
        )?
    } else {
        active
    };
    let Some(previous) = previous else {
        return Ok(PriorPreparation::None);
    };
    if (previous.network, previous.fork, previous.terms.author)
        != (plan.net.network_id(), plan.net.fork_id(), grant.account)
    {
        return Err(Code::Unverified);
    }
    let binding = name("prepare-intent", previous.binding()?, "json");
    let Some(reserved) = super::optional_json::<SigningIntent>(root, &binding, REVIEW_BYTES)?
    else {
        // The binding reservation precedes the signer and every result.
        return if plan.recover {
            Err(Code::NotFound)
        } else {
            Ok(PriorPreparation::None)
        };
    };
    if reserved != previous {
        return Err(Code::Unverified);
    }
    if previous.pre_sign {
        let marker = name("prepare-signing", previous.binding()?, "json");
        match super::optional_json::<Hash>(root, &marker, REVIEW_BYTES)? {
            Some(prepared) if prepared == previous.prepared => {}
            Some(_) => return Err(Code::Unverified),
            None => {
                match intent_result(root, &previous) {
                    Ok(_) => return Err(Code::Unverified),
                    Err(Code::FilingUnconfirmed) => {}
                    Err(code) => return Err(code),
                }
                if plan.recover {
                    return Err(Code::NotFound);
                }
                private::remove(root, &binding).map_err(super::storage)?;
                return Ok(PriorPreparation::None);
            }
        }
    }
    let own = previous.principal == plan.principal && previous.grant == grant.filing;
    let same_payload =
        (previous.payload, previous.length) == (plan.payload.id(), plan.payload.bytes());
    let same_terms = previous.filing == plan.filing;
    if plan.recover {
        return if own && same_payload && (same_terms || plan.filing.is_ordinary()) {
            recovered_filing(node, pin, grant, &previous).map(PriorPreparation::Ready)
        } else {
            Err(Code::NotFound)
        };
    }
    let trial = previous.trial();
    let mut saved = match intent_result(root, &previous) {
        Ok(saved) => saved,
        Err(Code::FilingUnconfirmed)
            if pin.at().height >= trial.heights.c && previous.at() != pin.at() =>
        {
            // No signature can have left the node without a durable result.
            // Retain the reservation so this exact intent can never sign again.
            return Ok(PriorPreparation::None);
        }
        Err(code) => return Err(code),
    };
    let signature = saved.record.signature.ok_or(Code::Unverified)?;
    let id = signature.id;
    let same_intent = own && same_payload && same_terms && previous.at() == pin.at();
    if super::enrollment::retired(root, id)? {
        return if same_intent {
            Err(Code::StaleReference)
        } else {
            Ok(PriorPreparation::None)
        };
    }
    if same_intent {
        return recover_result(root, &previous).map(PriorPreparation::Ready);
    }
    let registration = match pin.registration(id, &mut 1) {
        Ok(status) => Some(status),
        Err(nacre_order::node::Failure::NotFound) => None,
        Err(error) => return Err(read_code(&error)),
    };
    if same_payload && registration.is_some_and(|status| status.accepted.is_some()) {
        return Err(Code::StaleReference);
    }
    if super::enrollment::can_retire_preparation(
        node,
        pin,
        journal,
        &saved,
        id,
        trial,
        previous.grant,
    )? {
        saved.read_core_and_tail(signature)?;
        let end = if registration.is_some() {
            trial.heights.b
        } else {
            trial.heights.c
        };
        let finalized = pin.finalized().map_err(|error| read_code(&error))?;
        let finalized = (end <= finalized.height)
            .then(|| pin.ancestor(end).map_err(|error| read_code(&error)))
            .transpose()?;
        return Ok(PriorPreparation::Retire {
            id,
            grant: previous.grant,
            finalized,
        });
    }
    if own && same_payload && same_terms {
        return recover_result(root, &previous).map(PriorPreparation::Ready);
    }
    Err(Code::Busy)
}

impl Reviewed {
    fn read_core_and_tail(
        &mut self,
        signature: SavedSignature,
    ) -> Result<(Vec<u8>, Vec<u8>), Code> {
        let mut core = vec![0; self.record.core_bytes as usize];
        self.file
            .read_exact(&mut core)
            .map_err(|_| Code::Unverified)?;
        if blake3::derive_key("nacre/local/prepared-commitment/v1", &core) != self.record.prepared {
            return Err(Code::Unverified);
        }
        self.skip_opening()?;
        let tail = saved_tail(&mut self.file, signature, &core)?;
        private::require_eof(&mut self.file).map_err(private::edit_io_code)?;
        Ok((core, tail))
    }

    fn skip_opening(&mut self) -> Result<(), Code> {
        let opening =
            commit::protected_length(self.record.review.payload_bytes).map_err(payload_error)?;
        let offset = self
            .file
            .stream_position()
            .map_err(super::storage)?
            .checked_add(opening)
            .ok_or(Code::TooLarge)?;
        self.file
            .seek(SeekFrom::Start(offset))
            .map_err(super::storage)?;
        Ok(())
    }
}

fn resume(
    node: &Node,
    pin: &ReadPin<'_>,
    grant: &Grant,
    plan: &PrepareIntent,
) -> Result<Option<Value>, Code> {
    let mut previous = match reviewed_at(node.13.root()?, &plan.principal, None) {
        Ok(record) => record,
        Err(Code::StaleReference) => return Ok(None),
        Err(code) => return Err(code),
    };
    let Some((signature, teacher)) = previous
        .record
        .signature
        .zip(previous.record.review.teacher)
    else {
        return Ok(None);
    };
    let review = previous.record.review.clone();
    let trial = match pin.training_trial(review.start) {
        Ok(trial) => trial,
        Err(error) if review.start <= pin.at().height => {
            return match error {
                nacre_order::node::Failure::NotFound | nacre_order::node::Failure::WrongBranch => {
                    Ok(None)
                }
                error => Err(read_code(&error)),
            };
        }
        Err(error) => return Err(read_code(&error)),
    };
    let next = pin.at().height.checked_add(1).ok_or(Code::Expired)?;
    if next > trial.heights.c {
        return Ok(None);
    }
    let at = teacher.binding.at(pin.at());
    if pin.ancestor(at.height).is_ok_and(|ancestor| ancestor != at) {
        return Ok(None);
    }
    if review.grant != grant.filing
        || (review.payload, review.payload_bytes) != (plan.payload.id(), plan.payload.bytes())
    {
        return Err(Code::Busy);
    }
    teacher.binding.filing(node, grant, pin, plan.payload)?;
    let (core, tail) = previous.read_core_and_tail(signature)?;
    let wire = pin
        .training_wire(review.start)
        .map_err(|error| read_code(&error))?;
    let (terms, declaration, _, repair_only) =
        crate::training::reveal::decode_registration_with_repair(&core, &wire.edit)
            .map_err(super::reveal_operation::code)?;
    if terms.author != grant.account
        || terms.payer != grant.account
        || terms.fee != review.fee
        || terms.context.start != review.start
        || declaration.rebase != teacher.binding.rebase()
        || FilingTerms::from_core(&terms, repair_only) != teacher.binding.terms()
        || teacher.binding.terms() != plan.filing
        || blake3::derive_key("nacre/local/prepared-commitment/v1", &core)
            != previous.record.prepared
    {
        return Err(Code::Unverified);
    }
    reply(
        &previous.record,
        at,
        trial,
        &core,
        Some(&tail),
        ReplyTerms {
            author: terms.author,
            payer: terms.payer,
            stamp_bits: signature.stamp_bits,
            stamp: terms.stamp,
            rebase: declaration.rebase,
            initial: false,
        },
    )
    .map(Some)
}

fn code(error: commit::Error) -> Code {
    use commit::Error;
    match error {
        Error::Window => super::enrollment::window_passed(),
        Error::Scope => Code::WrongBranch,
        Error::Edit(error) => payload_error(error),
        Error::Payload | Error::Wire(_) | Error::Terms => Code::Unverified,
        Error::Funds => Code::InsufficientFunds,
        Error::Registration(nacre_rules::admission::AdmissionError::Bounds) => Code::TooLarge,
        Error::Registration(_) => Code::Unverified,
        Error::StampExhausted => {
            crate::failure::Failure::Refused(crate::failure::RefusalReason::StampExhausted)
                .request_code()
        }
        Error::StampDeadline | Error::WorkAllowance | Error::OpeningAllowance => {
            Code::LimitExceeded
        }
        Error::Confirmation(_) => Code::PermissionDenied,
        Error::Randomness | Error::Unavailable | Error::Storage(_) => Code::Unavailable,
    }
}

#[cfg(test)]
pub(in crate::local) mod tests {
    use super::*;

    #[test]
    fn a_new_signed_filing_needs_requests_for_both_sends() {
        use super::super::{Cost, Resource};

        let mut remaining = Cost::default();
        remaining.set(Resource::Requests, 1);
        remaining.set(Resource::Fees, 50);
        assert!(!filing_capacity(&remaining, 50));
        remaining.set(Resource::Requests, 2);
        assert!(filing_capacity(&remaining, 50));
        assert!(!filing_capacity(&remaining, 51));
    }

    #[test]
    fn stamp_exhaustion_and_device_deadline_have_distinct_refusals() {
        use crate::failure::{RefusalReason, with_request_refusal};

        assert_eq!(
            with_request_refusal(|| code(commit::Error::StampExhausted)),
            (Code::LimitExceeded, Some(RefusalReason::StampExhausted))
        );
        assert_eq!(
            with_request_refusal(|| code(commit::Error::StampDeadline)),
            (Code::LimitExceeded, None)
        );
    }

    fn encoded_payload(length: u64, limits: &nacre_edit::Limits) -> Vec<u8> {
        use nacre_edit::{EditPayload, Kind, Op, Origin, Recipe, Region, Span};

        let rows = ((length - 1024) / (512 * 4)) as u32;
        let mut edit = EditPayload {
            kind: Kind::Replace,
            rebase: false,
            operations: vec![Op::Replace {
                dst: Region {
                    tensor_id: 0,
                    slot: None,
                    axes: vec![Span { lo: 0, hi: rows }, Span { lo: 0, hi: 512 }],
                },
                values: vec![1.0f32.to_bits(); rows as usize * 512],
            }],
            recipe: Recipe {
                method: "fixture-v1".into(),
                optimizer: "none".into(),
                settings: Vec::new(),
                seed: [0; 32],
                contributor: Origin::Script {
                    builder_id: "fixture".into(),
                },
                probes: Vec::new(),
                data: Vec::new(),
            },
        };
        let base = edit.usage(limits).unwrap().bytes as u64;
        // The settings count grows from one to two bytes at this size.
        edit.recipe.settings.resize((length - base - 1) as usize, 0);
        let mut raw = Vec::with_capacity(length as usize);
        assert_eq!(
            edit.write(&mut raw, limits).unwrap().bytes,
            u128::from(length)
        );
        raw
    }

    #[test]
    fn prepared_payload_sizes_survive_reopening_the_handoff() {
        use std::io::{self, Write};

        struct Count(u64);
        impl Write for Count {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0 = self
                    .0
                    .checked_add(data.len() as u64)
                    .ok_or(io::ErrorKind::FileTooLarge)?;
                Ok(data.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let data = crate::training::enroll::tests::Scratch::new();
        let root = super::super::Root::approve_data(data.0.to_str().unwrap()).unwrap();
        let id = [1; 32];
        let limits = nacre_edit::Limits::production();
        let ledger = nacre_ledger::Ledger::new();
        let anchor = nacre_store::Release::new(
            1,
            0,
            [1; 32],
            nacre_store::Point {
                height: 0,
                model: [2; 32],
            },
        )
        .unwrap();
        let authority = nacre_ledger::AuthorityPolicy::default();
        let checked = commit::Checked {
            anchor,
            start: nacre_rules::admission::RegistrationStart {
                context: nacre_rules::trials::TrainingContext {
                    net: (1, 0),
                    anchor: anchor.block_id,
                    start: 1,
                    trial: 0,
                },
                heights: nacre_rules::trials::TrialParameters::default()
                    .opening(1)
                    .unwrap(),
                frozen: nacre_rules::capacity::Exponents::default(),
            },
            carrying_height: 1,
            rules: [3; 32],
            pool: [4; 32],
            parameters: nacre_rules::admission::RegistrationParameters {
                free_bits: 1,
                ..Default::default()
            },
            edit: &limits,
            authority,
            opening_ledger: &ledger,
            carrying_ledger: &ledger,
            group: &[],
        };
        for length in [(16 << 20) - 40, (16 << 20) - 39, 100_145_791] {
            let protected_bytes = payload_size(length, &limits, 0, 0).unwrap();
            let raw = encoded_payload(length, &limits);
            let unsigned = commit::prepare_unsigned(
                &checked,
                commit::Proposal::new(id),
                &raw,
                &mut commit::Allowance {
                    input: length.into(),
                    stamps: u64::MAX,
                    deadline: None,
                },
            )
            .unwrap();
            let core = unsigned.core_bytes();
            let prepared = blake3::derive_key("nacre/local/prepared-commitment/v1", core);
            let payload = unsigned.payload_id;
            let header = unsigned.opening_header();
            let mut counted = Count(0);
            unsigned.write_opening(&raw, &mut counted).unwrap();
            assert_eq!(counted.0, length + 40);
            let record = Prepared {
                prepared,
                core_bytes: core.len() as u64,
                signature: None,
                review: super::super::enrollment::CommitReview {
                    principal: "operator".into(),
                    grant: [0; 32],
                    start: 1,
                    fee: 0,
                    payload,
                    payload_bytes: length,
                    opening_millis: 100,
                    session_opening: false,
                    teacher: None,
                },
            };
            publish_record(
                &root,
                &name(RECORD, prepared, "nbe"),
                &record,
                core,
                (header.expose(), &raw),
                &[],
            )
            .unwrap();
            drop(raw);
            let (_, opening) = open_record(&root, "operator", prepared, Some(prepared))
                .unwrap()
                .load(&[])
                .unwrap();
            assert_eq!(opening.expose().len() as u64, protected_bytes);
            let (core, declaration, _) =
                crate::training::reveal::decode_registration(core, &limits).unwrap();
            super::super::enrollment::check_opening(
                &core,
                authority.training_version,
                authority.safety,
                opening.expose(),
                &record.review,
            )
            .unwrap();
            private::replace_sections(&root, &name("protected", id, "nbe"), &[opening.expose()])
                .unwrap();
            drop(opening);
            let root = super::super::Root::approve_data(data.0.to_str().unwrap()).unwrap();
            let reopened =
                super::super::opening::reopen_protected(&root, id, payload, length).unwrap();
            assert_eq!(reopened.expose().len() as u64, protected_bytes);
            let payload_wire =
                super::super::enrollment::protected_payload(reopened.expose(), length, payload)
                    .unwrap();
            let edit = nacre_edit::EditPayload::read_sized(payload_wire, length, &limits).unwrap();
            assert_eq!(edit.declaration(0, &limits).unwrap(), declaration);
            assert!(matches!(
                super::super::opening::reopen_protected(&root, id, payload, length + 1),
                Err(Code::Unverified)
            ));
        }
        assert_eq!(commit::protected_length(100_145_791).unwrap(), 100_145_831);
        assert_eq!(record_length(1, 1, u64::MAX, 1), Err(Code::TooLarge));
    }

    #[test]
    fn a_repair_needs_a_current_predicted_parent_and_an_edit_may_name_one() {
        let (current, other) = ([5; 32], [6; 32]);
        assert_eq!(
            super::check_prediction(true, None, current),
            Err(Code::InvalidArgument)
        );
        assert_eq!(
            super::check_prediction(true, Some(other), current),
            Err(Code::StaleReference)
        );
        assert_eq!(
            super::check_prediction(true, Some(current), current),
            Ok(Some(current))
        );
        assert_eq!(super::check_prediction(false, None, current), Ok(None));
        assert_eq!(
            super::check_prediction(false, Some(other), current),
            Err(Code::StaleReference)
        );
    }

    use std::cell::Cell;

    thread_local! {
        /// Publications left before a preparation is interrupted.
        static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
        static EXPIRE_UNSIGNED: Cell<bool> = const { Cell::new(false) };
    }

    #[cfg(unix)]
    pub(in crate::local) fn expire_after_unsigned_record() {
        EXPIRE_UNSIGNED.set(true);
    }

    pub(super) fn unsigned_deadline_elapsed() -> bool {
        EXPIRE_UNSIGNED.replace(false)
    }

    /// Interrupt this thread's next preparation after `publications`
    /// durable publications, as a stop at that point would.
    pub(in crate::local) fn interrupt_after(publications: usize) {
        LEFT.set(Some(publications));
    }

    /// Stop interrupting this thread's preparations.
    pub(in crate::local) fn resume() {
        LEFT.set(None);
    }

    pub(super) fn interrupted() -> bool {
        match LEFT.get() {
            Some(0) => {
                LEFT.set(None);
                true
            }
            Some(left) => {
                LEFT.set(Some(left - 1));
                false
            }
            None => false,
        }
    }
}
