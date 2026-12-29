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
//! One prepared record per principal is kept. A new preparation replaces
//! it, so an earlier unsigned core can no longer be filed.
//!
//! The record, its public core and its protected salt and
//! payload are one file published in one durable rename, so an interrupted
//! replacement leaves either the old record or the new one, never a mix.
//! Its review is read first and alone; the core and opening are read only
//! for a filing that still needs them, and the opening is checked against
//! the core before anything is reserved or copied.

use std::{io::Read, sync::Arc};

use nacre_codec::{Hash, HashContext, h};
use nacre_crypto::{Net, Secret};
use nacre_order::node::Select;
use serde::{Deserialize, Serialize};

use crate::training::commit;

use super::{
    super::{
        admit::Check,
        codec::Value,
        daemon::{Node, object},
        head::Intent,
        objects::Reference,
        registry::Start,
    },
    Code, MAX_INPUT, name, principal, private, read_code,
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
/// Stamp attempts in one preparation. The test network needs about 2^9.
const STAMPS: u64 = 1 << 22;
/// The `bytes<N>` bound of `CommitPrepared.core`: the default record limit.
pub(in crate::local) const CORE_BYTES: usize = 9 << 20;

#[derive(Clone, Eq, PartialEq)]
pub(in crate::local) struct PrepareIntent {
    principal: String,
    net: Net,
    payload: Reference,
    repair_only: bool,
    /// The predicted parent model, signed into the core. A repair needs one.
    expected: Option<Hash>,
    sign: bool,
}

/// The principal's prepared record. The review fields are exactly those an
/// owner provisions as `commit-<id>.json` for the external signer path.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    pub(super) prepared: Hash,
    pub(super) core_bytes: u64,
    pub(super) review: super::enrollment::CommitReview,
}

/// Admit a preparation for the scoped principal's own training grant.
pub(in crate::local) fn admit(node: &Node, check: &Check<'_, (), Intent>) -> Result<Intent, Code> {
    let owner = principal(check)?;
    node.13.grant(owner, check.net)?;
    let payload = Reference::from_value(
        check.input.get("payload").ok_or(Code::InvalidArgument)?,
        "EditPayload",
    )?;
    if payload.bytes() > MAX_INPUT - 40 {
        return Err(Code::TooLarge);
    }
    Ok(Intent::Prepare(Box::new(PrepareIntent {
        principal: owner.into(),
        net: check.net,
        payload,
        repair_only: check
            .input
            .get("repair_only")
            .and_then(Value::as_bool)
            .unwrap_or_default(),
        expected: check
            .input
            .get("expected")
            .map(|value| {
                value
                    .as_str()
                    .and_then(|text| blake3::Hash::from_hex(text).ok())
                    .map(|hash| *hash.as_bytes())
                    .ok_or(Code::InvalidArgument)
            })
            .transpose()?,
        sign: check
            .input
            .get("sign")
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
    // The opening reserves the operator's reviewed per-opening
    // allowance, never the grant's whole lifetime allowance, and only while
    // the grant still has that much device time left.
    let opening_millis = grant.opening_millis.ok_or(Code::HumanActionRequired)?;
    if u128::from(opening_millis) > remaining_device(control.journal, &grant)? {
        return Err(Code::LimitExceeded);
    }
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    let at = pin.at();
    if (at.network, at.fork) != (plan.net.network_id(), plan.net.fork_id()) {
        return Err(Code::WrongBranch);
    }
    let next = pin.next_registration().map_err(|error| read_code(&error))?;
    let pledged = next.wire.authority.safety;
    // The node's own signer, found before any work so a missing session
    // refuses at once.
    let signer = plan
        .sign
        .then(|| {
            crate::local::session::training::installed(
                node,
                &pin,
                plan.net,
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
    let reference = plan.payload;
    let raw = node.7.with_build_receipt(
        &plan.principal,
        &node.0,
        &pin,
        reference,
        |receipt, objects| {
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
            raw.try_reserve_exact(usize::try_from(reference.bytes()).map_err(|_| Code::TooLarge)?)
                .map_err(|_| Code::LimitExceeded)?;
            object.copy_to(&mut raw)?;
            Ok(raw)
        },
    )?;
    if h(HashContext::EditPayload, &raw) != reference.id() {
        return Err(Code::Unverified);
    }
    let rebase = nacre_edit::EditPayload::decode(&raw, &next.wire.edit)
        .map_err(|_| Code::Unverified)?
        .rebase;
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
    proposal.expected = check_prediction(plan.repair_only, plan.expected, current)?;
    if pledged {
        proposal.pledge = Some(commit::PledgeTerms {
            deposit: ledger.safety_terms().ok_or(Code::Unverified)?.author_pledge,
            repair_only: plan.repair_only,
        });
    } else if plan.repair_only {
        return Err(Code::Unsupported);
    }
    let mut allowance = commit::Allowance {
        input: u128::from(MAX_INPUT) * 2,
        stamps: STAMPS,
    };
    let unsigned =
        commit::prepare_unsigned(&checked, proposal, &raw, &mut allowance).map_err(code)?;
    let core = unsigned.core_bytes();
    if core.len() > CORE_BYTES {
        return Err(Code::TooLarge);
    }
    let prepared = blake3::derive_key("nacre/local/prepared-commitment/v1", core);
    let authority = signer
        .as_ref()
        .map(|signer| signer.commitment_tail(core, pledged, next.wire.authority.caps))
        .transpose()?;
    let initial = ledger
        .account(grant.account)
        .map_err(|_| Code::Unverified)?
        .and_then(|row| row.auth)
        .is_none();
    let record = Prepared {
        prepared,
        core_bytes: core.len() as u64,
        review: super::enrollment::CommitReview {
            principal: plan.principal.clone(),
            grant: grant.filing,
            start: next.start.context.start,
            fee: unsigned.fee,
            payload: unsigned.payload_id,
            payload_bytes: unsigned.payload_bytes,
            opening_millis,
        },
    };
    // Salt and payload are durable together with the core and its review,
    // in one rename, before the core is returned.
    let key = super::super::jobs::principal_key(&plan.principal);
    let root = node.13.root()?;
    let json = serde_json::to_vec(&record).map_err(|_| Code::Internal)?;
    let length = u32::try_from(json.len())
        .ok()
        .filter(|&length| u64::from(length) <= REVIEW_BYTES)
        .ok_or(Code::Internal)?;
    let mut sealed = Vec::new();
    sealed
        .try_reserve_exact(HEADER as usize + json.len() + core.len() + raw.len() + 40)
        .map_err(|_| Code::LimitExceeded)?;
    sealed.extend_from_slice(&MAGIC);
    sealed.extend_from_slice(&length.to_le_bytes());
    sealed.extend_from_slice(&json);
    sealed.extend_from_slice(core);
    // Writing to the reserved buffer cannot fail once the length matches.
    let written = unsigned.write_opening(&raw, &mut sealed);
    let sealed = Secret::from_owned(sealed);
    written.map_err(|_| Code::Internal)?;
    publish(root, &name(RECORD, key, "nbe"), sealed.expose())?;
    let number = |value: u128| Value::String(value.to_string());
    let hash = |value: Hash| Value::String(blake3::Hash::from_bytes(value).to_hex().to_string());
    use base64::Engine as _;
    let base64 = |bytes: &[u8]| {
        Value::String(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
    };
    let (commit, authority) = match authority {
        Some(tail) => {
            let mut hasher = nacre_codec::Hasher::new(HashContext::Commit);
            hasher.update(core);
            hasher.update(&tail);
            let length = (core.len() + tail.len()) as u64;
            let reference = Reference::declared("Commitment", length, hasher.finalize())?;
            (reference.into_value(), base64(&tail))
        }
        None => (Value::Null, Value::Null),
    };
    Ok(object([
        ("at", super::super::branch::at_value(at)),
        ("prepared", hash(prepared)),
        ("deadline", super::super::trials::deadline_value(next.trial)),
        ("register_by", number(next.trial.heights.c.into())),
        ("author", hash(unsigned.author)),
        ("payer", hash(unsigned.payer)),
        ("payload", hash(unsigned.payload_id)),
        ("payload_bytes", number(unsigned.payload_bytes.into())),
        ("fee", number(unsigned.fee)),
        ("stamp_bits", Value::Integer(unsigned.stamp_bits.into())),
        ("stamp", number(unsigned.stamp.into())),
        ("rebase", Value::Bool(unsigned.rebase)),
        ("initial", Value::Bool(initial)),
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
    reviewed_at(node.13.root()?, owner, prepared)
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
    let (saved, opening) = reviewed_at(&root, owner, prepared)?.load(&[])?;
    if saved.as_ref() != core {
        return Err(Code::StaleReference);
    }
    Ok(opening)
}

fn reviewed_at(root: &super::Root, owner: &str, prepared: Hash) -> Result<Reviewed, Code> {
    let key = super::super::jobs::principal_key(owner);
    let mut file = match private::open(root, &name(RECORD, key, "nbe")) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(Code::StaleReference);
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
    if record.prepared != prepared || record.review.principal != owner {
        return Err(Code::StaleReference);
    }
    let size = HEADER
        .checked_add(length.into())
        .and_then(|size| size.checked_add(record.core_bytes))
        .and_then(|size| size.checked_add(record.review.payload_bytes))
        .and_then(|size| size.checked_add(40))
        .ok_or(Code::Unverified)?;
    if record.core_bytes > CORE_BYTES as u64
        || file.metadata().map_err(super::storage)?.len() != size
    {
        return Err(Code::Unverified);
    }
    Ok(Reviewed { record, file })
}

impl Reviewed {
    pub(super) fn review(&self) -> &super::enrollment::CommitReview {
        &self.record.review
    }

    /// The signed bytes' length with `authority` after the core.
    pub(super) fn signed_bytes(&self, authority: &[u8]) -> u64 {
        self.record
            .core_bytes
            .saturating_add(authority.len() as u64)
    }

    /// The signed bytes, exactly the prepared core followed by the signer's
    /// `authority`, and the protected salt, length and payload.
    pub(super) fn load(mut self, authority: &[u8]) -> Result<Loaded, Code> {
        let core_bytes = usize::try_from(self.record.core_bytes).map_err(|_| Code::TooLarge)?;
        let opening_bytes =
            usize::try_from(self.record.review.payload_bytes + 40).map_err(|_| Code::TooLarge)?;
        let mut signed = Vec::new();
        signed
            .try_reserve_exact(core_bytes + authority.len())
            .map_err(|_| Code::LimitExceeded)?;
        signed.resize(core_bytes, 0);
        self.file
            .read_exact(&mut signed)
            .map_err(|_| Code::Unverified)?;
        if blake3::derive_key("nacre/local/prepared-commitment/v1", &signed) != self.record.prepared
        {
            return Err(Code::StaleReference);
        }
        let mut opening = Vec::new();
        opening
            .try_reserve_exact(opening_bytes)
            .map_err(|_| Code::LimitExceeded)?;
        opening.resize(opening_bytes, 0);
        let read = self.file.read_exact(&mut opening);
        let opening = Secret::from_owned(opening);
        read.map_err(|_| Code::Unverified)?;
        signed.extend_from_slice(authority);
        Ok((signed.into(), opening))
    }
}

fn code(error: commit::Error) -> Code {
    use commit::Error;
    match error {
        Error::Window => super::enrollment::window_passed(),
        Error::Scope => Code::WrongBranch,
        Error::Payload | Error::Edit(_) | Error::Wire(_) | Error::Terms => Code::Unverified,
        Error::Funds => Code::InsufficientFunds,
        Error::Registration(nacre_rules::admission::AdmissionError::Bounds) => Code::TooLarge,
        Error::Registration(_) => Code::Unverified,
        Error::StampAllowance
        | Error::StampExhausted
        | Error::WorkAllowance
        | Error::OpeningAllowance => Code::LimitExceeded,
        Error::Confirmation(_) => Code::PermissionDenied,
        Error::Randomness | Error::Unavailable | Error::Storage(_) => Code::Unavailable,
    }
}

#[cfg(test)]
pub(in crate::local) mod tests {
    use super::Code;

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
