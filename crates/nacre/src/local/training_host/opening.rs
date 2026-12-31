//! The opening a node builds and signs itself: `work/reveal` with `commit`
//! (spec 13 §2, spec 16 "Edit, claim and wallet review").
//!
//! For a commitment this node filed, the node reads the draw from its own
//! archive, generates the delay proof, derives the draw, takes the salt and
//! payload from its protected handoff and signs the opening with the
//! author's installed automation session (permission 49). It then
//! provisions the same three files an outside signer would: the signed
//! opening, its trial proof and the reviewed approval. The ordinary
//! `work/reveal` checks run on them unchanged.
//!
//! The opening is signed once per commitment and draw. Admission and the
//! execution recheck reuse the saved bytes. A delay proof too long to generate under the admission
//! lock is generated on its own thread; until it is ready the request is
//! refused as busy.

use std::{collections::BTreeMap, sync::Mutex};

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_crypto::{Net, SigningPurpose};
use nacre_order::{
    DelayProof, DrawInput, OrderParameters, TrialProof,
    node::{ReadPin, Select},
};
use serde::{Deserialize, Serialize};

use super::{
    Code, FilingTerms, Grant, Root,
    enrollment::{
        CommitReview, PROOF_BYTES, check_opening, protected_payload, read_protected, read_signed,
    },
    name, optional_json, private, read_code, released_missing, reveal_operation as reveal_op,
    storage,
};
use crate::{
    local::{
        capacity::{EditCapacity, payload_error, payload_size},
        codec::{Value, write_value},
        daemon::Node,
        objects::Reference,
        session::training,
    },
    training::{Allowance, commit as preparation, reveal as release},
};

pub(super) fn session_reveal_bytes(authority: nacre_ledger::AuthorityPolicy) -> Result<u64, Code> {
    Ok(nacre_rules::trials::RevealCore::BYTES as u64 + session_authority_bytes(authority)?)
}

pub(super) fn session_authority_bytes(
    authority: nacre_ledger::AuthorityPolicy,
) -> Result<u64, Code> {
    // The local session signer always uses one Hybrid witness and no initial
    // rule. The account ID and key ID are fixed-width on the wire.
    let tail = nacre_ledger::AuthorityContent {
        signer: nacre_ledger::Signer::Session { key_id: 0 },
        initial: None,
        proof: nacre_ledger::Proof::new(vec![nacre_crypto::Witness::Hybrid {
            ml_dsa: [0; 3309],
            ed25519: [0; 64],
        }])
        .map_err(|_| Code::Unverified)?,
    }
    .to_nbe(authority.caps)
    .map_err(|_| Code::Unavailable)?;
    Ok(tail.len() as u64)
}

/// A delay proof up to this many sequential hashes is generated inline.
const INLINE_STEPS: u64 = 1 << 20;
/// Delay proofs kept or generating at once, one per draw.
const DRAWS: usize = 4;

/// The node-signed opening of one commitment, as `work/reveal` names it.
pub(in crate::local) struct Signed {
    pub(in crate::local) commit: Hash,
    pub(in crate::local) opening: Reference,
    pub(in crate::local) payload: Reference,
}

/// The attempt effect of a `work/reveal` the node signs itself. No opening
/// exists before the node builds it, so the effect names the commitment.
pub(in crate::local) fn effect(commit: Hash) -> Hash {
    blake3::derive_key("nacre/local/node-signed-opening/v1", &commit)
}

/// The opening this node signed for a commitment on one draw.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Opened {
    opening: Hash,
    signed_length: u64,
    payload: Hash,
    length: u64,
    input: Hash,
    key_id: u32,
}

/// The approval provisioned with the signed opening, the shape
/// `work/reveal` reads for any opening.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    principal: String,
    grant: Hash,
    review: release::Review,
    device_millis: u64,
    work: u64,
    scratch: u64,
}

/// One atomic copy of the signed result, used to finish an interrupted first
/// publication. Once staged, all three staged files must remain intact.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SignedOpening {
    approval: Approval,
    budget: Hash,
    key_id: u32,
    signed: Vec<u8>,
    proof: Vec<u8>,
}

pub(super) struct Request<'a> {
    pub(super) net: Net,
    pub(super) commit: Hash,
    pub(super) budget: &'a Value,
}

/// Build, sign and provision the opening of `commit` for `owner`, or reuse
/// the one already signed on the current draw.
pub(super) fn provision(
    node: &Node,
    owner: &str,
    grant: &Grant,
    pin: &ReadPin<'_>,
    request: Request<'_>,
) -> Result<Signed, Code> {
    let Request {
        net,
        commit,
        budget,
    } = request;
    let root = node.13.root()?;
    // Only a commitment this node filed for the principal's grant.
    let review: CommitReview =
        optional_json(root, &name("commit", commit, "json"), 4096)?.ok_or(Code::NotFound)?;
    if review.principal != owner
        || review.grant != grant.filing
        || review.opening_millis > grant.device_millis
    {
        return Err(Code::PermissionDenied);
    }
    match (grant.teacher_build.is_some(), review.teacher) {
        (true, Some(teacher)) if teacher.signed == commit && teacher.binding.authority(grant) => {}
        (false, None) => {}
        _ => return Err(Code::PermissionDenied),
    }
    let start = review.start;
    // The registration, the trial and the draw input on this branch.
    let checked =
        release::Checked::read(&node.0, start, commit, &mut 2).map_err(reveal_op::code)?;
    let trial = pin.trial(start).map_err(|error| read_code(&error))?;
    if review.teacher.is_some() {
        let next = pin.at().height.checked_add(1).ok_or(Code::Expired)?;
        if next < trial.heights.f {
            return Err(Code::MissingData);
        }
        if next > trial.heights.b || next >= grant.expiry {
            return Err(Code::Expired);
        }
    }
    if pin.at().height < trial.heights.s {
        return Err(Code::MissingData);
    }
    let draw_at = pin
        .ancestor(trial.heights.s)
        .map_err(|error| read_code(&error))?;
    let decisions = node.5.disclosures(owner, commit)?;
    if let Some(decision) = decisions
        .iter()
        .find(|decision| decision.review.input == draw_at.block_id)
    {
        return disclosed(node, pin, decision, grant);
    }
    let payload = Reference::declared("EditPayload", review.payload_bytes, review.payload)?;
    let capacity = EditCapacity::read(pin, start)?;
    let wire = capacity.wire;
    let (registered, commitment) = pin
        .signed_training_registration(start, commit)
        .map_err(|error| read_code(&error))?;
    let raw = read_signed(
        root,
        "signed",
        commit,
        registered.len() as u64,
        wire.commitment_bytes,
        HashContext::Commit,
    )?;
    let (core, declaration, core_bytes) =
        release::decode_registration(&raw, &wire.edit).map_err(reveal_op::code)?;
    if let Some(expected) =
        crate::local::training_keys::install::training_id(&node.2, grant.account)?
    {
        crate::local::training_keys::install::managed(
            node,
            pin,
            owner,
            grant.account,
            expected,
            false,
        )?
        .ok_or(Code::PermissionDenied)?;
        training::check_tail(&raw[core_bytes.len()..], expected, wire.authority)?;
        if grant.expiry <= trial.heights.b {
            return Err(Code::PermissionDenied);
        }
    }
    let context = nacre_rules::trials::TrainingContext {
        net: (draw_at.network, draw_at.fork),
        anchor: trial.anchor,
        start,
        trial: trial.heights.j,
    };
    if core.author != grant.account || core.context != context {
        return Err(Code::StaleReference);
    }
    if let Some(teacher) = review.teacher
        && (teacher.binding.terms()
            != FilingTerms::from_core(&core, commitment.repair_only().unwrap_or_default())
            || teacher.binding.rebase() != declaration.rebase
            || core.bounty != commitment.bounty())
    {
        return Err(Code::StaleReference);
    }
    let anchor = node
        .0
        .read_on(pin.snapshot(), Select::Height(start - 1))
        .map_err(|error| read_code(&error))?;
    let parameters =
        OrderParameters::from_checked(anchor.parameters()).map_err(|_| Code::Unverified)?;
    let input_at = DrawInput {
        network: draw_at.network,
        fork: draw_at.fork,
        s: draw_at.height,
        block_id: draw_at.block_id,
    };
    let (delay, seed) = delay_proof(input_at, parameters)?;
    let view = pin
        .training_view(trial)
        .map_err(|error| read_code(&error))?;
    let draw = view.draw(seed).map_err(|_| Code::Unverified)?.hash();
    if let Some(decision) = decisions
        .iter()
        .find(|decision| decision.review.draw == draw)
    {
        return disclosed(node, pin, decision, grant);
    }
    let legacy = optional_json::<Opened>(root, &name("opened", commit, "json"), 4096)?;
    if let Some(opened) = legacy
        .as_ref()
        .filter(|opened| opened.input == draw_at.block_id)
    {
        if review.teacher.is_some() {
            return Err(Code::FilingUnconfirmed);
        }
        check_saved_key(pin, grant.account, opened.key_id, trial.heights.b)?;
        if (opened.payload, opened.length) != (review.payload, review.payload_bytes) {
            return Err(Code::Unverified);
        }
        let signed = read_signed(
            root,
            "opening",
            opened.opening,
            opened.signed_length,
            wire.authority.reveal_bytes as u128,
            HashContext::Reveal,
        )?;
        let signed_core = super::reveal_core(pin, &signed)?;
        if (signed_core.commit, signed_core.payload, signed_core.length)
            != (commit, review.payload, review.payload_bytes)
        {
            return Err(Code::Unverified);
        }
        return Ok(Signed {
            commit,
            opening: Reference::declared("Reveal", opened.signed_length, opened.opening)?,
            payload,
        });
    }
    let mut budget_bytes = Vec::new();
    write_value(&mut budget_bytes, budget, 0).map_err(|_| Code::InvalidArgument)?;
    let budget = *blake3::hash(&budget_bytes).as_bytes();
    let binding = blake3::derive_key("nacre/local/opening-intent/v1", &[commit, draw].concat());
    let result_file = name("opening-result", binding, "json");
    let result_bytes = (wire.authority.reveal_bytes as u64)
        .checked_add(PROOF_BYTES)
        .and_then(|bytes| bytes.checked_mul(4))
        .and_then(|bytes| bytes.checked_add(8192))
        .ok_or(Code::Unavailable)?;
    if let Some(saved) = optional_json::<SignedOpening>(root, &result_file, result_bytes)? {
        let opened = saved.approval.review;
        if (opened.commit, opened.draw, opened.input) != (commit, draw, draw_at.block_id)
            || (opened.payload, opened.length) != (review.payload, review.payload_bytes)
            || saved.approval.principal != owner
            || saved.approval.grant != grant.filing
            || saved.budget != budget
        {
            return Err(Code::PermissionDenied);
        }
        let signed_core = super::reveal_core(pin, &saved.signed)?;
        if (signed_core.commit, signed_core.payload, signed_core.length)
            != (commit, review.payload, review.payload_bytes)
        {
            return Err(Code::Unverified);
        }
        check_saved_key(pin, grant.account, saved.key_id, trial.heights.b)?;
        let opening = stage(root, binding, &saved)?;
        return Ok(Signed {
            commit,
            opening,
            payload,
        });
    }
    if legacy.is_some() {
        // The earlier single-entry cache leaves prior unsigned attempts
        // and signed results on other draws indistinguishable.
        return Err(Code::FilingUnconfirmed);
    }

    let protected_bytes = payload_size(review.payload_bytes, &capacity.landing, 0, 0)?;
    let workspace = preparation::payload_workspace(review.payload_bytes, &capacity.landing)
        .map_err(payload_error)?
        .checked_add(protected_bytes)
        .ok_or(Code::LimitExceeded)?;
    let configured = private::duty_memory_limit(&node.2)?;
    let _memory =
        private::reserve_edit_memory(workspace, configured).map_err(private::edit_io_code)?;
    let protected = reopen_protected(root, commit, review.payload, review.payload_bytes)?;
    node.5
        .review_edit(owner, commit, review.payload_bytes, |_, material| {
            if material != protected.expose() {
                return Err(Code::Unverified);
            }
            Ok(())
        })?;
    check_opening(
        &core,
        wire.authority.training_version,
        wire.authority.safety,
        protected.expose(),
        &review,
    )?;
    let salt: Hash = protected.expose()[..32]
        .try_into()
        .map_err(|_| Code::Unverified)?;

    let memory = nacre_host::available_memory().map_err(|_| Code::Unavailable)? / 8;
    let mut allowance = Allowance {
        work: memory,
        scratch: memory,
    };
    checked
        .assign(
            draw_at,
            view,
            Some(&TrialProof {
                anchor: trial.anchor,
                start,
                trial: trial.heights.j,
                draw_height: draw_at.height,
                draw_block: draw_at.block_id,
                seed,
                delay: delay.clone(),
            }),
            &mut allowance,
        )
        .map_err(reveal_op::code)?;
    let raw_payload = protected_payload(protected.expose(), review.payload_bytes, review.payload)?;
    let applied =
        nacre_edit::EditPayload::read_sized(raw_payload, review.payload_bytes, &capacity.landing)
            .and_then(|payload| payload.declaration(start - 1, &capacity.landing))
            .map_err(payload_error)?;
    if applied != declaration {
        return Err(Code::Unverified);
    }
    if pin.at().height.checked_add(1) == Some(trial.heights.b) {
        pin.check_training_release(start, commit, 0, 0)
            .map_err(|error| read_code(&error))?;
    }
    let signer = training::installed_through(
        node,
        pin,
        net,
        &grant.principal,
        grant.account,
        &[training::OPEN],
        (trial.heights.b, 0),
    )?;
    let opening = nacre_rules::trials::RevealCore {
        context,
        commit,
        author: grant.account,
        draw,
        salt,
        payload: review.payload,
        length: review.payload_bytes,
        signals: 0,
    };
    let signed_length = session_reveal_bytes(wire.authority)?;
    let direct = super::super::relay::opening_bytes(
        signed_length,
        delay.ends().len() as u64,
        opening.length,
    )
    .is_err();
    super::enrollment::require_route(
        node,
        pin,
        start,
        (registered.len() as u64, opening.length),
        direct,
        commitment.repair_only().unwrap_or_default(),
    )?;
    private::check_edit_disk(root, &first_opening_files(result_bytes, signed_length))
        .map_err(private::edit_io_code)?;
    let mut signed = if wire.authority.safety {
        nacre_rules::pledged_reveal_wire(opening)
    } else {
        opening.wire_for(wire.authority.training_version)
    };
    reserve(root, &name("opening-intent", binding, "json"), &budget)?;
    signed.extend(signer.sign(SigningPurpose::RevealSign, &signed, wire.authority.caps)?);
    if signed.len() as u64 != signed_length {
        return Err(Code::Unverified);
    }
    let id = h(HashContext::Reveal, &signed);

    let mut proof = Vec::new();
    trial.anchor.encode(&mut proof);
    start.encode(&mut proof);
    trial.heights.j.encode(&mut proof);
    draw_at.height.encode(&mut proof);
    draw_at.block_id.encode(&mut proof);
    seed.encode(&mut proof);
    delay.encode(&mut proof);
    let approval = Approval {
        principal: owner.into(),
        grant: grant.filing,
        review: release::Review {
            commit,
            opening: id,
            author: grant.account,
            seed,
            view: view.view().hash(),
            draw,
            input: draw_at.block_id,
            payload: review.payload,
            length: review.payload_bytes,
            signed_length: signed.len() as u64,
            signals: 0,
            landing: trial.heights.b,
            expected: core.expected,
            rebase: declaration.rebase,
        },
        // The operator's reviewed per-opening device allowance. The node
        // bounds the checks by its own memory only.
        device_millis: review.opening_millis,
        work: u64::MAX,
        scratch: u64::MAX,
    };
    let saved = SignedOpening {
        approval,
        budget,
        key_id: signer.key_id(),
        signed,
        proof,
    };
    let json =
        nacre_crypto::Secret::from_owned(serde_json::to_vec(&saved).map_err(|_| Code::Internal)?);
    private::publish_new_durable(root, &result_file, json.expose()).map_err(storage)?;
    Ok(Signed {
        commit,
        opening: stage(root, binding, &saved)?,
        payload,
    })
}

pub(super) fn reopen_protected(
    root: &Root,
    commit: Hash,
    payload: Hash,
    signed_length: u64,
) -> Result<nacre_crypto::Secret<Vec<u8>>, Code> {
    let length = preparation::protected_length(signed_length).map_err(payload_error)?;
    let protected = read_protected(root, commit, length)?;
    protected_payload(protected.expose(), signed_length, payload)?;
    Ok(protected)
}

fn disclosed(
    node: &Node,
    pin: &ReadPin<'_>,
    decision: &release::Decision,
    grant: &Grant,
) -> Result<Signed, Code> {
    if decision.attempt.grant != grant.filing {
        return Err(Code::PermissionDenied);
    }
    if released_missing(node, pin, &decision.review)? {
        return Err(Code::MissingData);
    }
    Err(Code::FilingInProgress)
}

fn check_saved_key(pin: &ReadPin<'_>, author: Hash, key_id: u32, landing: u64) -> Result<(), Code> {
    let ledger = pin.ledger().ledger();
    let account = ledger
        .account(author)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    let session = ledger
        .session(author, key_id)
        .map_err(|_| Code::Unverified)?
        .ok_or(Code::PermissionDenied)?;
    if account.auth.is_none()
        || session.epoch != account.auth_epoch
        || session.grant.co_key.is_some()
        || session.grant.expiry_height <= landing
        || !session.grant.permits(training::OPEN)
    {
        return Err(Code::PermissionDenied);
    }
    Ok(())
}

fn reserve(root: &Root, file: &str, contents: &[u8]) -> Result<(), Code> {
    private::publish_new_durable(root, file, contents).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Code::FilingUnconfirmed
        } else {
            storage(error)
        }
    })
}

fn first_opening_files(result: u64, signed: u64) -> [u64; 6] {
    [
        size_of::<Hash>() as u64,
        result,
        signed,
        PROOF_BYTES,
        8192,
        4096,
    ]
}

#[cfg(test)]
#[test]
fn first_opening_reserves_every_publication() {
    assert_eq!(
        first_opening_files(16384, 3615),
        [32, 16384, 3615, PROOF_BYTES, 8192, 4096]
    );
}

#[cfg(test)]
#[test]
fn opening_staging_recovers_interrupted_publication_and_refuses_missing_staged_bytes() {
    assert_eq!(
        session_reveal_bytes(nacre_ledger::AuthorityPolicy::default()),
        Ok(3615),
    );
    let data = crate::training::enroll::tests::Scratch::new();
    let root = Root::approve_data(data.0.to_str().unwrap()).unwrap();
    let signed = vec![3; 32];
    let id = h(HashContext::Reveal, &signed);
    let saved = SignedOpening {
        approval: Approval {
            principal: "operator".into(),
            grant: [1; 32],
            review: release::Review {
                commit: [2; 32],
                author: [3; 32],
                opening: id,
                seed: [4; 32],
                view: [5; 32],
                draw: [6; 32],
                input: [7; 32],
                payload: [8; 32],
                length: 10,
                signed_length: signed.len() as u64,
                signals: 0,
                landing: 19,
                expected: None,
                rebase: false,
            },
            device_millis: 100,
            work: 100,
            scratch: 100,
        },
        budget: [9; 32],
        key_id: 1,
        signed,
        proof: vec![0; 32],
    };
    let binding = [10; 32];
    let intent = name("opening-intent", binding, "json");
    reserve(&root, &intent, &saved.budget).unwrap();
    assert_eq!(
        reserve(&root, &intent, &saved.budget),
        Err(Code::FilingUnconfirmed)
    );
    private::publish_new_durable(&root, &name("opening", id, "nbe"), &saved.signed).unwrap();
    assert_eq!(stage(&root, binding, &saved).unwrap().id(), id);
    assert_eq!(stage(&root, binding, &saved).unwrap().id(), id);
    private::remove(&root, &name("proof", id, "nbe")).unwrap();
    assert!(matches!(
        stage(&root, binding, &saved),
        Err(Code::MissingData)
    ));
}

fn stage(root: &Root, binding: Hash, saved: &SignedOpening) -> Result<Reference, Code> {
    let review = saved.approval.review;
    let approval = serde_json::to_vec(&saved.approval).map_err(|_| Code::Internal)?;
    if saved.signed.len() as u64 != review.signed_length
        || h(HashContext::Reveal, &saved.signed) != review.opening
    {
        return Err(Code::Unverified);
    }
    let marker = name("opening-staged", binding, "json");
    let staged = optional_json::<Hash>(root, &marker, 4096)?;
    if staged.is_some_and(|id| id != review.opening) {
        return Err(Code::Unverified);
    }
    for (prefix, extension, bytes) in [
        ("opening", "nbe", saved.signed.as_slice()),
        ("proof", "nbe", saved.proof.as_slice()),
        ("reveal", "json", approval.as_slice()),
    ] {
        let file = name(prefix, review.opening, extension);
        match private::read(root, &file, bytes.len() as u64) {
            Ok(actual) if actual == bytes => {}
            Ok(_) => return Err(Code::Unverified),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && staged.is_none() => {
                private::publish_new_durable(root, &file, bytes).map_err(storage)?;
            }
            Err(error) => return Err(storage(error)),
        }
    }
    if staged.is_none() {
        let json = serde_json::to_vec(&review.opening).map_err(|_| Code::Internal)?;
        private::publish_new_durable(root, &marker, &json).map_err(storage)?;
    }
    Reference::declared("Reveal", review.signed_length, review.opening)
}

/// The proof state of one draw.
enum Draw {
    Generating,
    Ready(DelayProof, Hash),
    Failed,
}

type Key = (DrawInput, (usize, u64));

/// The delay proofs generated or generating, oldest draw first.
static PROOFS: Mutex<BTreeMap<(u64, Hash), (Key, Draw)>> = Mutex::new(BTreeMap::new());

/// The delay proof and seed of `input`. A short one is generated here; a
/// long one on its own thread, refused as busy until it is ready.
fn delay_proof(input: DrawInput, parameters: OrderParameters) -> Result<(DelayProof, Hash), Code> {
    let dimensions = DelayProof::dimensions(&parameters);
    if (dimensions.0 as u64).saturating_mul(dimensions.1) <= INLINE_STEPS {
        let (proof, seed) =
            DelayProof::generate(&input, &parameters).map_err(|_| Code::Unverified)?;
        return Ok((proof, seed.hash()));
    }
    let slot = (input.s, input.block_id);
    let key = (input, dimensions);
    let mut proofs = PROOFS.lock().map_err(|_| Code::Internal)?;
    match proofs.get(&slot) {
        Some((saved, Draw::Ready(proof, seed))) if *saved == key => {
            return Ok((proof.clone(), *seed));
        }
        Some((saved, Draw::Generating)) if *saved == key => {
            return Err(pending());
        }
        Some((saved, Draw::Failed)) if *saved == key => return Err(Code::Unverified),
        _ => {}
    }
    if proofs.len() >= DRAWS {
        // Evict the oldest finished draw; with every slot generating, wait.
        let oldest = proofs
            .iter()
            .find(|(_, (_, draw))| !matches!(draw, Draw::Generating))
            .map(|(slot, _)| *slot)
            .ok_or_else(pending)?;
        proofs.remove(&oldest);
    }
    proofs.insert(slot, (key, Draw::Generating));
    drop(proofs);
    let started = std::thread::Builder::new()
        .name("nacre-draw-proof".into())
        .spawn(move || {
            let draw = match DelayProof::generate(&input, &parameters) {
                Ok((proof, seed)) => Draw::Ready(proof, seed.hash()),
                Err(_) => Draw::Failed,
            };
            if let Ok(mut proofs) = PROOFS.lock()
                && let Some(entry) = proofs.get_mut(&slot)
                && entry.0 == key
            {
                entry.1 = draw;
            }
        });
    if started.is_err() {
        if let Ok(mut proofs) = PROOFS.lock() {
            proofs.remove(&slot);
        }
        return Err(Code::Unavailable);
    }
    Err(pending())
}

fn pending() -> Code {
    crate::failure::Failure::Refused(crate::failure::RefusalReason::DrawProofPending).request_code()
}
