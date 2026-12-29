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
//! The opening is signed once per draw and key: admission and the execution
//! recheck reuse it, and a new draw on another branch or another installed
//! key signs again. A delay proof too long to generate under the admission
//! lock is generated on its own thread; until it is ready the request is
//! refused as busy.

use std::{collections::BTreeMap, sync::Mutex};

use nacre_codec::{Encode, Hash, HashContext, h};
use nacre_crypto::{Net, SigningPurpose};
use nacre_order::{
    DelayProof, DrawInput, OrderParameters,
    node::{ReadPin, Select},
};
use serde::{Deserialize, Serialize};

use super::{
    Code, Grant, MAX_INPUT, Root, enrollment::CommitReview, input, name, optional_json, private,
    read_code, reveal_operation as reveal_op, storage,
};
use crate::{
    local::{daemon::Node, objects::Reference, session::training},
    training::reveal as release,
};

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
#[derive(Serialize)]
struct Approval<'a> {
    principal: &'a str,
    grant: Hash,
    review: release::Review,
    device_millis: u64,
    work: u64,
    scratch: u64,
}

/// Build, sign and provision the opening of `commit` for `owner`, or reuse
/// the one already signed on the current draw.
pub(super) fn provision(
    node: &Node,
    owner: &str,
    grant: &Grant,
    pin: &ReadPin<'_>,
    net: Net,
    commit: Hash,
) -> Result<Signed, Code> {
    let root = node.13.root()?;
    // Only a commitment this node filed for the principal's grant.
    let review: CommitReview =
        optional_json(root, &name("commit", commit, "json"), 4096)?.ok_or(Code::NotFound)?;
    if review.principal != owner || review.grant != grant.filing {
        return Err(Code::PermissionDenied);
    }
    let start = review.start;
    // The registration, the trial and the draw input on this branch.
    release::Checked::read(&node.0, start, commit, &mut 2).map_err(reveal_op::code)?;
    let trial = pin.trial(start).map_err(|error| read_code(&error))?;
    if pin.at().height < trial.heights.s {
        return Err(Code::MissingData);
    }
    let draw_at = pin
        .ancestor(trial.heights.s)
        .map_err(|error| read_code(&error))?;
    let payload = Reference::declared("EditPayload", review.payload_bytes, review.payload)?;
    // A reused opening must still carry the installed key's signature.
    let signer = training::installed(node, pin, net, grant.account, &[training::OPEN])?;
    if let Some(opened) = optional_json::<Opened>(root, &name("opened", commit, "json"), 4096)?
        && (opened.input, opened.key_id) == (draw_at.block_id, signer.key_id())
        && (opened.payload, opened.length) == (review.payload, review.payload_bytes)
        && input(root, "opening", opened.opening, opened.signed_length)
            .is_ok_and(|signed| h(HashContext::Reveal, &signed) == opened.opening)
    {
        return Ok(Signed {
            commit,
            opening: Reference::declared("Reveal", opened.signed_length, opened.opening)?,
            payload,
        });
    }
    let raw = private::read(root, &name("signed", commit, "nbe"), MAX_INPUT).map_err(storage)?;
    if h(HashContext::Commit, &raw) != commit {
        return Err(Code::Unverified);
    }
    let wire = pin
        .training_wire(start)
        .map_err(|error| read_code(&error))?;
    let (core, declaration, _) =
        release::decode_registration(&raw, &wire.edit).map_err(reveal_op::code)?;
    let context = nacre_rules::trials::TrainingContext {
        net: (draw_at.network, draw_at.fork),
        anchor: trial.anchor,
        start,
        trial: trial.heights.j,
    };
    if core.author != grant.account || core.context != context {
        return Err(Code::StaleReference);
    }
    let protected = nacre_crypto::Secret::from_owned(input(
        root,
        "protected",
        commit,
        review.payload_bytes + 40,
    )?);
    let salt: Hash = protected
        .expose()
        .get(..32)
        .and_then(|salt| salt.try_into().ok())
        .ok_or(Code::Unverified)?;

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
    let opening = nacre_rules::trials::RevealCore {
        context,
        commit,
        author: grant.account,
        draw,
        salt,
        payload: review.payload,
        length: review.payload_bytes,
        // Upgrade signals stay the person's decision.
        signals: 0,
    };
    let mut signed = if wire.authority.safety {
        nacre_rules::pledged_reveal_wire(opening)
    } else {
        opening.wire_for(wire.authority.training_version)
    };
    signed.extend(signer.sign(SigningPurpose::RevealSign, &signed, wire.authority.caps)?);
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
        principal: owner,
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
    let json = serde_json::to_vec(&approval).map_err(|_| Code::Internal)?;
    write(root, &name("opening", id, "nbe"), &signed)?;
    write(root, &name("proof", id, "nbe"), &proof)?;
    write(root, &name("reveal", id, "json"), &json)?;
    let opened = Opened {
        opening: id,
        signed_length: signed.len() as u64,
        payload: review.payload,
        length: review.payload_bytes,
        input: draw_at.block_id,
        key_id: signer.key_id(),
    };
    let json = serde_json::to_vec(&opened).map_err(|_| Code::Internal)?;
    write(root, &name("opened", commit, "json"), &json)?;
    Ok(Signed {
        commit,
        opening: Reference::declared("Reveal", signed.len() as u64, id)?,
        payload,
    })
}

fn write(root: &Root, name: &str, bytes: &[u8]) -> Result<(), Code> {
    private::replace_durable(root, name, bytes).map_err(storage)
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
