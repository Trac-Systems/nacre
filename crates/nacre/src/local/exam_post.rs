//! Private draft preparation and checked exam filing state.

use std::{path::Path, process::ExitCode};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash};
use nacre_ledger::{EXAM_POST_BYTES, ExamOpen, ExamSeal};
use nacre_order::node::{Coordinator, ReadPin, Select};

use crate::{failure::Failure, status::Objects};

use super::{
    agent::checked_exam_post,
    cli::with_wallet_archive,
    codec::Value,
    daemon::{object, startup_failure},
    human_tx::{hex, report},
    launcher::{Launcher, RootKind, approved},
    manifest::schema::Code,
    private,
    wallet_reads::hash,
};

pub(super) fn prepare(data: Option<&Path>, input: &Value, json: bool) -> Result<ExitCode, Failure> {
    super::exam_pause::check(super::exam_pause::paused(), None)?;
    let candidate = hash(input, "candidate")?;
    let launcher = approved(data)?;
    let result = with_wallet_archive(&launcher, |node, same_archive| {
        if node.conflict().is_some() {
            return Err(Code::Unverified.into());
        }
        let pin = node.read(Select::Head).map_err(startup_failure)?;
        let mut salt = [0; 32];
        getrandom::fill(&mut salt).map_err(|_| Code::Unavailable)?;
        let action = checked_action(&launcher, &pin, candidate, salt)?;
        let post = ExamOpen::from_action(&action).map_err(|_| Code::Unverified)?;
        verify(node, &pin, &post)?;
        let terms = post.terms();
        same_archive()?;
        let root = launcher
            .root(RootKind::Data)?
            .exam_drafts()
            .map_err(Failure::input_io)?;
        let name = hex(terms.digest);
        publish_draft(&root, &name, &candidate, &action[33..]).map_err(Failure::input_io)?;
        let mut seal = vec![56];
        terms.encode(&mut seal);
        Ok(object([
            ("action", Value::String(URL_SAFE_NO_PAD.encode(seal))),
            ("digest", Value::String(name)),
            ("length", Value::String(post.length.to_string())),
            ("deposit", Value::String(terms.deposit.to_string())),
        ]))
    })?;
    report(&result, "ExamPrepared", json)
}

/// Publish the draft (candidate, then the posted bytes) under its digest,
/// replacing an earlier draft of the same name in one rename.
#[cfg(unix)]
fn publish_draft(
    root: &super::roots::Root,
    name: &str,
    candidate: &[u8],
    post: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;

    private::publish_durable(
        root,
        &format!("staging-{name}"),
        name,
        |file| {
            file.write_all(candidate)?;
            file.write_all(post)
        },
        |_| {},
    )
}

#[cfg(windows)]
fn publish_draft(
    root: &super::roots::Root,
    name: &str,
    candidate: &[u8],
    post: &[u8],
) -> std::io::Result<()> {
    let mut draft = Vec::new();
    draft
        .try_reserve_exact(candidate.len() + post.len())
        .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
    draft.extend_from_slice(candidate);
    draft.extend_from_slice(post);
    private::replace_durable(root, name, &draft)
}

fn checked_action(
    launcher: &Launcher,
    pin: &ReadPin<'_>,
    candidate: Hash,
    salt: Hash,
) -> Result<Vec<u8>, Failure> {
    let mut action = tagged([0; 32]);
    action.extend_from_slice(&checked_exam_post(launcher, candidate, base(pin), salt)?);
    let funded = deposit(pin, action.len())?;
    let len = action.len();
    action[len - 16..].copy_from_slice(&funded.to_le_bytes());
    Ok(action)
}

pub(super) fn draft(launcher: &Launcher, terms: ExamSeal, seal: Hash) -> Result<Vec<u8>, Failure> {
    let root = launcher
        .root(RootKind::Data)?
        .exam_drafts()
        .map_err(Failure::input_io)?;
    let bytes = private::read(&root, &hex(terms.digest), EXAM_POST_BYTES as u64)
        .map_err(Failure::input_io)?;
    let mut action = tagged(seal);
    action.extend_from_slice(bytes.get(32..).ok_or(Code::Unverified)?);
    let post = ExamOpen::from_action(&action).map_err(|_| Code::Unverified)?;
    if post.terms() != terms {
        return Err(Code::StaleReference.into());
    }
    Ok(action)
}

pub(super) fn recheck_draft(
    launcher: &Launcher,
    node: &Coordinator<Objects>,
    pin: &ReadPin<'_>,
    terms: ExamSeal,
    action: &[u8],
    sealed: bool,
) -> Result<(), Failure> {
    let root = launcher
        .root(RootKind::Data)?
        .exam_drafts()
        .map_err(Failure::input_io)?;
    let bytes = private::read(&root, &hex(terms.digest), EXAM_POST_BYTES as u64)
        .map_err(Failure::input_io)?;
    let candidate = bytes
        .get(..32)
        .ok_or(Code::Unverified)?
        .try_into()
        .map_err(|_| Code::Unverified)?;
    let salt = action
        .get(33..65)
        .ok_or(Code::Unverified)?
        .try_into()
        .map_err(|_| Code::Unverified)?;
    let mut current = checked_action(launcher, pin, candidate, salt)?;
    if sealed {
        let len = current.len();
        current[len - 16..].copy_from_slice(&terms.deposit.to_le_bytes());
    }
    if current[33..] != action[33..] || bytes[32..] != action[33..] {
        return Err(Code::StaleReference.into());
    }
    let post = ExamOpen::from_action(action).map_err(|_| Code::Unverified)?;
    if post.terms() != terms {
        return Err(Code::StaleReference.into());
    }
    verify(node, pin, &post)
}

fn tagged(seal: Hash) -> Vec<u8> {
    let mut action = vec![57];
    seal.encode(&mut action);
    action
}

fn verify(node: &Coordinator<Objects>, pin: &ReadPin<'_>, post: &ExamOpen) -> Result<(), Failure> {
    if !node
        .verify_exam_candidate(pin.snapshot(), post)
        .map_err(startup_failure)?
    {
        return Err(Code::Unverified.into());
    }
    Ok(())
}

pub(super) fn base(pin: &ReadPin<'_>) -> Hash {
    pin.header()
        .map_or(pin.genesis().pool, |header| header.pool)
}

/// ExamDeposit plus d x L, with d the first-use rate at the pinned base rate.
pub(super) fn deposit(pin: &ReadPin<'_>, length: usize) -> Result<u128, Code> {
    let price = nacre_ledger::first_use_deposit_rate(pin.ledger().state().base_rate)
        .map_err(|_| Code::LimitExceeded)?;
    let fixed = pin
        .parameters()
        .value(8, "ExamDeposit")
        .ok_or(Code::Unverified)?;
    price
        .checked_mul(length as u128)
        .and_then(|amount| amount.checked_add(fixed))
        .ok_or(Code::LimitExceeded)
}

mod reconcile;
pub(super) use reconcile::{posts, reconcile, status};
