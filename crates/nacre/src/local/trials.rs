//! Checked trial windows and signed commitment status.

use std::collections::BTreeMap;

use nacre_codec::Hash;
use nacre_order::node::Failure;
use nacre_order::node::ReadPin;
use nacre_order::{
    Trial,
    node::{ParentStatus, Select, TrainingResult},
};

use crate::training::commit::GroupBurn;
use crate::training::reveal::Decision;

use super::{
    branch::{at_value, read_code},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    manifest::schema::Code,
    registry::Start,
};

pub(super) fn parent_status(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let commit = input
        .get("commit")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let commit = blake3::Hash::from_hex(commit).map_err(|_| Code::InvalidArgument)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| read_code(&error))?;
    let status = pin
        .parent_status(*commit.as_bytes())
        .map_err(|error| read_code(&error))?;
    Ok(parent_value(&status))
}

pub(super) fn live_windows(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let codec = OperationCodec::new("chain/trials")?;
    let page = node.1.page_admitted(
        &intent.principal,
        &codec,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| {
            let starts = pin.trial_starts();
            let first = starts
                .start()
                .checked_add(offset)
                .ok_or(Code::StaleCursor)?;
            (first..=*starts.end())
                .take(count)
                .map(|start| {
                    pin.trial(start)
                        .map(deadline_value)
                        .map_err(|error| read_code(&error))
                })
                .collect()
        },
    )?;
    Ok(page.into_value())
}

pub(super) fn predicted_risk(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| read_code(&error))?;
    let attempts = input
        .get("attempts")
        .and_then(Value::as_array)
        .ok_or(Code::InvalidArgument)?;
    let mut links = BTreeMap::new();
    for row in attempts {
        let id = input_hash(row.get("commit"))?.ok_or(Code::InvalidArgument)?;
        let dependency = input_hash(row.get("depends_on"))?;
        if links
            .insert(id, dependency)
            .is_some_and(|old| old != dependency)
        {
            return Err(Code::InvalidArgument);
        }
    }
    let mut statuses = BTreeMap::new();
    let mut remaining = links.len() as u64;
    for id in links.keys() {
        match pin.registration(*id, &mut remaining) {
            Ok(status) => {
                statuses.insert(*id, status);
            }
            Err(Failure::NotFound | Failure::MissingData | Failure::Pending) => {}
            Err(error) => return Err(read_code(&error)),
        }
    }
    let proposal = input
        .get("proposed")
        .map(|proposal| {
            let start = field_number(proposal, "start")?;
            let uses = field_number(proposal, "uses")?;
            let structural = proposal
                .get("structural")
                .and_then(Value::as_bool)
                .ok_or(Code::InvalidArgument)?;
            let fee = pin
                .proposed_training_fee(start, uses.into(), structural)
                .map_err(|error| read_code(&error))?;
            Ok::<_, Code>(object([
                ("start", number(start)),
                ("burn_if_registered", number(fee)),
            ]))
        })
        .transpose()?;
    let later_starts = pin
        .parameters()
        .value(6, "TrialBlocks")
        .and_then(|blocks| blocks.checked_sub(1))
        .ok_or(Code::Unverified)?;
    group_value(
        pin.at(),
        &links,
        &statuses,
        input
            .get("complete")
            .and_then(Value::as_bool)
            .ok_or(Code::InvalidArgument)?,
        proposal,
        later_starts,
    )
}

fn input_hash(value: Option<&Value>) -> Result<Option<Hash>, Code> {
    match value {
        Some(Value::Null) => Ok(None),
        Some(Value::String(hex)) => blake3::Hash::from_hex(hex)
            .map(|id| Some(*id.as_bytes()))
            .map_err(|_| Code::InvalidArgument),
        _ => Err(Code::InvalidArgument),
    }
}

fn field_number(value: &Value, field: &str) -> Result<u64, Code> {
    value
        .get(field)
        .and_then(Value::as_str)
        .and_then(|value| value.parse().ok())
        .ok_or(Code::InvalidArgument)
}

fn group_value(
    at: nacre_order::node::At,
    links: &BTreeMap<Hash, Option<Hash>>,
    statuses: &BTreeMap<Hash, ParentStatus>,
    mut complete: bool,
    proposed: Option<Value>,
    later_starts: u128,
) -> Result<Value, Code> {
    let burns = GroupBurn::from_registrations(statuses.values()).ok_or(Code::LimitExceeded)?;
    let attempts = links
        .iter()
        .map(|(id, dependency)| {
            let status = statuses.get(id);
            let known = status.is_some_and(|status| match (status.due, dependency) {
                (None, None) => true,
                (Some(due), Some(parent)) => statuses
                    .get(parent)
                    .is_some_and(|parent| parent.registration.landing == due),
                _ => false,
            });
            complete &= known;
            object([
                ("commit", hash(*id)),
                ("depends_on", dependency.map_or(Value::Null, hash)),
                ("link_known", Value::Bool(known)),
                ("status", status.map_or(Value::Null, parent_value)),
            ])
        })
        .collect();
    Ok(object([
        ("at", at_value(at)),
        ("attempts", Value::Array(attempts)),
        ("coverage_complete", Value::Bool(complete)),
        ("known_live", number(burns.live)),
        ("registered_burn", number(burns.registered)),
        ("possible_burn", number(burns.possible)),
        ("mismatched_burn", number(burns.mismatch)),
        ("later_starts_per_path_bound", number(later_starts)),
        ("proposed", proposed.unwrap_or(Value::Null)),
    ]))
}

// Release status reads the model store and the training host.
pub(super) fn release_status(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let commit = input_hash(input.get("commit"))?.ok_or(Code::InvalidArgument)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| read_code(&error))?;
    let status = pin
        .registration(commit, &mut 1)
        .map_err(|error| read_code(&error))?;
    let decisions = node.5.disclosures(&intent.principal, commit)?;
    // The producer's own decision on this edit, while its parent is on this
    // branch (spec 05 Private measurements).
    let measured = node
        .5
        .edit_outcome(&intent.principal, commit)?
        .and_then(|(_, outcome)| outcome?.measured.as_ref())
        .filter(|row| pin.ancestor(row.at.height).is_ok_and(|at| at == row.at))
        .and_then(|row| {
            super::measured::decision(commit, row)
                .map(|decision| (decision, super::measured::repair_only(row)))
        });
    let delivery = |decision: &Decision| {
        let review = &decision.review;
        if super::training_host::released_missing(node, &pin, review)? {
            return Ok(ReleaseDelivery::Missing);
        }
        let direct = super::training_host::Landing::requires_direct_access(
            node,
            &pin,
            status.deadline.heights.a,
            review.signed_length,
            review.length,
        )?;
        Ok(if direct {
            ReleaseDelivery::Direct
        } else {
            ReleaseDelivery::Relay
        })
    };
    let measured = measured
        .as_ref()
        .map(|(decision, repair)| (decision, *repair));
    let mut value = release_value(&pin, &status, decisions, measured, delivery)?;
    // The principal's latest check-trial job on an opening of this
    // commitment, against the node's head (spec 13 §1.1, CheckTiming).
    if let Some((job, run)) = node.11.trials.latest(&intent.principal, commit) {
        let head = node
            .0
            .read(Select::Head)
            .map_err(|error| read_code(&error))?;
        let net = nacre_crypto::Net::new(intent.at.network, intent.at.fork)
            .map_err(|_| Code::Unverified)?;
        // A check whose own snapshot left the branch, or that is no longer
        // kept, adds no timing. The release status computed above still
        // answers. A direct jobs/status read keeps its branch check.
        let state = match node.7.state_label(&intent.principal, net, &node.0, job) {
            Ok(state) => Some(state),
            Err(Code::WrongBranch | Code::NotFound) => None,
            Err(code) => return Err(code),
        };
        if let Some(state) = state {
            let timing = run.value(job, state, &node.0, &head, super::training_host::clock()?)?;
            if let Value::Object(fields) = &mut value {
                fields.insert("check".into(), timing);
            }
        }
    }
    Ok(value)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ReleaseDelivery {
    Missing,
    Relay,
    Direct,
}

fn release_value<D>(
    pin: &ReadPin<'_, D>,
    status: &ParentStatus,
    decisions: &[Decision],
    measured: Option<(&nacre_order::node::LandingDecision, bool)>,
    delivery: impl FnOnce(&Decision) -> Result<ReleaseDelivery, Code>,
) -> Result<Value, Code> {
    let dates = status.deadline.heights;
    let latest = decisions.last();
    let draw_input = latest
        .filter(|_| dates.s <= pin.at().height)
        .map(|_| pin.ancestor(dates.s).map(|input| input.block_id))
        .transpose()
        .map_err(|error| read_code(&error))?;
    let draw_current = draw_input
        .zip(latest)
        .map(|(input, decision)| input == decision.review.input);
    let current = draw_input.and_then(|input| {
        decisions
            .iter()
            .rev()
            .find(|decision| decision.review.input == input)
    });
    // 13:924–929: a live decision on the current draw whose staged opening
    // is gone cannot land. It keeps the attempt and waits for the operator.
    let delivery = match current {
        Some(decision) if status.attempt == TrainingResult::Live => Some(delivery(decision)?),
        _ => None,
    };
    let next = pin.at().height.checked_add(1).ok_or(Code::Unverified)?;
    let mask = (status.occupied() && next >= dates.f)
        .then(|| pin.training_signal_mask(dates.a))
        .transpose()
        .map_err(|error| read_code(&error))?;
    let released_signals = current.map_or(0, |decision| decision.review.signals);
    let accepted = status.accepted.map(|accepted| accepted.accepted_position);
    if status.registration.expected.is_some() && accepted.is_some_and(|position| position != 0) {
        return Err(Code::Unverified);
    }
    let phase = match status.attempt {
        TrainingResult::Landed => "landed",
        TrainingResult::Forfeited => "forfeited",
        TrainingResult::Cancelled => "cancelled",
        TrainingResult::Live if delivery == Some(ReleaseDelivery::Missing) => "opening-missing",
        TrainingResult::Live if next < dates.f => "waiting-for-burial",
        TrainingResult::Live if status.link() == "parent-result" => "parent-result",
        TrainingResult::Live if current.is_none() && draw_current == Some(false) => "draw-changed",
        TrainingResult::Live if mask.is_some_and(|mask| released_signals & !mask != 0) => {
            "stale-signals"
        }
        TrainingResult::Live if next == dates.b => {
            match pin.check_training_release(dates.a, status.registration.id, 0, released_signals) {
                Ok(()) if delivery == Some(ReleaseDelivery::Direct) => "disclosed-direct-access",
                Ok(()) => "landing-parent",
                Err(Failure::Invalid(_) | Failure::Edit(nacre_edit::Error::Stale(_))) => "blocked",
                Err(error) => return Err(read_code(&error)),
            }
        }
        TrainingResult::Live if delivery == Some(ReleaseDelivery::Direct) => {
            "disclosed-direct-access"
        }
        TrainingResult::Live if status.registration.expected.is_some() => "awaiting-parent",
        TrainingResult::Live => "release-window",
    };
    Ok(object([
        ("registration", parent_value(status)),
        ("phase", Value::String(phase.into())),
        (
            "signal_mask",
            mask.map_or(Value::Null, |mask| Value::Integer(mask.into())),
        ),
        ("accepted_position", accepted.map_or(Value::Null, number)),
        ("fee", number(0)),
        ("disclosures", number(decisions.len())),
        (
            "latest",
            latest.map_or(Value::Null, |decision| {
                disclosure_value(decision, draw_current)
            }),
        ),
        (
            "measured",
            measured.map_or(Value::Null, |(decision, repair)| {
                super::measured::value(decision, repair)
            }),
        ),
    ]))
}

fn disclosure_value(decision: &Decision, draw_current: Option<bool>) -> Value {
    let review = decision.review;
    object([
        ("id", hash(review.opening)),
        ("seed", hash(review.seed)),
        ("view", hash(review.view)),
        ("draw", hash(review.draw)),
        ("input", hash(review.input)),
        (
            "current_input",
            draw_current.map_or(Value::Null, Value::Bool),
        ),
        ("expected", review.expected.map_or(Value::Null, hash)),
        ("rebase", Value::Bool(review.rebase)),
        ("signals", Value::Integer(review.signals.into())),
        ("checked_through", number(decision.checked_through)),
    ])
}

fn parent_value(status: &ParentStatus) -> Value {
    let registration = status.registration;
    let attempt = match status.attempt {
        TrainingResult::Live => "live",
        TrainingResult::Landed => "landed",
        TrainingResult::Forfeited => "forfeited",
        TrainingResult::Cancelled => "cancelled",
    };
    object([
        ("at", at_value(status.at.into())),
        ("commit", hash(registration.id)),
        ("deadline", deadline_value(status.deadline)),
        ("author", hash(registration.author)),
        ("payer", hash(registration.payer)),
        ("burn", number(registration.fee)),
        ("registered", number(registration.height)),
        ("expected", registration.expected.map_or(Value::Null, hash)),
        ("due", status.due.map_or(Value::Null, number)),
        (
            "observed",
            status
                .observed
                .map_or(Value::Null, |observed| at_value(observed.into())),
        ),
        (
            "actual",
            status
                .observed
                .map_or(Value::Null, |observed| hash(observed.point.model)),
        ),
        ("link", Value::String(status.link().into())),
        ("attempt", Value::String(attempt.into())),
        ("occupied", Value::Bool(status.occupied())),
    ])
}

pub(super) fn deadline_value(trial: Trial) -> Value {
    let t = trial.heights;
    object([
        ("anchor", hash(trial.anchor)),
        ("start", number(t.a)),
        ("trial", number(t.j)),
        ("seal", number(t.c)),
        ("draw_height", number(t.s)),
        ("first", number(t.f)),
        ("last", number(t.b)),
    ])
}

fn hash(bytes: [u8; 32]) -> Value {
    Value::String(blake3::Hash::from_bytes(bytes).to_hex().to_string())
}

fn number(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

#[cfg(test)]
#[test]
fn release_status_checks_the_disclosure_on_a_returning_branch() {
    crate::training::reveal::tests::with_registered_edit(|node, _, id| {
        let trial = node.read(Select::Head).unwrap().trial(1).unwrap();
        while node.tip().release.point.height < trial.heights.f - 1 {
            node.stage_fixture_payment(node.tip().release.block_id, [1; 32])
                .unwrap();
            node.follow([]).unwrap();
        }
        let pin = node.read(Select::Head).unwrap();
        let status = pin.registration(id, &mut 1).unwrap();
        let input = pin.ancestor(trial.heights.s).unwrap().block_id;
        let decision = |draw, input| Decision {
            review: crate::training::reveal::Review {
                commit: id,
                opening: draw,
                author: status.registration.author,
                seed: [3; 32],
                view: [4; 32],
                draw,
                input,
                payload: [5; 32],
                length: 10,
                signed_length: 20,
                signals: 0,
                landing: trial.heights.b,
                expected: None,
                rebase: false,
            },
            attempt: crate::training::reveal::Attempt {
                id: [6; 32],
                grant: [7; 32],
                job: id,
            },
            head: pin.at().block_id,
            checked_through: pin.at().height,
        };
        let current = decision([8; 32], input);
        let later = decision([9; 32], [10; 32]);
        let value = release_value(&pin, &status, &[current, later], None, |checked| {
            assert_eq!(checked.review, current.review);
            Ok(ReleaseDelivery::Missing)
        })
        .unwrap();
        assert_eq!(
            value.get("phase").and_then(Value::as_str),
            Some("opening-missing")
        );
        assert_eq!(
            value
                .get("latest")
                .and_then(|row| row.get("current_input"))
                .and_then(Value::as_bool),
            Some(false)
        );
        let direct = release_value(&pin, &status, &[current, later], None, |checked| {
            assert_eq!(checked.review, current.review);
            Ok(ReleaseDelivery::Direct)
        })
        .unwrap();
        assert_eq!(
            direct.get("phase").and_then(Value::as_str),
            Some("disclosed-direct-access")
        );
    });
}

#[cfg(test)]
mod tests;
pub(super) mod timing;
