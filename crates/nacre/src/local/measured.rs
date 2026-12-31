//! The producer's landing decision as the contributor's private measurement
//! (spec 05 Private measurements).
//!
//! The producer persists the decision it reached for a released edit. The
//! local dry run reports the decision it reached the same way. Both render
//! here, so `work/results`, `work/release-status` and `work/check-trial` use
//! the same plain names. Nothing here decides: refusal order, guard names
//! and margins come from the producer's own decision type.

use nacre_codec::Hash;
use nacre_order::node::{At, GuardResult, LandingDecision, LandingRefusal, RowTally};

use super::{
    branch::at_value,
    codec::Value,
    daemon::object,
    obligations::{MeasuredDecision, MeasuredGuard, MeasuredOutcome},
};

/// One Metric row: point, name, signed value and unit.
pub(super) type Metric = (At, String, i128, &'static str);

/// The stored form of one decision.
pub(super) fn measured(decision: &LandingDecision, repair_only: bool) -> MeasuredOutcome {
    MeasuredOutcome {
        at: decision.parent,
        gain: decision.gain,
        standard_error: Some(decision.standard_error),
        wins: decision.tally.wins,
        losses: decision.tally.losses,
        ties: decision.tally.ties,
        decision: Some(MeasuredDecision {
            draw: decision.draw,
            parent_model: decision.models[0],
            child_model: decision.models[1],
            floor: decision.floor.to_string(),
            z_score: decision.z_score.to_string(),
            required_gain: decision.required_gain.to_string(),
            gain_pass: decision.gain_pass,
            guards_pass: decision.guards_pass,
            guards: decision
                .guards
                .iter()
                .map(|guard| MeasuredGuard {
                    kind: guard.kind,
                    column: guard.column,
                    rows: guard.rows,
                    baseline: guard.baseline.to_string(),
                    child: guard.child.to_string(),
                    allowance: guard.allowance.to_string(),
                    pass: guard.pass,
                })
                .collect(),
            credit: decision.credit,
            credited_gain: decision.credited_gain,
            demand: decision.demand,
            accepted_gain: decision.accepted_gain,
            repair_only,
        }),
    }
}

/// The recorded decision for `commit`, or `None` for a measurement that
/// carries no decision or a record that does not parse.
pub(super) fn decision(commit: Hash, measured: &MeasuredOutcome) -> Option<LandingDecision> {
    let stored = measured.decision.as_ref()?;
    let guards = stored
        .guards
        .iter()
        .map(|guard| {
            Some(GuardResult {
                kind: guard.kind,
                column: guard.column,
                rows: guard.rows,
                baseline: guard.baseline.parse().ok()?,
                child: guard.child.parse().ok()?,
                allowance: guard.allowance.parse().ok()?,
                pass: guard.pass,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(LandingDecision {
        commitment: commit,
        parent: measured.at,
        draw: stored.draw,
        models: [stored.parent_model, stored.child_model],
        gain: measured.gain,
        standard_error: measured.standard_error?,
        floor: stored.floor.parse().ok()?,
        z_score: stored.z_score.parse().ok()?,
        required_gain: stored.required_gain.parse().ok()?,
        gain_pass: stored.gain_pass,
        guards,
        guards_pass: stored.guards_pass,
        credit: stored.credit,
        credited_gain: stored.credited_gain,
        demand: stored.demand,
        accepted_gain: stored.accepted_gain,
        tally: RowTally {
            wins: measured.wins,
            losses: measured.losses,
            ties: measured.ties,
        },
    })
}

pub(super) fn repair_only(measured: &MeasuredOutcome) -> bool {
    measured
        .decision
        .as_ref()
        .is_some_and(|decision| decision.repair_only)
}

fn refusal(decision: &LandingDecision, repair_only: bool) -> Option<LandingRefusal> {
    if !repair_only {
        return decision.refusal();
    }
    if decision.accepted() {
        return None;
    }
    if !decision.guards_pass {
        return Some(LandingRefusal::Guard);
    }
    (decision.gain < 0).then_some(LandingRefusal::NegativeGain)
}

/// The Metric rows of one decision under `prefix`, after the gain,
/// standard error and row counts.
pub(super) fn metrics(prefix: &str, decision: &LandingDecision, repair_only: bool) -> Vec<Metric> {
    let at = decision.parent;
    let mut rows = Vec::new();
    let mut push = |name: String, value: i128, unit| rows.push((at, name, value, unit));
    let flag = |value: bool| i128::from(value);
    let wide = |value: u128| i128::try_from(value).unwrap_or(i128::MAX);
    if repair_only {
        push(
            format!("{prefix}.repair-quality-pass"),
            flag(decision.gain >= 0),
            "boolean",
        );
    } else {
        push(format!("{prefix}.floor"), wide(decision.floor), "score");
        push(
            format!("{prefix}.z-score"),
            wide(decision.z_score),
            "factor",
        );
        push(
            format!("{prefix}.required-gain"),
            wide(decision.required_gain),
            "score",
        );
        push(
            format!("{prefix}.gain-pass"),
            flag(decision.gain_pass),
            "boolean",
        );
    }
    push(
        format!("{prefix}.guards-pass"),
        flag(decision.guards_pass),
        "boolean",
    );
    push(
        format!("{prefix}.failed-guards"),
        decision.failed_guards().count() as i128,
        "count",
    );
    for guard in &decision.guards {
        let name = guard_name(prefix, guard);
        push(format!("{name}.change"), guard.change(), "score");
        push(format!("{name}.allowance"), guard.allowance, "score");
        push(format!("{name}.pass"), flag(guard.pass), "boolean");
    }
    if !repair_only {
        push(format!("{prefix}.credit"), decision.credit.into(), "score");
        if let Some(gain) = decision.credited_gain {
            push(format!("{prefix}.credited-gain"), gain.into(), "score");
        }
        push(format!("{prefix}.demand"), decision.demand.into(), "score");
    }
    push(
        format!("{prefix}.accepted"),
        flag(decision.accepted()),
        "boolean",
    );
    if let Some(gain) = decision.accepted_gain {
        push(format!("{prefix}.accepted-gain"), gain.into(), "score");
    }
    if let Some(refusal) = refusal(decision, repair_only) {
        push(
            format!("{prefix}.refused.{}", refusal.label()),
            1,
            "boolean",
        );
    }
    rows
}

/// The leading summary rows a stand-alone report carries before
/// [`metrics`]: gain, standard error and row counts.
pub(super) fn summary(prefix: &str, decision: &LandingDecision) -> Vec<Metric> {
    let at = decision.parent;
    vec![
        (at, format!("{prefix}.gain"), decision.gain.into(), "score"),
        (
            at,
            format!("{prefix}.standard-error"),
            decision.standard_error.into(),
            "score",
        ),
        (
            at,
            format!("{prefix}.wins"),
            decision.tally.wins.into(),
            "rows",
        ),
        (
            at,
            format!("{prefix}.losses"),
            decision.tally.losses.into(),
            "rows",
        ),
        (
            at,
            format!("{prefix}.ties"),
            decision.tally.ties.into(),
            "rows",
        ),
    ]
}

/// `prefix.guard.<guard>.kind-<k>`, with the check column for the two
/// answerable guards of kind 16 implied by their names.
fn guard_name(prefix: &str, guard: &GuardResult) -> String {
    format!("{prefix}.guard.{}.kind-{}", guard.guard(), guard.kind)
}

pub(super) fn metric_value((at, name, value, unit): Metric) -> Value {
    object([
        ("at", at_value(at)),
        ("name", Value::String(name)),
        ("value", Value::String(value.to_string())),
        ("unit", Value::String(unit.into())),
    ])
}

/// The TrialMeasurement object of `work/release-status`.
pub(super) fn value(decision: &LandingDecision, repair_only: bool) -> Value {
    let hash = |id: Hash| Value::String(blake3::Hash::from_bytes(id).to_hex().to_string());
    let number = |value: &dyn ToString| Value::String(value.to_string());
    let optional = |value: Option<u64>| value.map_or(Value::Null, |value| number(&value));
    object([
        ("at", at_value(decision.parent)),
        ("draw", hash(decision.draw)),
        ("parent_model", hash(decision.models[0])),
        ("child_model", hash(decision.models[1])),
        ("accepted", Value::Bool(decision.accepted())),
        (
            "refusal",
            refusal(decision, repair_only)
                .map_or(Value::Null, |refusal| Value::String(refusal.label().into())),
        ),
        ("gain", number(&decision.gain)),
        ("standard_error", number(&decision.standard_error)),
        (
            "floor",
            number(&if repair_only { 0 } else { decision.floor }),
        ),
        (
            "z_score",
            number(&if repair_only { 0 } else { decision.z_score }),
        ),
        (
            "required_gain",
            number(&if repair_only {
                0
            } else {
                decision.required_gain
            }),
        ),
        (
            "gain_pass",
            Value::Bool(if repair_only {
                decision.gain >= 0
            } else {
                decision.gain_pass
            }),
        ),
        ("guards_pass", Value::Bool(decision.guards_pass)),
        (
            "guards",
            Value::Array(
                decision
                    .guards
                    .iter()
                    .map(|guard| {
                        object([
                            ("guard", Value::String(guard.guard().into())),
                            ("kind", Value::Integer(guard.kind.into())),
                            ("column", Value::Integer(guard.column.into())),
                            ("margin", Value::String(guard.margin_name().into())),
                            ("rows", number(&guard.rows)),
                            ("baseline", number(&guard.baseline)),
                            ("child", number(&guard.child)),
                            ("change", number(&guard.change())),
                            ("allowance", number(&guard.allowance)),
                            ("pass", Value::Bool(guard.pass)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "credit",
            number(&if repair_only { 0 } else { decision.credit }),
        ),
        (
            "credited_gain",
            optional(if repair_only {
                decision.accepted_gain
            } else {
                decision.credited_gain
            }),
        ),
        (
            "demand",
            number(&if repair_only { 0 } else { decision.demand }),
        ),
        ("accepted_gain", optional(decision.accepted_gain)),
        ("wins", number(&decision.tally.wins)),
        ("losses", number(&decision.tally.losses)),
        ("ties", number(&decision.tally.ties)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local::codec::encode_document;
    use nacre_order::node::LandingRefusal;

    const F: i128 = 1 << 32;

    fn guard(kind: u8, column: u8, baseline: i128, child: i128, allowance: i128) -> GuardResult {
        GuardResult {
            kind,
            column,
            rows: 48,
            baseline,
            child,
            allowance,
            pass: child + allowance >= baseline,
        }
    }

    fn decision() -> LandingDecision {
        let guards = vec![
            guard(0, 0, -15 * F, -14 * F, 12_884_901_900),
            guard(15, 0, 26 * F, 27 * F, 1_030_792_128),
            guard(15, 1, 48 * F, 47 * F, 0),
            guard(16, 1, 64 * F, 64 * F, 0),
            guard(16, 2, 64 * F, 64 * F, 0),
            guard(24, 0, 0, 0, 0),
        ];
        LandingDecision {
            commitment: [7; 32],
            parent: At {
                network: 3,
                fork: 0,
                height: 17,
                block_id: [9; 32],
            },
            draw: [1; 32],
            models: [[2; 32], [3; 32]],
            gain: 1_103_312_103,
            standard_error: 14_386_493,
            floor: 4295,
            z_score: 8,
            required_gain: 115_096_239,
            gain_pass: true,
            guards_pass: false,
            guards,
            credit: 0,
            credited_gain: None,
            demand: 800_000_000,
            accepted_gain: None,
            tally: RowTally {
                wins: 998,
                losses: 3,
                ties: 543,
            },
        }
    }

    #[test]
    fn a_stored_decision_reads_back_and_renders_plainly() {
        let decision = decision();
        let stored = measured(&decision, false);
        let json = serde_json::to_vec(&stored).unwrap();
        let read: MeasuredOutcome = serde_json::from_slice(&json).unwrap();
        assert_eq!(read, stored);
        assert_eq!(super::decision([7; 32], &read), Some(decision.clone()));
        // Older record versions carry no decision.
        let plain = MeasuredOutcome {
            decision: None,
            ..stored.clone()
        };
        assert_eq!(super::decision([7; 32], &plain), None);

        let rows = metrics("measured", &decision, false);
        let find = |name: &str| {
            rows.iter()
                .find(|row| row.1 == name)
                .map(|row| (row.2, row.3))
                .unwrap_or_else(|| panic!("missing {name}"))
        };
        assert_eq!(decision.refusal(), Some(LandingRefusal::Guard));
        assert_eq!(find("measured.refused.guard"), (1, "boolean"));
        assert_eq!(find("measured.failed-guards"), (1, "count"));
        assert_eq!(find("measured.required-gain"), (115_096_239, "score"));
        assert_eq!(find("measured.gain-pass"), (1, "boolean"));
        assert_eq!(
            find("measured.guard.calibration-correctness.kind-15.change"),
            (-F, "score")
        );
        assert_eq!(
            find("measured.guard.calibration-correctness.kind-15.pass"),
            (0, "boolean")
        );
        assert_eq!(find("measured.guard.graded.kind-15.pass"), (1, "boolean"));
        assert_eq!(
            find("measured.guard.answerable-accuracy.kind-16.allowance"),
            (0, "score")
        );
        assert!(!rows.iter().any(|row| row.1 == "measured.credited-gain"));
        let names: std::collections::BTreeSet<_> = rows.iter().map(|row| &row.1).collect();
        assert_eq!(names.len(), rows.len(), "unique metric names");

        let value = value(&decision, false);
        encode_document(&value, "TrialMeasurement").unwrap();
        assert_eq!(value.get("refusal"), Some(&Value::String("guard".into())));
        let guards = value.get("guards").and_then(Value::as_array).unwrap();
        assert_eq!(guards.len(), 6);
        assert_eq!(
            guards[2].get("guard"),
            Some(&Value::String("calibration-correctness".into()))
        );
        assert_eq!(
            guards[2].get("margin"),
            Some(&Value::String("StrictMargin".into()))
        );
    }

    #[test]
    fn repair_measurements_use_quality_and_guards_without_ordinary_thresholds() {
        let mut decision = decision();
        decision.gain = 0;
        decision.gain_pass = false;
        decision.guards_pass = true;
        for guard in &mut decision.guards {
            guard.pass = true;
        }
        let stored = measured(&decision, true);
        assert!(repair_only(&stored));
        let rows = metrics("measured", &decision, true);
        assert!(
            rows.iter()
                .any(|row| row.1 == "measured.repair-quality-pass" && row.2 == 1)
        );
        assert!(!rows.iter().any(|row| row.1 == "measured.required-gain"));
        let report = value(&decision, true);
        assert_eq!(report.get("gain_pass"), Some(&Value::Bool(true)));
        assert_eq!(report.get("refusal"), Some(&Value::Null));
        encode_document(&report, "TrialMeasurement").unwrap();
    }
}
