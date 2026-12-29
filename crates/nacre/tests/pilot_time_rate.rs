#[path = "../src/analysis.rs"]
#[allow(
    dead_code,
    reason = "This test supplies frozen effects and clock records directly"
)]
mod analysis;

use analysis::behavior::GradeEffect;
use analysis::effect::{CheckedPolicy, CombinedEffect, Ratio, combine};
use analysis::retention::Components;
use analysis::time::{
    Activity, ActivityKind, ActivityTotals, ControlCut, Controls, Rates, Stamp, TimedEndpoint,
    Timeline, millis_to_nanos, per_day, rates,
};
use analysis::{Budget, Endpoint, Error, LossSummary, Resource};

const DAY: u64 = 86_400_000_000_000;
const MS: u64 = 1_000_000;
const RELEASE: u64 = 1_800_000_000_000_000_000;
const ENDPOINTS: [Endpoint; 2] = [
    Endpoint {
        checkpoint: [1; 32],
        model: [2; 32],
    },
    Endpoint {
        checkpoint: [3; 32],
        model: [4; 32],
    },
];

fn ratio(numerator: i128, denominator: u128) -> Ratio {
    Ratio {
        numerator,
        denominator,
    }
}

fn effect(loss: i128, grade: i128) -> CombinedEffect<'static> {
    let old_grade = i128::from(grade.is_negative());
    CombinedEffect {
        loss: LossSummary {
            old_ticks: 8,
            new_ticks: (8 - loss) as u128,
            reduction_ticks: loss,
            denominator: 4,
        },
        grade: GradeEffect {
            old_ticks: old_grade as u128,
            new_ticks: (old_grade + grade) as u128,
            increase_ticks: grade,
            denominator: 1,
        },
        combined: combine(loss, 4, grade, 1).unwrap(),
        policy: CheckedPolicy {
            arm: [5; 32],
            endpoints: ENDPOINTS,
            panels: &[],
        },
    }
}

fn point(index: usize, offset: i64, tick_ns: u64, origin: u8) -> TimedEndpoint {
    TimedEndpoint {
        endpoint: ENDPOINTS[index],
        at: Stamp {
            origin: [origin; 32],
            tick_ns,
            unix_ns: RELEASE.checked_add_signed(offset).unwrap(),
        },
    }
}

fn timeline(pins: &[TimedEndpoint]) -> Timeline<'_> {
    Timeline {
        release: Some(point(0, 0, DAY, 1)),
        checkpoint: Some(point(1, DAY as i64, 2 * DAY, 1)),
        pins,
        deadline_unix_ns: RELEASE + 2 * DAY,
        activity: None,
        checkpoint_controls: Controls::default(),
        usable_controls: Controls::default(),
    }
}

fn activity(end: i64, tick: u64, elapsed_ns: u64, origin: u8, kind: ActivityKind) -> Activity {
    Activity {
        end: point(1, end, tick, origin).at,
        elapsed_ns,
        kind,
    }
}

fn evaluate(time: &Timeline<'_>, observed: CombinedEffect<'_>) -> Result<Rates, Error> {
    rates(time, observed, &mut work(usize::MAX))
}

fn work(available: usize) -> Budget {
    Budget::new(0, 0, available)
}

fn exact(value: Ratio, numerator: i128, denominator: u64) {
    assert_eq!(
        value.numerator * i128::from(denominator),
        numerator * i128::try_from(value.denominator).unwrap(),
        "{value:?} differs from {numerator}/{denominator}",
    );
}

fn control(target_ms: u64, capture_ms: u64, model: u8) -> ControlCut {
    ControlCut {
        target_ms,
        capture_ms,
        model: [model; 32],
    }
}

fn observed_elapsed_and_activity() {
    use ActivityKind::{AssignedIdle, FailedTraining, Training};

    // The pin follows a reboot. Wall elapsed includes the unrecorded gap.
    let pins = [
        point(1, (2 * DAY) as i64, DAY / 2, 2),
        point(1, (2 * DAY + 1) as i64, DAY / 2 + 1, 2),
    ];
    let records = [
        activity(0, DAY, 1, 1, Training),
        activity(1, DAY + 1, 1, 1, AssignedIdle),
        activity(DAY as i64 - 1, 2 * DAY - 1, 3, 1, FailedTraining),
        activity(DAY as i64 + 1, 2 * DAY + 1, 2, 1, Training),
        activity((2 * DAY) as i64 - 1, DAY / 2 - 1, 1, 2, AssignedIdle),
        activity((2 * DAY) as i64 + 1, DAY / 2 + 1, 2, 2, FailedTraining),
    ];
    let mut time = timeline(&pins);
    time.activity = Some(&records);
    time.checkpoint_controls = Controls {
        zero_start: Some(control(DAY / MS, DAY / MS - 1, 8)),
        ordinary_start: Some(control(DAY / MS, DAY / MS, 9)),
    };
    time.usable_controls = Controls {
        zero_start: Some(control(2 * DAY / MS, 2 * DAY / MS, 8)),
        ordinary_start: Some(control(2 * DAY / MS, 2 * DAY / MS - 2, 10)),
    };

    let result = evaluate(&time, effect(7, 1)).unwrap();
    assert_eq!(result.checkpoint.elapsed_ns, DAY);
    assert!(result.checkpoint.met_deadline);
    assert_eq!(
        result.checkpoint.per_day,
        Some(Components {
            loss: ratio(7, 4),
            grade: ratio(1, 1),
            combined: ratio(2, 1),
        })
    );
    assert_eq!(
        result.checkpoint.activity,
        Some(ActivityTotals {
            training_ns: 4,
            failed_training_ns: 3,
            assigned_idle_ns: 1,
        }),
    );
    assert_eq!(result.checkpoint.controls, time.checkpoint_controls);
    let usable = result.usable.unwrap();
    assert_eq!(usable.elapsed_ns, 2 * DAY);
    assert!(usable.met_deadline);
    assert_eq!(
        usable.per_day,
        Some(Components {
            loss: ratio(7, 8),
            grade: ratio(1, 2),
            combined: ratio(1, 1),
        }),
    );
    assert_eq!(
        usable.activity,
        Some(ActivityTotals {
            training_ns: 6,
            failed_training_ns: 4,
            assigned_idle_ns: 2,
        }),
    );
    assert_eq!(usable.controls, time.usable_controls);

    time.pins = &pins[..1];
    assert_eq!(evaluate(&time, effect(7, 1)).unwrap(), result);
    time.pins = &[];
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("time-matched controls without a pin"))
    ));
    time.usable_controls = Controls::default();
    let unconfirmed = evaluate(&time, effect(7, 1)).unwrap();
    assert_eq!(unconfirmed.checkpoint, result.checkpoint);
    assert_eq!(unconfirmed.usable, None);

    // A reconciled empty ledger measures zero. An unavailable ledger stays absent.
    time.activity = Some(&[]);
    let empty = evaluate(&time, effect(7, 1)).unwrap();
    assert_eq!(empty.checkpoint.activity, Some(ActivityTotals::default()));
    time.activity = None;
    assert_eq!(
        evaluate(&time, effect(7, 1)).unwrap().checkpoint.activity,
        None
    );
}

fn clock_boundaries_and_errors() {
    for (shift, valid) in [(-1, false), (0, true), (1, true)] {
        let pin = [point(1, DAY as i64 + shift, 2 * DAY, 2)];
        let mut time = timeline(&pin);
        assert_eq!(evaluate(&time, effect(7, 1)).is_ok(), valid, "pin {shift}");
        time.pins = &[];
        time.checkpoint = Some(point(1, shift, DAY, 1));
        let observed = evaluate(&time, effect(0, 0));
        if valid {
            let cut = observed.unwrap().checkpoint;
            assert_eq!(cut.elapsed_ns, shift as u64);
            assert_eq!(
                cut.per_day.map(|x| x.combined),
                (shift == 1).then_some(ratio(0, 1))
            );
        } else {
            assert!(matches!(
                observed,
                Err(Error::Invalid("inverted wall time"))
            ));
        }

        time.checkpoint = timeline(&[]).checkpoint;
        time.release = Some(point(0, DAY as i64 - shift, 2 * DAY, 1));
        assert_eq!(
            evaluate(&time, effect(7, 1)).is_ok(),
            valid,
            "release {shift}"
        );

        time.release = timeline(&[]).release;
        time.deadline_unix_ns = RELEASE.checked_add_signed(shift).unwrap();
        assert_eq!(
            evaluate(&time, effect(7, 1)).is_ok(),
            valid,
            "deadline before release {shift}"
        );
    }

    for shift in [-1, 0, 1] {
        let pin = [point(1, (2 * DAY) as i64 + shift, 1, 2)];
        let mut time = timeline(&pin);
        time.checkpoint = Some(point(1, DAY as i64 + shift, 2 * DAY, 1));
        let result = evaluate(&time, effect(7, 1)).unwrap();
        let day_elapsed = DAY.checked_add_signed(shift).unwrap();
        let two_days_elapsed = (2 * DAY).checked_add_signed(shift).unwrap();
        assert_eq!(result.checkpoint.elapsed_ns, day_elapsed);
        exact(
            result.checkpoint.per_day.unwrap().combined,
            2 * i128::from(DAY),
            day_elapsed,
        );
        let usable = result.usable.unwrap();
        assert_eq!(usable.elapsed_ns, two_days_elapsed);
        assert_eq!(usable.met_deadline, shift <= 0);
        exact(
            usable.per_day.unwrap().combined,
            2 * i128::from(DAY),
            two_days_elapsed,
        );

        time.deadline_unix_ns = RELEASE + DAY;
        let result = evaluate(&time, effect(7, 1)).unwrap();
        assert_eq!(result.checkpoint.met_deadline, shift <= 0);
    }

    let mut time = timeline(&[]);
    time.release = None;
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("missing release time"))
    ));
    time.release = timeline(&[]).release;
    time.checkpoint = None;
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("missing checkpoint time"))
    ));
    time.checkpoint = Some(point(0, DAY as i64, 2 * DAY, 1));
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("timed endpoint identity"))
    ));
    time.checkpoint = Some(point(1, DAY as i64, DAY - 1, 1));
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("inverted monotonic time"))
    ));
    time.checkpoint = Some(point(1, DAY as i64, 0, 2));
    assert_eq!(
        evaluate(&time, effect(7, 1)).unwrap().checkpoint.elapsed_ns,
        DAY
    );
    let reversed = [
        point(1, (2 * DAY) as i64, 1, 2),
        point(1, (2 * DAY - 1) as i64, 2, 2),
    ];
    time.pins = &reversed;
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("inverted wall time"))
    ));
    let wrong = [point(0, (2 * DAY) as i64, 1, 2)];
    time.pins = &wrong;
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("timed endpoint identity"))
    ));

    use ActivityKind::Training;
    let bad_tick = [activity(1, 0, 1, 2, Training)];
    let mut bad_wall = [activity(1, 1, 1, 2, Training)];
    bad_wall[0].end.unix_ns = 0;
    time.pins = &[];
    for (records, reason) in [
        (&bad_tick[..], "activity monotonic start"),
        (&bad_wall[..], "activity wall start"),
    ] {
        time.activity = Some(records);
        assert!(
            matches!(evaluate(&time, effect(7, 1)), Err(Error::Invalid(actual)) if actual == reason)
        );
    }
    let overlap = [
        activity(2, 2, 2, 2, Training),
        activity(3, 2, 2, 3, Training),
    ];
    time.activity = Some(&overlap);
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("inverted wall time"))
    ));
}

fn time_matched_controls() {
    let mut time = timeline(&[]);
    let target = DAY / MS;
    for (capture_ms, valid) in [(target - 1, true), (target, true), (target + 1, false)] {
        time.checkpoint_controls.zero_start = Some(control(target, capture_ms, 8));
        assert_eq!(
            evaluate(&time, effect(7, 1)).is_ok(),
            valid,
            "control capture {capture_ms}"
        );
    }
    for (target_ms, valid) in [(target - 1, false), (target, true), (target + 1, false)] {
        time.checkpoint_controls.zero_start = Some(control(target_ms, target - 1, 8));
        assert_eq!(
            evaluate(&time, effect(7, 1)).is_ok(),
            valid,
            "control target {target_ms}"
        );
    }
    time.checkpoint_controls.zero_start = Some(control(target, target, 8));
    for shift in [-1, 0, 1] {
        time.deadline_unix_ns = (RELEASE + DAY).checked_add_signed(shift).unwrap();
        assert_eq!(evaluate(&time, effect(7, 1)).is_ok(), shift >= 0);
    }
    time.deadline_unix_ns = RELEASE + 2 * DAY;
    time.checkpoint = Some(point(1, DAY as i64 - 1, 2 * DAY - 1, 1));
    time.checkpoint_controls.zero_start = Some(control(target - 1, target, 8));
    assert!(matches!(
        evaluate(&time, effect(7, 1)),
        Err(Error::Invalid("time-matched control cut"))
    ));
    let frozen = control(target - 1, target - 1, 8);
    time.checkpoint_controls.zero_start = Some(frozen);
    assert_eq!(
        evaluate(&time, effect(7, 1))
            .unwrap()
            .checkpoint
            .controls
            .zero_start,
        Some(frozen)
    );
}

fn signed_rates_and_limits() {
    let pins = [point(1, (2 * DAY) as i64, 3 * DAY, 1)];
    for sign in [-1, 0, 1] {
        let result = evaluate(&timeline(&pins), effect(sign * 7, sign)).unwrap();
        for (cut, days) in [(result.checkpoint, 1), (result.usable.unwrap(), 2)] {
            let per_day = cut.per_day.unwrap();
            exact(per_day.loss, sign * 7, 4 * days);
            exact(per_day.grade, sign, days);
            exact(per_day.combined, sign * 2, days);
        }
    }
    let cancel = evaluate(&timeline(&pins), effect(1, -1))
        .unwrap()
        .usable
        .unwrap();
    assert_eq!(cancel.per_day.unwrap().combined, ratio(0, 1));

    let mut budget = work(usize::MAX);
    for ms in [0, 1, u64::MAX / MS - 1, u64::MAX / MS] {
        assert_eq!(millis_to_nanos(ms, &mut budget).unwrap(), ms * MS);
    }
    assert!(matches!(
        millis_to_nanos(u64::MAX / MS + 1, &mut budget),
        Err(Error::Overflow)
    ));
    assert!(matches!(
        per_day(ratio(1, 0), DAY, &mut budget),
        Err(Error::Invalid("effect denominator"))
    ));
    assert_eq!(per_day(ratio(0, 1), 0, &mut budget).unwrap(), None);
    assert_eq!(
        per_day(ratio(i128::MIN, 1), DAY, &mut budget).unwrap(),
        Some(ratio(i128::MIN, 1))
    );
    assert_eq!(
        per_day(ratio(i128::MIN, i128::MIN.unsigned_abs()), 1, &mut budget).unwrap(),
        Some(ratio(-i128::from(DAY), 1)),
    );
    for numerator in [i128::MAX / 2 - 1, i128::MAX / 2] {
        assert_eq!(
            per_day(ratio(numerator, 1), DAY / 2, &mut budget).unwrap(),
            Some(ratio(numerator * 2, 1)),
        );
    }
    assert!(matches!(
        per_day(ratio(i128::MAX / 2 + 1, 1), DAY / 2, &mut budget),
        Err(Error::Overflow)
    ));
    for denominator in [u128::MAX / 2 - 1, u128::MAX / 2] {
        assert_eq!(
            per_day(ratio(1, denominator), DAY * 2, &mut budget).unwrap(),
            Some(ratio(1, denominator * 2)),
        );
    }
    assert!(matches!(
        per_day(ratio(1, u128::MAX / 2 + 1), DAY * 2, &mut budget),
        Err(Error::Overflow)
    ));
}

fn work_budgets() {
    for allowance in 0..=2 {
        let mut conversion = work(allowance);
        let mut ratio_work = work(allowance);
        let converted = millis_to_nanos(1, &mut conversion);
        let rate = per_day(ratio(-1, 1), 2 * DAY, &mut ratio_work);
        if allowance == 0 {
            assert!(matches!(converted, Err(Error::Budget(Resource::Work))));
            assert!(matches!(rate, Err(Error::Budget(Resource::Work))));
        } else {
            assert_eq!(converted.unwrap(), MS);
            assert_eq!(rate.unwrap(), Some(ratio(-1, 2)));
        }
        assert_eq!(
            conversion.remaining(Resource::Work),
            allowance.saturating_sub(1)
        );
        assert_eq!(
            ratio_work.remaining(Resource::Work),
            allowance.saturating_sub(1)
        );
    }

    let pins = [point(1, (2 * DAY) as i64, 3 * DAY, 1)];
    let activities = [activity(1, DAY + 1, 1, 1, ActivityKind::Training)];
    let mut time = timeline(&pins);
    time.activity = Some(&activities);
    time.usable_controls.zero_start = Some(control(2 * DAY / MS, 2 * DAY / MS - 1, 8));
    let mut measured = work(usize::MAX);
    let expected = rates(&time, effect(7, 1), &mut measured).unwrap();
    let demand = usize::MAX - measured.remaining(Resource::Work);
    assert_eq!(demand, 11); // Three points, one interval, six ratios, one conversion.
    for allowance in [demand - 1, demand, demand + 1] {
        let mut budget = work(allowance);
        let actual = rates(&time, effect(7, 1), &mut budget);
        if allowance < demand {
            assert!(matches!(actual, Err(Error::Budget(Resource::Work))));
            assert_eq!(budget.remaining(Resource::Work), 0);
        } else {
            assert_eq!(actual.unwrap(), expected);
            assert_eq!(budget.remaining(Resource::Work), allowance - demand);
        }
        assert_eq!(budget.remaining(Resource::Reader), 0);
        assert_eq!(budget.remaining(Resource::Memory), 0);
    }
    let mut cumulative = work(2 * demand - 1);
    assert_eq!(
        rates(&time, effect(7, 1), &mut cumulative).unwrap(),
        expected
    );
    assert!(matches!(
        rates(&time, effect(7, 1), &mut cumulative),
        Err(Error::Budget(Resource::Work))
    ));
    assert_eq!(cumulative.remaining(Resource::Work), 0);
    assert_eq!(
        rates(&time, effect(7, 1), &mut work(demand)).unwrap(),
        expected
    );

    let records: Vec<_> = (1..=4096)
        .map(|i| activity(i, DAY + i as u64, 1, 1, ActivityKind::Training))
        .collect();
    time.activity = Some(&records);
    let larger = demand + records.len() - activities.len();
    assert!(matches!(
        rates(&time, effect(7, 1), &mut work(larger - 1)),
        Err(Error::Budget(Resource::Work))
    ));
    let result = rates(&time, effect(7, 1), &mut work(larger)).unwrap();
    assert_eq!(
        result.checkpoint.activity.unwrap().training_ns,
        records.len() as u64
    );
    assert_eq!(
        result.usable.unwrap().per_day,
        expected.usable.unwrap().per_day
    );
    assert_eq!(
        rates(&time, effect(7, 1), &mut work(larger + 1)).unwrap(),
        result
    );
}

#[test]
fn pilot_decision_elapsed_rates() {
    observed_elapsed_and_activity();
    clock_boundaries_and_errors();
    time_matched_controls();
    signed_rates_and_limits();
    work_budgets();
}
