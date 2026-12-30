//! Shared clock recipes for isolated checked histories.
use std::sync::OnceLock;

use nacre_codec::{Decode, Error};
use nacre_model::Config;
use nacre_rules::{
    capacity::{
        CapacityController, CapacityParameters, CapacityUndo, Delivery, DeliveryEdit,
        DeliveryFootprint, Exponents, ParentDelivery, useful_delivery_footprints,
    },
    outcome::{
        CheckedHeight, Difficulty, DifficultyError, Family, FamilyClass, Observation, Plan, Price,
        Registry,
    },
};
use serde::Deserialize;

use super::{Temp, ordinary, parent_id, price_vectors};
use crate::{BlockHeader, BlockHistory, CheckedBody, Conflict, OrderParameters, TrialHeights};

const WINDOW: u64 = 144;
const LAG: u64 = 24;
const SCORE_UNIT: u128 = 720_000_000_000_000;
const PARENT: ParentDelivery = ParentDelivery {
    panel: 131_437_182_843_904,
    service: 16_339_945_549_728,
    coefficients: 197_897_824,
    test: 0,
    job: 0,
};
const REVEAL_BYTES: u128 = 65_536;
const BASELINE: u64 = 404_352;

#[derive(Debug, Deserialize)]
struct PassRow(u64, usize, u64, u64, u64, u64, usize, usize);
#[derive(Debug, Deserialize)]
struct WindowRow(
    u64,
    Option<u64>,
    u64,
    u64,
    u64,
    u32,
    u32,
    Vec<usize>,
    u64,
    u128,
    u128,
);
#[derive(Debug, Deserialize)]
struct StartRow(u64, u64, u64, u64, u64, u64, u64, u32, u64, Vec<usize>);
#[derive(Debug, Deserialize)]
struct UsefulRow(String, u32, u8, u64, u128, u128, u128, u64, u64, u64);

#[derive(Deserialize)]
struct Shadow {
    last_height: u64,
    full_score_heights: Vec<[u64; 2]>,
    score_raw: u128,
    baseline_spans: Vec<[u64; 2]>,
    credit_only: Vec<u64>,
    recovery_observations: [u64; 2],
    recovery_tested_levels: Vec<usize>,
    matrix: Vec<PassRow>,
    windows: Vec<WindowRow>,
    starts: Vec<StartRow>,
}

#[derive(Deserialize)]
struct Replacement {
    height: u64,
    last_shared_tip: u64,
    raised: Vec<usize>,
    panel: (u128, u128),
    recovery_tested_levels: Vec<usize>,
    first_different_update: u64,
    first_different_start: u64,
    first_different_landing: u64,
}

#[derive(Deserialize)]
struct PolicySwitch {
    activation: u64,
    warm_windows: u64,
    score_raw: u128,
    first_observation: u64,
    windows: Vec<(u64, u64, u64, u32)>,
    starts: Vec<(u64, u64, Option<u32>)>,
}

#[derive(Deserialize)]
struct Finality {
    origin: u64,
    cases: Vec<(u64, u64, u64)>,
    before_pin: Vec<u64>,
    after_pin: Vec<u64>,
}

#[derive(Deserialize)]
struct Useful {
    examples: Vec<UsefulRow>,
}

#[derive(Deserialize)]
struct Thresholds {
    passes: Vec<usize>,
    heights: Vec<usize>,
    tested_levels: Vec<(u8, u8)>,
}

#[derive(Deserialize)]
struct Vectors {
    test_only: bool,
    shadow: Shadow,
    replacement: Replacement,
    switch: PolicySwitch,
    finality: Finality,
    useful: Useful,
    thresholds: Thresholds,
    boundary_switches: Vec<(String, [u32; 3])>,
    rotation: Vec<(u128, Option<usize>, Option<usize>)>,
    stream_rosters: Vec<(usize, u32, u64, u128, u128)>,
}

fn vectors() -> &'static Vectors {
    static DATA: OnceLock<Vectors> = OnceLock::new();
    DATA.get_or_init(|| {
        let data: Vectors = serde_json::from_str(include_str!(
            "../../../../../../reference/traces-node/clock/clock.json"
        ))
        .expect("read outcome vectors");
        assert!(data.test_only);
        data
    })
}

fn registry(enabled: impl Fn(u64) -> bool) -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: enabled(family.id),
                ..family
            })
            .collect(),
    )
    .unwrap()
}

fn levels(raised: &[usize]) -> Vec<u8> {
    (0..32).map(|id| u8::from(raised.contains(&id))).collect()
}

fn observation(id: u64, level: u8, passes: usize) -> Observation {
    Observation {
        id,
        level,
        first_jobs: std::array::from_fn(|i| i < passes),
    }
}

fn checked(first: u64, last: u64, baseline: &[Observation]) -> Vec<CheckedHeight> {
    (first..=last)
        .map(|height| CheckedHeight {
            height,
            regular_baseline: baseline.to_vec(),
        })
        .collect()
}

fn price(exponent: u64) -> Price {
    Price::new(
        &Config::nacre(),
        PARENT.service,
        REVEAL_BYTES,
        SCORE_UNIT,
        exponent,
    )
    .unwrap()
}

fn panel(terms: &Price, registry: &Registry, plan: &Plan) -> (u64, u128, u128) {
    let schedule = plan.schedule(registry).unwrap();
    let cost = terms.panel(&schedule).unwrap();
    (schedule.rows(), cost.work, cost.comparison_bytes)
}

fn production_clock() -> CapacityController {
    CapacityController::new(CapacityParameters::default()).unwrap()
}

fn score(score_work: u128) -> Delivery {
    Delivery {
        score_work,
        ..Delivery::default()
    }
}

fn in_span([first, last]: [u64; 2], height: u64) -> bool {
    (first..=last).contains(&height)
}

fn shadow_inputs() -> (Vec<CheckedHeight>, Vec<Delivery>) {
    let shadow = &vectors().shadow;
    let mut delivery = Vec::new();
    let rows = (1..=shadow.last_height)
        .map(|height| {
            let mut baseline = Vec::new();
            let mut work = 0;
            if shadow
                .baseline_spans
                .iter()
                .any(|&span| in_span(span, height))
            {
                let mut passes = [0; 32];
                for &PassRow(id, count, lo, hi, lo2, hi2, _, _) in &shadow.matrix {
                    if in_span([lo, hi], height) || in_span([lo2, hi2], height) {
                        passes[id as usize] = count;
                    }
                }
                if (722..=744).contains(&height) {
                    passes[7] = 16;
                }
                baseline = (0..32)
                    .map(|id| observation(id, 0, passes[id as usize]))
                    .collect();
                work = u128::from(!shadow.credit_only.contains(&height));
            }
            if in_span(shadow.recovery_observations, height) {
                baseline = levels(&shadow.recovery_tested_levels)
                    .into_iter()
                    .enumerate()
                    .map(|(id, level)| observation(id as u64, level, 0))
                    .collect();
            }
            if shadow
                .full_score_heights
                .iter()
                .any(|&span| in_span(span, height))
            {
                work = shadow.score_raw;
            }
            delivery.push(score(work));
            CheckedHeight {
                height,
                regular_baseline: baseline,
            }
        })
        .collect();
    (rows, delivery)
}

fn closing_at(height: u64) -> Option<u64> {
    height
        .checked_sub(LAG)
        .filter(|&t| t != 0 && t.is_multiple_of(WINDOW))
}

fn two_windows(rows: &[CheckedHeight], end: u64) -> &[CheckedHeight] {
    &rows[end.saturating_sub(2 * WINDOW) as usize..end as usize]
}

struct ShadowReplay {
    capacity: CapacityController,
    snapshots: Vec<(CapacityController, Difficulty)>,
    undo: Vec<CapacityUndo>,
}

impl ShadowReplay {
    fn new(registry: &Registry) -> Self {
        let capacity = production_clock();
        Self {
            snapshots: vec![(
                capacity.clone(),
                Difficulty::new(Plan::initial(registry), 1),
            )],
            capacity,
            undo: Vec::new(),
        }
    }

    fn feed(&mut self, registry: &Registry, rows: &[CheckedHeight], delivery: &[Delivery]) {
        assert_eq!(rows.len(), delivery.len());
        let mut difficulty = self.snapshots.last().unwrap().1.clone();
        for (row, &work) in rows.iter().zip(delivery).skip(self.undo.len()) {
            self.undo.push(
                self.capacity
                    .check_height(PARENT, row.height, work)
                    .unwrap(),
            );
            if let Some(end) = closing_at(row.height) {
                difficulty = difficulty
                    .update(
                        registry,
                        row.height,
                        two_windows(rows, end),
                        &price(self.capacity.exponents().score),
                    )
                    .unwrap();
            }
            self.snapshots
                .push((self.capacity.clone(), difficulty.clone()));
        }
    }

    fn rewind(&mut self, height: u64) {
        while self.undo.len() > height as usize {
            self.capacity.undo(self.undo.pop().unwrap()).unwrap();
            self.snapshots.pop();
        }
        assert_eq!(self.capacity, self.snapshots.last().unwrap().0);
    }

    fn at(&self, height: u64) -> (&CapacityController, &Difficulty) {
        let (capacity, difficulty) = &self.snapshots[height as usize];
        (capacity, difficulty)
    }
}

#[test]
fn shadow_windows_and_every_frozen_start() {
    let registry = registry(|_| true);
    let (rows, delivery) = shadow_inputs();
    let mut replay = ShadowReplay::new(&registry);
    replay.feed(&registry, &rows, &delivery);
    let shadow = &vectors().shadow;
    for &WindowRow(close, first, second, end, exp, prior, scale, ref raised, count, work, bytes) in
        &shadow.windows
    {
        let (capacity, state) = replay.at(close);
        assert_eq!(closing_at(close), Some(end));
        assert_eq!(replay.at(close - 1).1.plan().scale(), prior);
        assert_eq!(state, replay.at(close + 1).1);
        assert_eq!(
            state.plan(),
            &Plan::new(&registry, scale, levels(raised)).unwrap()
        );
        assert_eq!(
            capacity.exponents(),
            Exponents {
                score: exp,
                ..Exponents::default()
            }
        );
        let history = two_windows(&rows, end);
        assert_eq!(
            (
                history.first().unwrap().height,
                history.last().unwrap().height
            ),
            (first.unwrap_or(second), end)
        );
        assert_eq!(
            history.len() as u64,
            if first.is_some() { 2 * WINDOW } else { WINDOW }
        );
        assert_eq!(history[history.len() - WINDOW as usize].height, second);
        assert_eq!(
            panel(&price(exp), &registry, state.plan()),
            (count, work, bytes)
        );
    }

    let parameters = OrderParameters::private_tiny();
    let calendar = parameters.trials();
    for &StartRow(a, anchor, j, c, s, f, b, scale, exp, ref raised) in &shadow.starts {
        let start = TrialHeights::new(&parameters, 0, a).unwrap();
        let (cap, frozen) = replay.at(anchor);
        assert_eq!(
            (start.a - 1, start.j, start.c, start.s, start.f, start.b),
            (anchor, j, c, s, f, b)
        );
        assert_eq!(
            frozen.plan(),
            &Plan::new(&registry, scale, levels(raised)).unwrap()
        );
        assert_eq!(cap.exponents().score, exp);
        assert_eq!(calendar.due(b, 0).unwrap().unwrap().start, a);
        assert_eq!(calendar.due(b - 1, 0).unwrap().unwrap().start, a - 1);
        assert_eq!(calendar.due(b + 1, 0).unwrap().unwrap().start, a + 1);
        let live = replay.at(b - 1).0.exponents();
        assert_eq!(live.landing(cap.exponents()).score, exp.min(live.score));
    }
    let mut expected = (0, Plan::initial(&registry));
    let mut windows = shadow.windows.iter().peekable();
    for a in 1..=shadow.last_height - 17 {
        if windows.peek().is_some_and(|window| window.0 == a - 1) {
            let window = windows.next().unwrap();
            expected = (
                window.4,
                Plan::new(&registry, window.6, levels(&window.7)).unwrap(),
            );
        }
        let start = TrialHeights::new(&parameters, 0, a).unwrap();
        let (capacity, state) = replay.at(a - 1);
        assert_eq!(start.b, a + 17);
        assert_eq!(
            (capacity.exponents().score, state.plan()),
            (expected.0, &expected.1),
            "start {a}"
        );
        for record in &rows[(start.b - 1) as usize].regular_baseline {
            assert_ne!(state.plan().scale(), 0, "start {a}");
            assert_eq!(
                record.level,
                state.plan().levels()[record.id as usize],
                "start {a}, family {}",
                record.id
            );
        }
    }
}

#[test]
fn independent_probe_thresholds_late_evidence_and_clean_retry() {
    let registry = registry(|_| true);
    let (rows, delivery) = shadow_inputs();
    let mut replay = ShadowReplay::new(&registry);
    replay.feed(&registry, &rows, &delivery);
    let previous = replay.at(743).1;
    let expected = replay.at(744).1;
    let terms = price(5);
    let history = &rows[432..720];
    for &PassRow(id, passes, _, _, _, _, first, second) in &vectors().shadow.matrix {
        for (window, count) in history.as_chunks::<144>().0.iter().zip([first, second]) {
            assert_eq!(
                window
                    .iter()
                    .filter(|row| {
                        row.regular_baseline.get(id as usize).is_some_and(|obs| {
                            obs.first_jobs.iter().filter(|&&passed| passed).count() == passes
                        })
                    })
                    .count(),
                count,
                "family {id}"
            );
        }
    }
    for window in 0..2 {
        for &passes in &vectors().thresholds.passes {
            for &heights in &vectors().thresholds.heights {
                let mut edited = history.to_vec();
                for (offset, row) in edited[window * 144..(window + 1) * 144]
                    .iter_mut()
                    .enumerate()
                {
                    if let Some(obs) = row.regular_baseline.get_mut(1) {
                        *obs = observation(1, 0, if offset >= 144 - heights { passes } else { 0 });
                    }
                }
                let mut raised = expected.plan().levels().to_vec();
                raised[1] = u8::from(passes >= 12 && heights >= 96);
                assert_eq!(
                    previous
                        .update(&registry, 744, &edited, &terms)
                        .unwrap()
                        .plan(),
                    &Plan::new(&registry, 2, raised).unwrap(),
                    "window {window}, {passes} passes, {heights} heights"
                );
            }
        }
    }

    assert_eq!(expected.plan().levels()[7], 0);
    assert_eq!(rows[721].regular_baseline[7].first_jobs, [true; 16]);
    for &height in &vectors().shadow.credit_only {
        assert_eq!(delivery[(height - 1) as usize], Delivery::default());
        let mut without = history.to_vec();
        without[(height - 433) as usize].regular_baseline.clear();
        assert_eq!(
            previous
                .update(&registry, 744, &without, &terms)
                .unwrap()
                .plan()
                .levels()[8],
            0
        );
    }

    for height in [743, 745] {
        assert!(matches!(
            previous.update(&registry, height, history, &terms),
            Err(DifficultyError::Invalid(_))
        ));
    }
    let mut longer = history.to_vec();
    longer.push(rows[720].clone());
    let mut duplicate = history.to_vec();
    duplicate[1] = history[0].clone();
    let mut unordered = history.to_vec();
    unordered.swap(143, 144);
    for bad in [&history[..287], &longer, &duplicate, &unordered] {
        assert_eq!(
            previous.update(&registry, 744, bad, &terms),
            Err(DifficultyError::MissingHistory)
        );
        assert_eq!(
            &previous.update(&registry, 744, history, &terms).unwrap(),
            expected
        );
    }
    let mut bad = history.to_vec();
    let mut alter = |mutate: fn(&mut Vec<Observation>), error| {
        bad[41].clone_from(&history[41]);
        mutate(&mut bad[41].regular_baseline);
        assert_eq!(
            previous.update(&registry, 744, &bad, &terms),
            Err(DifficultyError::Invalid(Error::InvalidValue(error)))
        );
        assert_eq!(
            &previous.update(&registry, 744, history, &terms).unwrap(),
            expected
        );
    };
    alter(|obs| obs[1] = obs[0], "outcome observation order");
    alter(|obs| obs.swap(0, 1), "outcome observation order");
    alter(|obs| obs[0].level = 8, "outcome observation level");
    alter(|obs| obs[31].id = 32, "unknown outcome observation ID");
}

#[test]
fn tested_band_uses_only_ordinals_zero_through_fifteen() {
    let registry = registry(|id| id == 10);
    let plan = Plan::new(&registry, 4, levels(&[10])).unwrap();
    let schedule = plan.schedule(&registry).unwrap();
    let [lower, tested] = schedule.bands() else {
        panic!("one leveled family must have two bands");
    };
    assert_eq!((lower.first(), lower.quota(), lower.level()), (1544, 32, 0));
    assert_eq!(
        (tested.first(), tested.quota(), tested.level()),
        (1576, 32, 1)
    );
    let previous = due_at_744(&registry, 4, levels(&[10]));
    for &passes in &vectors().thresholds.passes {
        // Same checked verdict pattern as the Python job fixture.
        let mut baseline = observation(10, tested.level(), 0);
        for position in lower.first()..schedule.rows() {
            let job = schedule.job([0; 32], position).unwrap();
            assert_eq!(job.family, 10);
            let success = job.level == 0 && job.ordinal < 16
                || job.level == tested.level()
                    && (job.ordinal < passes as u32 || job.ordinal == 16);
            if job.level == tested.level()
                && let Some(slot) = baseline.first_jobs.get_mut(job.ordinal as usize)
            {
                *slot = success;
            }
        }
        assert_eq!(
            baseline.first_jobs.iter().filter(|&&passed| passed).count(),
            passes
        );
        let after = previous
            .update(&registry, 744, &checked(433, 720, &[baseline]), &price(10))
            .unwrap();
        assert_eq!(after.plan().levels()[10], if passes == 11 { 1 } else { 2 });
    }
}

#[test]
fn replacement_undo_matches_clean_replay_at_each_height() {
    let registry = registry(|_| true);
    let (mut rows, delivery) = shadow_inputs();
    let mut replay = ShadowReplay::new(&registry);
    replay.feed(&registry, &rows, &delivery);
    let original = replay.snapshots.clone();
    let case = &vectors().replacement;
    rows[(case.height - 1) as usize].regular_baseline.clear();
    let [first, last] = vectors().shadow.recovery_observations;
    for row in &mut rows[(first - 1) as usize..last as usize] {
        for obs in &mut row.regular_baseline {
            obs.level = u8::from(case.recovery_tested_levels.contains(&(obs.id as usize)));
        }
    }
    assert_eq!(case.height - 1, case.last_shared_tip);
    replay.rewind(case.last_shared_tip);
    replay.feed(&registry, &rows, &delivery);
    let mut clean = ShadowReplay::new(&registry);
    clean.feed(&registry, &rows, &delivery);
    assert_eq!(replay.snapshots, clean.snapshots);
    assert_eq!(
        replay.snapshots[..case.first_different_update as usize],
        original[..case.first_different_update as usize]
    );
    let parameters = OrderParameters::private_tiny();
    let first_start = TrialHeights::new(&parameters, 0, case.first_different_start).unwrap();
    assert_eq!(
        (first_start.a - 1, first_start.b),
        (case.first_different_update, case.first_different_landing)
    );
    for h in case.first_different_update..=vectors().shadow.last_height {
        let (capacity, state) = replay.at(h);
        let (old_capacity, old_state) = &original[h as usize];
        let cut = (1032..1176).contains(&h);
        assert_eq!(capacity, old_capacity, "height {h}");
        assert_eq!(state.plan().levels(), levels(&case.raised), "height {h}");
        assert_eq!(state.plan().scale(), if cut { 0 } else { 2 }, "height {h}");
        assert_ne!(state.plan(), old_state.plan(), "height {h}");
        let (_, work, bytes) = panel(&price(capacity.exponents().score), &registry, state.plan());
        assert_eq!(
            (work, bytes),
            if cut {
                (PARENT.panel, 145840)
            } else {
                case.panel
            },
            "height {h}"
        );
        let start = TrialHeights::new(&parameters, 0, h + 1).unwrap();
        assert_eq!(state.plan(), clean.at(start.a - 1).1.plan());
    }
}

#[test]
fn switch_keeps_the_origin_clock_and_cancels_pre_switch_starts() {
    let switch = &vectors().switch;
    let launch = Registry::launch();
    let active = registry(|_| true);
    let mut capacity = production_clock();
    let mut difficulty = Difficulty::new(Plan::initial(&launch), 1);
    let mut rows = Vec::new();
    let end = switch.starts.last().unwrap().1;
    let mut states = vec![difficulty.clone()];
    for height in 1..=end {
        let early = (height - 1) % WINDOW;
        let warm = (height - 1) / WINDOW < switch.warm_windows;
        let full = early < if warm { 8 } else { 4 };
        let work = if height != switch.activation && (full || height == switch.activation + 4) {
            switch.score_raw
        } else {
            0
        };
        if height == switch.activation {
            assert_eq!(capacity.exponents().score, switch.warm_windows);
            difficulty = difficulty
                .successor(&launch, &active, true, height)
                .unwrap();
            assert_eq!(difficulty.plan(), &Plan::initial(&active));
        }
        let baseline = if height >= switch.first_observation {
            (0..32).map(|id| observation(id, 0, 11)).collect()
        } else {
            Vec::new()
        };
        rows.push(CheckedHeight {
            height,
            regular_baseline: baseline,
        });
        let _undo = capacity.check_height(PARENT, height, score(work)).unwrap();
        if height >= switch.activation {
            assert_eq!(
                capacity.exponents(),
                Exponents {
                    score: switch.warm_windows,
                    ..Exponents::default()
                },
                "height {height}"
            );
        }
        if let Some(&(_, first, last, scale)) = switch.windows.iter().find(|row| row.0 == height) {
            let end = closing_at(height).unwrap();
            assert_eq!((end - WINDOW + 1, end), (first, last));
            difficulty = difficulty
                .update(
                    &active,
                    height,
                    two_windows(&rows, end),
                    &price(capacity.exponents().score),
                )
                .unwrap();
            assert_eq!(
                difficulty.plan(),
                &Plan::new(&active, scale, levels(&[])).unwrap()
            );
        }
        states.push(difficulty.clone());
    }

    let parameters = OrderParameters::private_tiny();
    let calendar = parameters.trials();
    for &(a, b, scale) in &switch.starts {
        let reset = if a < switch.activation {
            0
        } else {
            switch.activation
        };
        let trial = TrialHeights::new(&parameters, reset, a).unwrap();
        assert_eq!(trial.b, b);
        assert_eq!(
            calendar
                .due(b, switch.activation)
                .unwrap()
                .map(|trial| trial.start),
            scale.map(|_| a)
        );
        if let Some(scale) = scale {
            assert_eq!(
                states[(a - 1) as usize].plan(),
                &Plan::new(&active, scale, levels(&[])).unwrap()
            );
        }
    }
    let a = switch.activation;
    assert!(calendar.due(a, a).unwrap().is_none());
    for landing in a..a + 18 {
        assert!(
            calendar.due(landing, a).unwrap().is_none(),
            "landing {landing}"
        );
    }
    for start in a + 1..=end - 17 {
        let opened = TrialHeights::new(&parameters, a, start).unwrap();
        let scale = switch
            .windows
            .iter()
            .rev()
            .find(|window| window.0 < start)
            .map_or(0, |window| window.3);
        assert_eq!(opened.j, (start - 1 - a) / 18);
        assert_eq!(opened.b, start + 17);
        assert_eq!(
            states[(start - 1) as usize].plan().scale(),
            scale,
            "start {start}"
        );
    }
    assert!(calendar.registering_starts(a, a).unwrap().is_none());
    assert_eq!(
        calendar.registering_starts(a + 1, a).unwrap(),
        Some(a + 1..=a + 1)
    );
    assert_eq!(
        calendar.registering_starts(a + 2, a).unwrap(),
        Some(a + 1..=a + 2)
    );
    let clock = &states[10248];
    let history = two_windows(&rows, 10368);
    assert_eq!(
        clock.update(&active, 10392, &history[..287], &price(10)),
        Err(DifficultyError::MissingHistory)
    );
    assert_eq!(
        clock.update(&active, 10392, history, &price(10)).unwrap(),
        states[10392]
    );
    assert!(
        states[10104]
            .update(&active, 10392, history, &price(10))
            .is_err()
    );
    assert!(
        states[10104]
            .update(&active, 10104, history, &price(10))
            .is_err()
    );
}

fn due_at_744(registry: &Registry, scale: u32, levels: Vec<u8>) -> Difficulty {
    let plan = Plan::new(registry, scale, levels).unwrap();
    let (_, work, bytes) = panel(&price(0), registry, &plan);
    let scale = u128::from(scale);
    let byte_units = ((scale + 1) * bytes).div_ceil(1 << 20);
    let multiplier = byte_units.max(scale + 1).next_power_of_two();
    let work_reserve = (scale + 2) * work + (1 << 30) + PARENT.service;
    let terms = Price::new(
        &Config::nacre(),
        PARENT.service,
        REVEAL_BYTES,
        work_reserve.div_ceil(multiplier),
        u64::from(multiplier.ilog2()),
    )
    .unwrap();
    let state = Difficulty::new(plan.clone(), 1);
    [168, 312, 456, 600]
        .into_iter()
        .fold(state, |state, close| {
            let end = closing_at(close).unwrap();
            let history = checked(end.saturating_sub(287).max(1), end, &[]);
            let next = state.update(registry, close, &history, &terms).unwrap();
            assert_eq!(next.plan(), &plan);
            next
        })
}

#[test]
fn coincident_switches_use_installed_terms_and_keep_the_delivery_close() {
    let launch = Registry::launch();
    let active = registry(|_| true);
    let changed = registry(|id| id == 1);
    let initial = due_at_744(&active, 2, levels(&[]));
    let history = checked(433, 720, &[observation(0, 0, 12)]);
    let (rows, delivery) = shadow_inputs();
    let mut clock = ShadowReplay::new(&active);
    clock.feed(&active, &rows, &delivery);
    assert_eq!(clock.at(743).0.exponents().score, 4);
    assert_eq!(clock.at(744).0.exponents().score, 5);
    let calendar = OrderParameters::private_tiny().trials();
    let terms = price(5);
    let large = price_vectors::config("large");
    let large_terms = Price::new(
        &large,
        large.service_work().unwrap(),
        REVEAL_BYTES,
        SCORE_UNIT,
        5,
    )
    .unwrap();
    for (event, after) in &vectors().boundary_switches {
        for (height, scale) in (743..=745).zip(after) {
            let enable = event == "enablement";
            let registry_changed = event == "changed registry";
            let reset = enable || registry_changed;
            let migration = event == "successful migration to larger layout";
            let (mut current, mut state) = if enable {
                (&launch, Difficulty::new(Plan::initial(&launch), 1))
            } else {
                (&active, initial.clone())
            };
            let next = if registry_changed { &changed } else { &active };
            if height <= 744 {
                state = state.successor(current, next, reset, height).unwrap();
                current = next;
            }
            if height == 744 && reset {
                assert!(matches!(
                    state.update(current, 744, &[], &terms),
                    Err(DifficultyError::Invalid(_))
                ));
                assert!(state.update(current, 888, &[], &terms).is_ok());
            } else if current.enabled_count() != 0 {
                state = state
                    .update(
                        current,
                        744,
                        &history,
                        if migration && height <= 744 {
                            &large_terms
                        } else {
                            &terms
                        },
                    )
                    .unwrap();
            }
            if height == 745 {
                state = state.successor(current, next, reset, height).unwrap();
            }
            let expected =
                if !reset && !migration || height == 745 && (registry_changed || migration) {
                    levels(&[0])
                } else {
                    levels(&[])
                };
            assert_eq!(
                (state.plan().scale(), state.plan().levels()),
                (*scale, expected.as_slice()),
                "{event} at {height}"
            );
            assert!(calendar.due(height + 16, height).unwrap().is_none());
            assert!(calendar.due(height + 17, height).unwrap().is_none());
            assert_eq!(
                calendar.due(height + 18, height).unwrap().unwrap().start,
                height + 1
            );
        }
    }
}

#[test]
fn measurement_breaks_and_registry_changes_in_the_finality_lag() {
    let active = registry(|_| true);
    for (since, expected) in [(432, 1), (433, 1), (434, 0)] {
        let mut state = Difficulty::new(Plan::new(&active, 2, levels(&[])).unwrap(), since);
        for close in [456, 600] {
            state = state.update(&active, close, &[], &price(4)).unwrap();
        }
        let rows = checked(433, 720, &[observation(0, 0, 12)]);
        assert_eq!(
            state
                .update(&active, 744, &rows, &price(5))
                .unwrap()
                .plan()
                .levels()[0],
            expected
        );
    }
    for since in [720, 721, 722] {
        let mut state = Difficulty::new(Plan::new(&active, 2, levels(&[])).unwrap(), since);
        for (close, expected) in [(744, 0), (888, 0), (1032, u8::from(since <= 721))] {
            let end = closing_at(close).unwrap();
            let rows = checked(end - 287, end, &[observation(0, 0, 12)]);
            state = state.update(&active, close, &rows, &price(5)).unwrap();
            assert_eq!(
                state.plan().levels()[0],
                expected,
                "break at {since}, close {close}"
            );
        }
    }
    let before = due_at_744(&active, 2, levels(&[]));
    let raised = before
        .update(
            &active,
            744,
            &checked(433, 720, &[observation(0, 0, 12)]),
            &price(5),
        )
        .unwrap();
    for &(tested, expected) in &vectors().thresholds.tested_levels {
        let history = checked(577, 864, &[observation(0, tested, 12)]);
        assert_eq!(
            raised
                .update(&active, 888, &history, &price(10))
                .unwrap()
                .plan()
                .levels()[0],
            expected
        );
    }
    let roster = registry(|id| [0, 1, 3].contains(&id));
    let mut prior = levels(&[1]);
    prior[0] = 7;
    prior[2] = 6;
    let state = Difficulty::new(Plan::new(&roster, 2, prior.clone()).unwrap(), 600);
    let mut entries = roster.families().to_vec();
    entries[0].enabled = false;
    entries[1].generator = 2;
    entries.push(Family {
        id: 32,
        generator: 1,
        class: FamilyClass::Short,
        enabled: true,
    });
    let successor = Registry::new(entries).unwrap();
    assert_eq!(successor.weight(0).unwrap().0, 0);
    assert_eq!(successor.weight(32).unwrap().1, 48);
    prior.push(0);
    for (height, due) in [(720, 744), (721, 744), (743, 744), (744, 888)] {
        assert!(state.successor(&roster, &successor, false, height).is_err());
        let changed = state.successor(&roster, &successor, true, height).unwrap();
        assert_eq!(
            changed.plan(),
            &Plan::new(&successor, 0, prior.clone()).unwrap()
        );
        let after = changed.update(&successor, due, &[], &price(5)).unwrap();
        assert_eq!(
            after.plan(),
            &Plan::new(&successor, 2, prior.clone()).unwrap()
        );
        let schedule = after.plan().schedule(&successor).unwrap();
        assert_eq!(
            schedule
                .bands()
                .iter()
                .map(|b| b.family().id)
                .collect::<Vec<_>>(),
            [1, 1, 3, 32]
        );
    }
    // Disabled and newly appended levels also survive a same-registry change.
    let data = Difficulty::new(Plan::new(&successor, 0, prior).unwrap(), 744);
    assert_eq!(
        data.successor(&successor, &successor, false, 745).unwrap(),
        data
    );
}

#[test]
fn rotation_continues_after_capacity_miss_and_respects_saturation() {
    let mixed = registry(|id| [0, 1, 3].contains(&id));
    let first = due_at_744(&mixed, 1, levels(&[]));
    let hold = Price::new(
        &Config::nacre(),
        PARENT.service,
        REVEAL_BYTES,
        SCORE_UNIT,
        1,
    )
    .unwrap();
    let second = first
        .update(&mixed, 744, &checked(433, 720, &[]), &hold)
        .unwrap()
        .update(&mixed, 888, &checked(577, 864, &[]), &hold)
        .unwrap();
    assert_eq!(first.plan().scale(), 1);
    assert_eq!(first.plan(), second.plan());
    let obs = [0, 1, 3].map(|id| observation(id, 0, 12));
    for &(service, first_id, second_id) in &vectors().rotation {
        let terms = Price::new(
            &Config::nacre(),
            service,
            REVEAL_BYTES,
            93_386_710_045_437,
            5,
        )
        .unwrap();
        for (close, start, previous, raised) in [
            (744, 433, &first, first_id),
            (1032, 721, &second, second_id),
        ] {
            let state = previous
                .update(&mixed, close, &checked(start, start + 287, &obs), &terms)
                .unwrap();
            assert_eq!(
                state.plan(),
                &Plan::new(&mixed, 2, levels(raised.as_slice())).unwrap(),
                "close {close}, service {service}"
            );
        }
    }

    let both = registry(|id| id == 0 || id == 3);
    let held = registry(|id| id == 3);
    for (level, expected) in [(5, 6), (6, 7), (7, 7)] {
        let mut prior = levels(&[]);
        prior[0] = level;
        let before = due_at_744(&both, 2, prior);
        let saturated = before
            .update(
                &both,
                744,
                &checked(433, 720, &[observation(0, level, 12)]),
                &price(34),
            )
            .unwrap();
        assert_eq!(saturated.plan().scale(), 4);
        assert_eq!(saturated.plan().levels()[0], expected);
        let cut = saturated
            .update(&both, 888, &checked(577, 864, &[]), &price(0))
            .unwrap();
        assert_eq!(cut.plan().scale(), 0);
        assert_eq!(cut.plan().levels(), saturated.plan().levels());
        assert!(cut.plan().schedule(&both).unwrap().bands().is_empty());
        let recovered = cut
            .update(&both, 1032, &checked(721, 1008, &[]), &price(34))
            .unwrap();
        assert_eq!(recovered.plan().scale(), 2);
        assert_eq!(recovered.plan().levels(), cut.plan().levels());
        let state = cut.successor(&both, &held, true, 888).unwrap();
        let resumed = state.update(&held, 1032, &[], &price(34)).unwrap();
        assert_eq!(resumed.plan().scale(), 1);
        assert_eq!(resumed.plan().levels(), cut.plan().levels());
        assert_eq!(
            resumed.plan().schedule(&held).unwrap().bands()[0]
                .family()
                .id,
            3
        );
    }
}

#[test]
fn comparison_stream_and_work_reserve_boundaries() {
    let config = Config::nacre();
    let short = registry(|id| id == 0);
    for (stream, scale, chosen) in [
        (u128::from(u64::MAX) - 1, 1, 1),
        (u128::from(u64::MAX), 2, 2),
        (u128::from(u64::MAX) + 1, 1, 0),
    ] {
        let comparisons = u128::from(scale) + 1;
        let reveal = stream / comparisons - 80_248 - 56 - 1067 * 16 * u128::from(scale);
        let terms = Price::new(&config, PARENT.service, reveal, SCORE_UNIT, 64).unwrap();
        assert_eq!(
            panel(
                &terms,
                &short,
                &Plan::new(&short, scale, levels(&[])).unwrap()
            )
            .2 * comparisons,
            stream
        );
        let state = Difficulty::new(Plan::new(&short, scale / 2, levels(&[])).unwrap(), 1);
        assert_eq!(
            state
                .update(&short, 168, &[], &terms)
                .unwrap()
                .plan()
                .scale(),
            chosen,
            "byte envelope {stream}"
        );
    }
    for &(families, desired, rows, size, stream) in &vectors().stream_rosters {
        let retrieval = Registry::new(
            (0..families)
                .map(|id| Family {
                    id: id as u64,
                    generator: 2,
                    class: FamilyClass::Retrieval,
                    enabled: true,
                })
                .collect(),
        )
        .unwrap();
        let plan = Plan::new(&retrieval, 8192, vec![7; families]).unwrap();
        let terms = price(100);
        let (actual_rows, _, actual_bytes) = panel(&terms, &retrieval, &plan);
        assert_eq!(
            (actual_rows, actual_bytes, 8193 * actual_bytes),
            (rows, size, stream)
        );
        assert_eq!(
            Difficulty::new(plan, 1)
                .update(&retrieval, 168, &[], &terms)
                .unwrap()
                .plan()
                .scale(),
            desired
        );
    }
    let plan = Plan::new(&short, 1, levels(&[])).unwrap();
    let max_service = u128::MAX - 3 * 161_106_775_571_456 - (1 << 30);
    for (service, expected) in [(max_service - 1, 1), (max_service, 1), (max_service + 1, 0)] {
        let terms = Price::new(&config, service, REVEAL_BYTES, u128::MAX, 1).unwrap();
        assert_eq!(
            panel(&terms, &short, &plan),
            (1560, 161_106_775_571_456, 162_912)
        );
        assert_eq!(
            Difficulty::new(Plan::initial(&short), 1)
                .update(&short, 168, &[], &terms)
                .unwrap()
                .plan()
                .scale(),
            expected
        );
    }
    assert!(Price::new(&config, PARENT.service, REVEAL_BYTES, 0, 0).is_err());
    for exp in [u64::MAX - 1, u64::MAX] {
        let terms = price(exp);
        assert_eq!(
            terms
                .slots(terms.panel(&plan.schedule(&short).unwrap()).unwrap())
                .unwrap(),
            u64::MAX
        );
    }
}

// Feed enough disjoint windows from genesis to establish the exponent, and
// one additional held window because its first 24 observations overlap the lag.
fn established_clock(exponent: u64, full: Delivery) -> (CapacityController, u64) {
    let mut cap = production_clock();
    let end = (exponent + 1) * WINDOW;
    for h in 1..=end {
        let within = (h - 1) % WINDOW;
        let count = if h <= exponent * WINDOW { 8 } else { 4 };
        let work = if within < count {
            full
        } else {
            Delivery::default()
        };
        let _undo = cap.check_height(PARENT, h, work).unwrap();
    }
    assert_eq!(cap.exponents().score, exponent);
    (cap, end)
}

#[test]
fn retrieval_delivery_points_and_no_credit_only_work() {
    let parameters = CapacityParameters::default();
    for &UsefulRow(ref name, scale, level, exp, added, positions, raw, points, total, after) in
        &vectors().useful.examples
    {
        let registry = registry(|id| name != "retrieval disabled" || id != 3);
        let plan = Plan::new(&registry, scale, vec![level; 32]).unwrap();
        let schedule = plan.schedule(&registry).unwrap();
        assert_eq!(schedule.retrieval_positions(), added, "{name}");
        assert_eq!(u128::from(BASELINE) + added, positions, "{name}");
        let edits = (0..6).map(|_| DeliveryEdit {
            quality: 1,
            destinations: std::iter::empty::<Result<DeliveryFootprint<'static>, Error>>(),
        });
        let work =
            useful_delivery_footprints(true, positions, &[PARENT.coefficients; 7], edits).unwrap();
        assert_eq!((work.score_work, work.draw_positions), (raw, positions));
        let (mut capacity, start) = established_clock(exp, score(u128::MAX));
        assert_eq!(
            parameters
                .points(PARENT, work, capacity.exponents())
                .unwrap(),
            [points, 0, 0, 0]
        );
        assert_eq!(points * WINDOW, total);
        for h in start + 1..=start + WINDOW + LAG {
            let _undo = capacity
                .check_height(
                    PARENT,
                    h,
                    if h <= start + WINDOW {
                        work
                    } else {
                        Delivery::default()
                    },
                )
                .unwrap();
        }
        assert_eq!(
            capacity.exponents(),
            Exponents {
                score: after,
                ..Exponents::default()
            },
            "{name}"
        );
    }
    for (quality, units) in [(i64::MIN, 8), (-1, 8), (0, 8), (1, 12), (i64::MAX, 12)] {
        for timely in [true, false] {
            let edits = [1, 1, quality].map(|quality| DeliveryEdit {
                quality: i128::from(quality),
                destinations: std::iter::empty::<Result<DeliveryFootprint<'static>, Error>>(),
            });
            let delivery =
                useful_delivery_footprints(timely, 5_647_232, &[2, 3, 3, 4], edits).unwrap();
            assert_eq!(
                delivery.score_work,
                if timely { units * 5_647_232 } else { 0 }
            );
        }
    }
    let edits = [DeliveryEdit {
        quality: 0,
        destinations: std::iter::empty::<Result<DeliveryFootprint<'static>, Error>>(),
    }];
    assert_eq!(
        useful_delivery_footprints(true, 5_647_232, &[2, 3], edits).unwrap(),
        Delivery::default()
    );
}

#[test]
fn independent_delivery_meters_at_cut_hold_and_raise_thresholds() {
    let full = Delivery {
        score_work: 1_440_000_000_000_000,
        bytes: 8_589_934_592,
        positions: 65_536,
        registrations: 8,
        ..Delivery::default()
    };
    let row = Delivery {
        score_work: 1_439_999_999_664_724,
        bytes: 8_589_934_590,
        positions: 65_535,
        productive_destinations: 131_071,
        ..Delivery::default()
    };
    let extra = Delivery {
        score_work: 335_277,
        bytes: 2,
        positions: 1,
        productive_destinations: 1,
        ..Delivery::default()
    };
    let params = CapacityParameters::default();
    let (seeded, start) = established_clock(1, full);
    let initial = Exponents {
        score: 1,
        data: 1,
        positions: 1,
        registration: 1,
    };
    assert_eq!(seeded.exponents(), initial);
    assert_eq!(
        params.points(PARENT, row, initial).unwrap(),
        [4_294_967_295, 4_294_967_295, 4_294_901_760, 4_294_934_528]
    );
    assert_eq!(
        params.points(PARENT, extra, initial).unwrap(),
        [1, 1, 65_536, 32_768]
    );
    for (threshold, after) in [(4, [0, 1, 1]), (8, [1, 2, 2])] {
        for (delta, expected) in [-1, 0, 1].into_iter().zip(after) {
            let mut clock = seeded.clone();
            for i in 1..=WINDOW + LAG {
                let delivery = if i < threshold || i == threshold && delta >= 0 {
                    full
                } else if i == threshold && delta == -1 {
                    row
                } else if i == threshold + 1 && delta == 1 {
                    extra
                } else {
                    Delivery::default()
                };
                let _undo = clock.check_height(PARENT, start + i, delivery).unwrap();
            }
            assert_eq!(
                clock.exponents(),
                Exponents {
                    score: expected,
                    data: expected,
                    positions: expected,
                    registration: expected
                }
            );
        }
    }
}

#[test]
fn clock_and_trial_deadline_neighbors() {
    let parameters = OrderParameters::private_tiny();
    let last = u64::MAX - 117;
    for (start, succeeds) in [
        (0, false),
        (1, true),
        (2, true),
        (last - 1, true),
        (last, true),
        (last + 1, false),
    ] {
        assert_eq!(
            TrialHeights::new(&parameters, 0, start).is_ok(),
            succeeds,
            "start {start}"
        );
    }
    let (mut capacity, end) = established_clock(1, score(u128::MAX));
    let original = capacity.clone();
    let empty = Delivery::default();
    assert!(capacity.check_height(PARENT, end, empty).is_err());
    assert!(capacity.check_height(PARENT, end + 2, empty).is_err());
    assert_eq!(capacity, original);
    let undo = capacity.check_height(PARENT, end + 1, empty).unwrap();
    capacity.undo(undo).unwrap();
    assert_eq!(capacity, original);
}

#[test]
fn checked_history_processes_admitted_faults_through_descendant_24() {
    let _work = crate::work::test_work();
    let fixture = Temp::new();
    let mut node = fixture.current_node();
    let table = nacre_rules::ParameterTable::private_tiny();
    let order = OrderParameters::private_tiny();
    let mut history =
        BlockHistory::new(&super::tiny_genesis::genesis(&table).genesis, &order).unwrap();
    let cases = &vectors().finality;
    let mut id = parent_id(&node);
    assert_eq!(history.tip_id(), id);
    let mut admitted = None;
    for height in 1..=cases.cases.last().unwrap().1 {
        let input = ordinary(&node, id, 1, &[]).unwrap();
        let header = BlockHeader::decode_exact(&input.header).unwrap();
        id = node.stage(input).unwrap();
        let checked = history
            .check_body(&history.stage(header).unwrap(), CheckedBody::Ordinary)
            .unwrap();
        history.push_checked(checked).unwrap();
        assert_eq!(history.tip_id(), id);
        if height == cases.origin {
            admitted = Some(id);
        }
        for &(descendants, tip, pinned) in &cases.cases {
            if tip != height {
                continue;
            }
            assert_eq!(height - cases.origin, descendants);
            let fault = admitted.unwrap();
            if cases.before_pin.contains(&descendants) {
                // The caller has already adjudicated the fault and drains
                // it before advancing the checkpoint for this descendant.
                let mut timely = history.clone();
                let change = timely.invalidate(cases.origin, fault).unwrap();
                assert_eq!(change.common_height, cases.origin - 1);
                assert_eq!(
                    change.detach,
                    (cases.origin..=tip)
                        .rev()
                        .map(|h| history.id_at(h).unwrap())
                        .collect::<Vec<_>>()
                );
                assert!(change.attach.is_empty());
                assert!(timely.conflict().is_none());
                assert!(timely.select([&history]).unwrap().is_none());
                assert_eq!(timely.tip_id(), history.id_at(cases.origin - 1).unwrap());
            }
            if cases.after_pin.contains(&descendants) {
                let mut late = history.clone();
                assert_eq!(late.advance_checkpoint().unwrap(), pinned);
                assert_eq!(
                    late.invalidate(cases.origin, fault),
                    Err(Error::InvalidValue("checkpoint conflict"))
                );
                assert_eq!(
                    late.conflict(),
                    Some(Conflict::ProvenError {
                        height: cases.origin,
                        block_id: fault
                    })
                );
                assert_eq!(late.tip_id(), id);
                assert!(late.advance_checkpoint().is_err());
            }
        }
        if height >= 24 {
            assert_eq!(history.advance_checkpoint().unwrap(), height - 24);
        }
    }
}
