//! A/B/S statistics (03:26–42, 05:1539–1612,1665–1735). Every case is
//! framed as canonical rows, scanned once together with the result commitments
//! and measured from those same rows. The shared arithmetic recipes, the
//! literal spec examples, the projected-row statistics and the policy-0
//! oracle must all agree with the streamed result.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use nacre_codec::{Error, Hash, HashContext, List, exam::QUOTAS, h, merkle_root};
use nacre_rules::{
    ParameterTable,
    outcome::{Family, Plan, Registry, Schedule, VarianceTerm},
};
use serde::Deserialize;

use crate::OrderParameters;
use crate::node::body;
use crate::node::policy1::columns::{RowLayout, StoredEntry};
use crate::node::policy1::stats::{self, Accumulator, BandTally, Comparisons, score_bands};
use crate::outcome_settlement::{
    Claim, ComparisonBinding, CreditedPrefix, PairedStatistics, ScoreRow, Statistic,
    paired_statistics,
};

const F: u64 = 1 << 32;
const LOSS_MAX: u64 = 128 * 525 * F;
const STORED: usize = 1544;
const LOSS_MARGIN: u64 = 42_949_673;
const GRADED_MARGIN: u64 = 21_474_836;
const STATISTICS: &str =
    include_str!("../../../../../../reference/traces-node/arithmetic/statistics.jsonl");

// ---- Rows, columns and a direct encoding ---------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct Score {
    value: u64,
    checks: Vec<u64>,
}

fn check_count(kind: u8) -> usize {
    match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    }
}

fn kind_start(kind: u8) -> usize {
    QUOTAS[..usize::from(kind)]
        .iter()
        .map(|&q| q as usize)
        .sum()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Narrow,
    Migration,
    Regular,
}

/// One frozen draw: the stored selection and, when regular, its schedule.
struct Draw {
    id: Hash,
    stored: Vec<StoredEntry>,
    schedule: Option<Schedule>,
    form: Form,
}

/// One model's scores at every position of a draw.
type Column = Vec<Score>;

impl Draw {
    fn new(form: Form, schedule: Option<Schedule>) -> Self {
        assert_eq!(form == Form::Regular, schedule.is_some());
        let mut stored = Vec::new();
        for (kind, quota) in (0u8..).zip(QUOTAS) {
            for i in 0..quota {
                // Bucket ordinals distinct from the draw's `i`.
                let ordinal = (11 * i + u32::from(kind) + 2) % (quota + 3);
                stored.push(StoredEntry { kind, ordinal });
            }
        }
        let tag = match form {
            Form::Narrow => 1,
            Form::Migration => 2,
            Form::Regular => 3 + schedule.as_ref().unwrap().rows(),
        };
        let mut id = [0x16; 32];
        id[..8].copy_from_slice(&tag.to_le_bytes());
        Self {
            id,
            stored,
            schedule,
            form,
        }
    }

    fn regular(schedule: Schedule) -> Self {
        Self::new(Form::Regular, Some(schedule))
    }

    fn rows(&self) -> usize {
        self.schedule.as_ref().map_or(STORED, |s| s.rows() as usize)
    }

    fn row_layout(&self) -> RowLayout {
        match self.form {
            Form::Narrow => RowLayout::narrow(self.id, &self.stored),
            Form::Migration => RowLayout::migration(self.id, &self.stored),
            Form::Regular => {
                RowLayout::regular(self.id, &self.stored, self.schedule.as_ref().unwrap())
            }
        }
        .unwrap()
    }

    /// `(kind, ordinal, history cap)` at each position.
    fn recipes(&self) -> Vec<(u8, u32, usize)> {
        let mut recipes: Vec<_> = self
            .stored
            .iter()
            .map(|e| (e.kind, e.ordinal, if e.kind >= 17 { 64 } else { 0 }))
            .collect();
        for band in self.schedule.iter().flat_map(Schedule::bands) {
            recipes.extend((0..band.quota()).map(|i| (25, i, band.output_ids())));
        }
        recipes
    }

    fn blank(&self) -> Column {
        self.recipes()
            .iter()
            .map(|&(kind, _, _)| Score {
                value: 0,
                checks: vec![0; check_count(kind)],
            })
            .collect()
    }

    fn band_position(&self, id: u64, level: u8, i: u32) -> usize {
        let band = self
            .schedule
            .as_ref()
            .unwrap()
            .bands()
            .iter()
            .find(|b| (b.family().id, b.level()) == (id, level))
            .unwrap();
        assert!(i < band.quota());
        (band.first() + u64::from(i)) as usize
    }

    /// Set W wins, L losses and H success ties, then failure ties.
    fn set_band(&self, columns: [&mut Column; 2], band: (u64, u8), counts: [u32; 3]) {
        let [w, l, t] = counts;
        let [parent, child] = columns;
        for i in 0..w + l + t {
            let p = self.band_position(band.0, band.1, i);
            parent[p].value = if i >= w { F } else { 0 };
            child[p].value = if i < w || i >= w + l { F } else { 0 };
        }
    }
}

fn leb(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 128 {
        out.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

fn model(e: usize) -> Hash {
    let mut id = [0xa0; 32];
    id[..8].copy_from_slice(&(e as u64).to_le_bytes());
    id
}

/// A history depends only on the endpoint model and the position, so a
/// shared endpoint is byte-identical.
fn history(e: usize, p: usize) -> u32 {
    ((e * 7919 + p * 31) % 150_000) as u32
}

struct Body {
    list: Vec<u8>,
    rows: Vec<Vec<u8>>,
    root: Hash,
    count: u64,
    models: Vec<Hash>,
    first: u64,
}

fn encode_score(raw: &mut Vec<u8>, score: &Score) {
    raw.extend(score.value.to_le_bytes());
    raw.extend(leb(score.checks.len() as u64));
    for check in &score.checks {
        raw.extend(check.to_le_bytes());
    }
}

fn row_bytes(
    draw: &Draw,
    comparison: u64,
    position: usize,
    recipe: (u8, u32, usize),
    scores: [&Score; 2],
    endpoints: [usize; 2],
) -> Vec<u8> {
    let (kind, ordinal, cap) = recipe;
    let mut raw = comparison.to_le_bytes().to_vec();
    match draw.form {
        Form::Narrow => raw.extend((position as u16).to_le_bytes()),
        _ => raw.extend((position as u64).to_le_bytes()),
    }
    raw.push(kind);
    raw.extend(ordinal.to_le_bytes());
    encode_score(&mut raw, scores[0]);
    encode_score(&mut raw, scores[1]);
    if cap > 0 {
        for e in endpoints {
            raw.extend(leb(1));
            raw.extend(history(e, position).to_le_bytes());
        }
    }
    raw
}

impl Body {
    fn new(draw: &Draw, columns: &[Column], first: u64) -> Self {
        let recipes = draw.recipes();
        let models: Vec<_> = (0..columns.len()).map(model).collect();
        let mut rows = Vec::new();
        for j in 0..columns.len() - 1 {
            for (p, &recipe) in recipes.iter().enumerate() {
                let scores = [&columns[j][p], &columns[j + 1][p]];
                rows.push(row_bytes(
                    draw,
                    first + j as u64,
                    p,
                    recipe,
                    scores,
                    [j, j + 1],
                ));
            }
        }
        Self::from_rows(draw, rows, models, first)
    }

    /// The direct list encoding with its result IDs and root rebound.
    fn from_rows(draw: &Draw, rows: Vec<Vec<u8>>, models: Vec<Hash>, first: u64) -> Self {
        let version: u16 = if draw.form == Form::Narrow { 2 } else { 3 };
        let count = rows.len() as u64;
        let mut list = leb(count);
        let mut ids = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            let j = index / draw.rows();
            let prefix = [
                &version.to_le_bytes()[..],
                &draw.id,
                &models[j],
                &models[j + 1],
            ]
            .concat();
            list.extend(row);
            ids.push(h(HashContext::ExamResult, &[&prefix[..], row].concat()));
        }
        Self {
            list,
            rows,
            root: merkle_root(&ids),
            count,
            models,
            first,
        }
    }
}

type Observed = Vec<Vec<Statistic>>;

fn measure_with(
    draw: &Draw,
    body: &Body,
    rules: &OrderParameters,
) -> Result<(Vec<PairedStatistics>, Observed), Error> {
    let layout = draw.row_layout();
    let mut observed: BTreeMap<u64, Vec<Statistic>> = BTreeMap::new();
    let (columns, measured) = stats::scan(
        &body.list,
        Comparisons {
            layout: &layout,
            schedule: draw.schedule.as_ref(),
            first: body.first,
            models: &body.models,
        },
        body.count,
        &body.root,
        rules,
        |comparison, statistic| observed.entry(comparison).or_default().push(statistic),
    )?;
    assert_eq!(columns.root, body.root);
    assert_eq!(columns.comparisons.len(), measured.len());
    Ok((measured, observed.into_values().collect()))
}

fn measure(draw: &Draw, columns: &[Column]) -> (Vec<PairedStatistics>, Observed) {
    measure_with(
        draw,
        &Body::new(draw, columns, 1),
        &OrderParameters::default(),
    )
    .unwrap()
}

fn measure_one(draw: &Draw, parent: &Column, child: &Column) -> PairedStatistics {
    measure_one_with(draw, parent, child, &OrderParameters::default())
}

fn measure_one_with(
    draw: &Draw,
    parent: &Column,
    child: &Column,
    rules: &OrderParameters,
) -> PairedStatistics {
    let columns = [parent.clone(), child.clone()];
    let (mut measured, observed) =
        measure_with(draw, &Body::new(draw, &columns, 1), rules).unwrap();
    // The pull-based projection over the same rows is an independent path.
    let mut projected = Vec::new();
    let expected = paired_statistics(
        ComparisonBinding {
            draw: draw.id,
            before: model(0),
            after: model(1),
        },
        draw.schedule.as_ref().unwrap_or(&stored_schedule()),
        rules,
        parent.iter().zip(child).map(|(a, b)| {
            Ok([a, b].map(|s| ScoreRow {
                value: s.value,
                checks: List::new(s.checks.clone()).unwrap(),
            }))
        }),
        |statistic| projected.push(statistic),
    )
    .unwrap();
    assert_eq!(measured, [expected]);
    assert_eq!(observed, [projected]);
    measured.pop().unwrap()
}

fn stored_schedule() -> Schedule {
    let registry = Registry::launch();
    Plan::initial(&registry).schedule(&registry).unwrap()
}

fn registry(enabled: &[u64]) -> Registry {
    let families = Registry::launch()
        .families()
        .iter()
        .map(|&family| Family {
            enabled: enabled.contains(&family.id),
            ..family
        })
        .collect();
    Registry::new(families).unwrap()
}

fn schedule(enabled: &[u64], scale: u32, levels: &[(u64, u8)]) -> Schedule {
    let registry = registry(enabled);
    let levels = registry
        .families()
        .iter()
        .map(|f| levels.iter().find(|l| l.0 == f.id).map_or(0, |l| l.1))
        .collect();
    Plan::new(&registry, scale, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

type Decision = (i64, u64, u128, bool, bool);

fn decision(stats: &PairedStatistics) -> Decision {
    (
        stats.quality,
        stats.se,
        stats.threshold,
        stats.guards_pass,
        stats.quality_pass,
    )
}

fn failed_guards(observed: &[Statistic]) -> Vec<(usize, usize)> {
    observed
        .iter()
        .filter_map(|s| match *s {
            Statistic::StoredGuard {
                kind,
                column,
                passed: false,
                ..
            } => Some((kind, column)),
            _ => None,
        })
        .collect()
}

fn failed_bands(observed: &[Statistic]) -> Vec<(u64, u8)> {
    observed
        .iter()
        .filter_map(|s| match s {
            Statistic::GeneratedBand(b) if !b.guard_pass => {
                Some((b.band.family().id, b.band.level()))
            }
            _ => None,
        })
        .collect()
}

// ---- The shared arithmetic recipes ----------------------------------------

#[derive(Deserialize)]
struct StoredSpan(u8, u32, u32, (u64, Vec<u64>), (u64, Vec<u64>));

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct BandExpected(u64, u8, u32, u32, u32, u32, u32, u128, u128, u128, bool);

#[derive(Deserialize)]
struct Expected {
    loss: [i128; 2],
    behavior: [i128; 2],
    base: [i128; 2],
    guards: Vec<(usize, usize, i128, i128, bool)>,
    stored_variance: Vec<(usize, u128, u128, u128)>,
    bands: Vec<BandExpected>,
    weight_divisor: u128,
    weighted_successes: [u128; 2],
    variance_total: u128,
    endpoints: [i64; 2],
    decision: Decision,
}

#[derive(Deserialize)]
struct Recipe {
    name: String,
    enabled: BTreeSet<u64>,
    scale: u32,
    levels: BTreeMap<u64, u8>,
    stored: Vec<StoredSpan>,
    outcomes: Vec<(u64, u8, u32, u32, u32)>,
    expected: Expected,
}

fn recipes() -> &'static [Recipe] {
    static RECIPES: OnceLock<Vec<Recipe>> = OnceLock::new();
    RECIPES.get_or_init(|| {
        STATISTICS
            .lines()
            .map(|line| serde_json::from_str(line).expect("arithmetic recipe"))
            .collect()
    })
}

impl Recipe {
    fn draw(&self) -> Draw {
        let enabled: Vec<_> = self.enabled.iter().copied().collect();
        let levels: Vec<_> = self.levels.iter().map(|(&id, &l)| (id, l)).collect();
        Draw::regular(schedule(&enabled, self.scale, &levels))
    }

    fn columns(&self, draw: &Draw) -> [Column; 2] {
        let [mut parent, mut child] = [draw.blank(), draw.blank()];
        for StoredSpan(kind, first, length, left, right) in &self.stored {
            for i in *first..first + length {
                let p = kind_start(*kind) + i as usize;
                parent[p] = Score {
                    value: left.0,
                    checks: left.1.clone(),
                };
                child[p] = Score {
                    value: right.0,
                    checks: right.1.clone(),
                };
            }
        }
        for &(id, level, w, l, t) in &self.outcomes {
            draw.set_band([&mut parent, &mut child], (id, level), [w, l, t]);
        }
        [parent, child]
    }
}

/// The policy-0 oracle on narrow items built from the same columns.
fn policy0(parent: &Column, child: &Column) -> (i128, u128, bool, bool) {
    let draw = Draw::new(Form::Narrow, None);
    let score = |s: &Score| body::Score {
        value: s.value,
        checks: List::new(s.checks.clone()).unwrap(),
    };
    let items: Vec<_> = draw
        .stored
        .iter()
        .enumerate()
        .map(|(p, entry)| body::Item {
            comparison: 1,
            position: p as u16,
            kind: entry.kind,
            ordinal: entry.ordinal,
            baseline: score(&parent[p]),
            child: score(&child[p]),
            histories: None,
        })
        .collect();
    crate::node::items::statistics(&items, &OrderParameters::default()).unwrap()
}

#[test]
fn shared_recipes_from_wide_rows() {
    let mut stored_only = 0;
    for recipe in recipes() {
        let name = &recipe.name;
        let draw = recipe.draw();
        let [parent, child] = recipe.columns(&draw);
        let (measured, observed) = measure(&draw, &[parent.clone(), child.clone()]);
        let [stats] = &measured[..] else { panic!() };
        let want = &recipe.expected;
        assert_eq!(decision(stats), want.decision, "{name}");
        assert_eq!(stats.loss, want.loss, "{name}");
        assert_eq!(stats.graded, want.behavior, "{name}");
        assert_eq!(stats.base, want.base, "{name}");
        assert_eq!(stats.endpoints, want.endpoints, "{name}");
        assert_eq!(stats.weight_divisor, want.weight_divisor, "{name}");
        assert_eq!(stats.weighted_successes, want.weighted_successes, "{name}");
        assert_eq!(stats.variance, want.variance_total, "{name}");
        assert_eq!(
            stats.binding,
            ComparisonBinding {
                draw: draw.id,
                before: model(0),
                after: model(1),
            }
        );
        let mut guards = Vec::new();
        let mut variances = Vec::new();
        let mut bands = Vec::new();
        for statistic in &observed[0] {
            match *statistic {
                Statistic::StoredGuard {
                    kind,
                    column,
                    sums: [a, b],
                    passed,
                } => guards.push((kind, column, a, b, passed)),
                Statistic::StoredVariance {
                    kind,
                    term:
                        VarianceTerm {
                            numerator,
                            divisor,
                            ceiling,
                        },
                } => variances.push((kind, numerator, divisor, ceiling)),
                Statistic::GeneratedBand(b) => bands.push(BandExpected(
                    b.band.family().id,
                    b.band.level(),
                    b.band.quota(),
                    b.paired.wins,
                    b.paired.losses,
                    b.paired.both_pass,
                    b.both_fail,
                    b.variance.numerator,
                    b.variance.divisor,
                    b.variance.ceiling,
                    b.guard_pass,
                )),
            }
        }
        // Every old guard and stratum is reported in kind order, listed or not.
        assert_eq!(guards.len(), 25 + 4, "{name}");
        assert_eq!(variances.len(), 17, "{name}");
        for listed in &want.guards {
            assert!(guards.contains(listed), "{name} {listed:?}");
        }
        for g in &guards {
            if !want.guards.iter().any(|w| (w.0, w.1) == (g.0, g.1)) {
                assert_eq!((g.2, g.3, g.4), (0, 0, true), "{name}");
            }
        }
        for listed in &want.stored_variance {
            assert!(variances.contains(listed), "{name} {listed:?}");
        }
        assert_eq!(bands, want.bands, "{name}");
        // The projected pull path, and policy 0 where no band exists.
        let projected = measure_one(&draw, &parent, &child);
        assert_eq!(&projected, stats);
        if draw.rows() == STORED {
            stored_only += 1;
            let narrow = Draw::new(Form::Narrow, None);
            let migration = Draw::new(Form::Migration, None);
            let p: Column = parent[..STORED].to_vec();
            let c: Column = child[..STORED].to_vec();
            for other in [&narrow, &migration] {
                let (m, _) = measure(other, &[p.clone(), c.clone()]);
                assert_eq!(decision(&m[0]), decision(stats), "{name}");
                assert_eq!(m[0].endpoints, stats.endpoints, "{name}");
            }
            let (delta, se, guards_pass, quality_pass) = policy0(&p, &c);
            assert_eq!(
                (delta, se, guards_pass, quality_pass),
                (
                    i128::from(stats.quality),
                    u128::from(stats.se),
                    stats.guards_pass,
                    stats.quality_pass,
                ),
                "{name}"
            );
        }
    }
    assert_eq!((recipes().len(), stored_only), (171, 37));
}

// ---- 05:1726 examples -----------------------------------------------------

/// One 05:1726 row: (r, n, w, l, D, se, required G, clears).
type Example = (u32, u32, u32, u32, i64, u64, u128, bool);

/// One isolated family in a fully enabled roster, every veto passing and no
/// credit (05:1736–1739).
fn isolated(id: u64, scale: u32, level: u8, counts: [u32; 2]) -> PairedStatistics {
    let all: Vec<u64> = (0..32).collect();
    let draw = Draw::regular(schedule(&all, scale, &[(id, level)]));
    let [mut parent, mut child] = [draw.blank(), draw.blank()];
    let [w, l] = counts;
    for e in if level == 0 { vec![0] } else { vec![0, level] } {
        draw.set_band([&mut parent, &mut child], (id, e), [w, l, 0]);
    }
    measure_one(&draw, &parent, &child)
}

#[test]
fn seven_examples_and_retrieval_equivalents() {
    // (r, n, w, l, D, se, required G, clears)
    let table: [Example; 7] = [
        (1, 16, 1, 0, 524288, 524288, 4198599, false),
        (1, 16, 12, 0, 6291456, 937875, 7507295, false),
        (1, 16, 13, 0, 6815744, 845389, 6767407, true),
        (4, 64, 32, 0, 4194304, 528433, 4231759, false),
        (4, 64, 33, 0, 4325376, 528175, 4229695, true),
        (128, 1024, 51, 8, 352256, 43830, 354935, false),
        (128, 1024, 51, 7, 360448, 43412, 351591, true),
    ];
    for (r, n, w, l, d, se, g, clears) in table {
        // At r=128 the family is at h=32 with the counts in each of two strata.
        let level = if r == 128 { 5 } else { 0 };
        let stats = isolated(0, r, level, [w, l]);
        assert_eq!(decision(&stats), (d, se, g, true, clears), "r={r} n={n}");
        assert_eq!(16 * r / if level > 0 { 2 } else { 1 }, n);
        if r == 4 {
            // At r=1 retrieval alone reproduces both n=64 rows.
            assert_eq!(decision(&isolated(3, 1, 0, [w, l])), decision(&stats));
        }
    }

    // Two wins in each class 0 family and eight in retrieval at r=1.
    let all: Vec<u64> = (0..32).collect();
    let draw = Draw::regular(schedule(&all, 1, &[]));
    let [mut parent, mut child] = [draw.blank(), draw.blank()];
    for id in 0..32 {
        let wins = if id == 3 { 8 } else { 2 };
        draw.set_band([&mut parent, &mut child], (id, 0), [wins, 0, 0]);
    }
    let stats = measure_one(&draw, &parent, &child);
    assert_eq!(
        decision(&stats),
        (33554432, 4003553, 32032719, true, true),
        "combined roster"
    );
}

// ---- Old vetoes, alone and together ---------------------------------------

/// Every old guard column `(kind, column)` in report order.
fn guard_columns() -> Vec<(u8, usize)> {
    (0u8..25)
        .flat_map(|kind| (0..=check_count(kind)).map(move |c| (kind, c)))
        .collect()
}

fn binary_guard(kind: u8, column: usize) -> bool {
    kind >= 17 || (column > 0 && kind != 9)
}

/// Put one guard `excess` units past its limit `Σchild + n×margin ≥ Σparent`
/// (negative is inside it). The parent leads by the margin on every
/// observation, so the stratum's variance stays at most one ceiling. With
/// `child_side` the excess moves the child; otherwise the parent.
fn set_guard(
    columns: [&mut Column; 2],
    (kind, column): (u8, usize),
    margin: u64,
    excess: i64,
    child_side: bool,
) {
    let [parent, child] = columns;
    let start = kind_start(kind);
    let n = QUOTAS[usize::from(kind)] as usize;
    let mut set = |i: usize, a: u64, b: u64| {
        let (p, c) = (&mut parent[start + i], &mut child[start + i]);
        if column == 0 {
            (p.value, c.value) = (a, b);
        } else {
            (p.checks[column - 1], c.checks[column - 1]) = (a, b);
        }
    };
    if binary_guard(kind, column) {
        // Success counts in F units: n × margin must be whole successes.
        let slack = (n as u64 * margin / F) as i64;
        assert_eq!(slack as u64 * F, n as u64 * margin, "margin on {kind}");
        let (parent_successes, child_successes) = if child_side {
            (2 + slack, 2 - excess)
        } else {
            (2 + slack + excess, 2)
        };
        for i in 0..n as i64 {
            set(
                i as usize,
                if i < parent_successes { F } else { 0 },
                if i < child_successes { F } else { 0 },
            );
        }
        return;
    }
    // Tick-valued: utility x on a common scale, the first observation moved.
    let base = 100i64;
    let margin = margin as i64;
    for i in 0..n {
        let shift = if i == 0 { excess } else { 0 };
        let (x_parent, x_child) = if child_side {
            (base + margin, base - shift)
        } else {
            (base + margin + shift, base)
        };
        let value = |x: i64| -> u64 {
            assert!(x >= 0);
            if kind < 7 {
                // Utility −rn(loss,128) = x − (margin + 300): never positive.
                128 * (margin + 300 - x) as u64
            } else {
                x as u64
            }
        };
        set(i, value(x_parent), value(x_child));
    }
}

fn guard_margin(rules: &OrderParameters, kind: u8, column: usize) -> u64 {
    let name = match (kind, column) {
        (0..=6, 0) => "LossMargin",
        (7..=16, 0) => "GradedMargin",
        _ => "StrictMargin",
    };
    rules.value(5, name) as u64
}

fn small_roster() -> Draw {
    Draw::regular(schedule(&[0, 3], 1, &[]))
}

#[test]
fn each_old_veto_alone_at_its_limit() {
    let rules = OrderParameters::default();
    let draw = small_roster();
    for guard in guard_columns() {
        let margin = guard_margin(&rules, guard.0, guard.1);
        assert_eq!(
            margin,
            match guard {
                (0..=6, 0) => LOSS_MARGIN,
                (7..=16, 0) => GRADED_MARGIN,
                _ => 0,
            }
        );
        for child_side in [true, false] {
            for excess in [-1, 0, 1] {
                let [mut parent, mut child] = [draw.blank(), draw.blank()];
                set_guard([&mut parent, &mut child], guard, margin, excess, child_side);
                let columns = [parent.clone(), child.clone()];
                let (measured, observed) = measure(&draw, &columns);
                let stats = &measured[0];
                let expected = if excess > 0 { vec![guard] } else { vec![] };
                let failed: Vec<_> = failed_guards(&observed[0])
                    .into_iter()
                    .map(|(k, c)| (k as u8, c))
                    .collect();
                assert_eq!(failed, expected, "{guard:?} {child_side} {excess}");
                assert_eq!(stats.guards_pass, excess <= 0, "{guard:?}");
                assert!(failed_bands(&observed[0]).is_empty());
                // Diagnostics and the four results survive the veto.
                assert_eq!(observed[0].len(), 29 + 17 + 2);
                assert_eq!(measure_one(&draw, &parent, &child), *stats);
                if kind_paid(guard) {
                    // One ceiling at most for the moved observation.
                    assert_eq!(stats.variance, u128::from(excess != 0), "{guard:?}");
                } else {
                    assert_eq!((stats.variance, stats.quality), (0, 0), "{guard:?}");
                }
            }
        }
    }
}

fn kind_paid((kind, column): (u8, usize)) -> bool {
    kind < 17 && column == 0
}

#[test]
fn nondefault_margins_move_each_limit() {
    let table = ParameterTable::default()
        .with_values(&[
            (5, "LossMargin", 1000),
            (5, "GradedMargin", 0),
            (5, "StrictMargin", u128::from(F / 4)),
        ])
        .unwrap();
    let rules = OrderParameters::from_table(&table).unwrap();
    let draw = small_roster();
    for guard in [
        (0, 0),
        (6, 0),
        (7, 0),
        (9, 0),
        (9, 1),
        (15, 1),
        (16, 1),
        (16, 2),
        (17, 0),
        (24, 0),
    ] {
        let margin = guard_margin(&rules, guard.0, guard.1);
        for child_side in [true, false] {
            for excess in [-1, 0, 1] {
                let [mut parent, mut child] = [draw.blank(), draw.blank()];
                set_guard([&mut parent, &mut child], guard, margin, excess, child_side);
                let stats = measure_one_with(&draw, &parent, &child, &rules);
                assert_eq!(stats.guards_pass, excess <= 0, "{guard:?} {excess}");
                // At the limit, the default margin decides the same rows alone.
                if margin > 0 && excess == 0 {
                    let default = measure_one(&draw, &parent, &child);
                    let slack_default = guard_margin(&OrderParameters::default(), guard.0, guard.1);
                    assert_eq!(default.guards_pass, slack_default >= margin, "{guard:?}");
                }
            }
        }
    }
}

#[test]
fn all_vetoes_together_keep_quality_and_diagnostics() {
    let rules = OrderParameters::default();
    let draw = small_roster();
    let [mut parent, mut child] = [draw.blank(), draw.blank()];
    for guard in guard_columns() {
        let margin = guard_margin(&rules, guard.0, guard.1);
        set_guard([&mut parent, &mut child], guard, margin, 1, true);
    }
    // Retrieval wins pay for every stored loss; one short loss vetoes its band.
    draw.set_band([&mut parent, &mut child], (3, 0), [64, 0, 0]);
    draw.set_band([&mut parent, &mut child], (0, 0), [0, 1, 0]);
    let (measured, observed) = measure(&draw, &[parent.clone(), child.clone()]);
    let stats = &measured[0];
    assert_eq!(failed_guards(&observed[0]).len(), 29);
    assert_eq!(failed_bands(&observed[0]), [(0, 0)]);
    // 17 stored ceilings of one, the band's 2^46 and none for unanimous wins.
    assert_eq!(stats.variance, 17 + (1 << 46));
    assert_eq!(stats.se, (1 << 23) + 1);
    assert!(!stats.guards_pass && stats.quality_pass, "{stats:?}");
    assert!(i128::from(stats.quality) > stats.threshold as i128 + 1_000_000);
    assert_eq!(measure_one(&draw, &parent, &child), *stats);

    // The band veto alone, and the old vetoes alone, on the same rows.
    let mut band_only = [draw.blank(), draw.blank()];
    let [p, c] = &mut band_only;
    draw.set_band([p, c], (3, 0), [64, 0, 0]);
    draw.set_band([p, c], (0, 0), [0, 1, 0]);
    let alone = measure_one(&draw, &band_only[0], &band_only[1]);
    assert!(!alone.guards_pass && alone.quality_pass);
    let mut stored_only = [parent.clone(), child.clone()];
    for column in &mut stored_only {
        for score in &mut column[STORED..] {
            score.value = 0;
        }
    }
    let old = measure_one(&draw, &stored_only[0], &stored_only[1]);
    assert!(!old.guards_pass && old.variance == 17);
}

// ---- Rounding, telescoping and variance -----------------------------------

/// Constant loss utility differences on every paid loss family.
fn constant_loss(draw: &Draw, parent_loss: u64, child_loss: u64, graded: u64) -> [Column; 2] {
    let [mut parent, mut child] = [draw.blank(), draw.blank()];
    for p in 0..kind_start(7) {
        parent[p].value = parent_loss;
        child[p].value = child_loss;
    }
    parent[kind_start(7)].value = graded;
    child[kind_start(7)].value = graded;
    [parent, child]
}

#[test]
fn half_even_endpoints_and_telescope() {
    let draw = small_roster();
    // 05:1655–1665. Even + 1/2 rounds down; adding 4295 makes it odd + 1/2,
    // which rounds up. Starting from odd + 1/2 gives 4294 and fails Floor.
    for (half, endpoints, d, pass) in [(0, [0, 4296], 4296, true), (1, [2, 4296], 4294, false)] {
        // U = −4295 + B/2048, with B/2048 = 4295 + half + 1/2.
        let graded = 2048 * (4295 + half) + 1024;
        let [parent, child] = constant_loss(&draw, 128 * 4295, 0, graded);
        let stats = measure_one(&draw, &parent, &child);
        assert_eq!(stats.endpoints, endpoints);
        assert_eq!(decision(&stats), (d, 0, 4295, true, pass));
    }
    // Negative half ticks: −1/2 rounds to zero and −3/2 to −2.
    let stored = Draw::new(Form::Migration, None);
    for (loss_utility, endpoint) in [(500, 0), (1500, -2), (2500, -2), (3500, -4)] {
        let [mut parent, child] = [stored.blank(), stored.blank()];
        parent[0].value = 128 * loss_utility;
        let stats = measure_one(&stored, &parent, &child);
        assert_eq!(stats.endpoints, [endpoint, 0], "{loss_utility}");
    }

    // Each endpoint rounds once, so adjacent gains telescope on one draw:
    // 0.40 → 0, 0.80 → 1 and 1.20 → 1 while separate rounding of each
    // difference would lose the first unit. Generated successes add whole
    // ticks of F·p/Q.
    let models: Vec<Column> = [(819, 0), (1638, 1), (2458, 2)]
        .into_iter()
        .map(|(graded, successes)| {
            let mut column = draw.blank();
            column[kind_start(7)].value = graded;
            for i in 0..successes {
                column[draw.band_position(0, 0, i)].value = F;
            }
            column
        })
        .collect();
    let (chain, _) = measure(&draw, &models);
    let (direct, _) = measure(&draw, &[models[0].clone(), models[2].clone()]);
    let success = (F / 2048 * 4) as i64;
    assert_eq!(chain[0].quality, 1 + success);
    assert_eq!(chain[1].quality, success);
    assert_eq!(chain[0].quality + chain[1].quality, direct[0].quality);
    assert_eq!(chain[0].endpoints[1], chain[1].endpoints[0]);
    assert_eq!(
        [chain[0].endpoints[0], chain[1].endpoints[1]],
        direct[0].endpoints
    );
    assert_eq!(
        [chain[0].binding.after, chain[1].binding.before],
        [model(1), model(1)]
    );

    // A changed draw re-weights the same verdicts: r=2 halves each success,
    // so gains on different draws do not telescope.
    let wider = Draw::regular(schedule(&[0, 3], 2, &[]));
    let remap = |column: &Column, successes: u32| {
        let mut out = wider.blank();
        out[..STORED].clone_from_slice(&column[..STORED]);
        for i in 0..successes {
            out[wider.band_position(0, 0, i)].value = F;
        }
        out
    };
    let second = measure_one(&wider, &remap(&models[1], 1), &remap(&models[2], 2));
    assert_eq!(second.quality, success / 2);
    assert_ne!(chain[0].quality + second.quality, direct[0].quality);
    assert_ne!(second.endpoints[0], chain[0].endpoints[1]);
    assert_ne!(second.binding.draw, chain[0].binding.draw);
}

#[test]
fn zero_variance_and_nonzero_se() {
    let stored = Draw::new(Form::Migration, None);
    // Every paid loss family up by 5000: (5000, 0, true, true).
    let [parent, child] = constant_loss(&stored, 128 * 5000, 0, 0);
    assert_eq!(
        decision(&measure_one(&stored, &parent, &child)),
        (5000, 0, 4295, true, true)
    );
    // Equal scores: (0, 0, true, false).
    let blank = stored.blank();
    assert_eq!(
        decision(&measure_one(&stored, &blank, &blank)),
        (0, 0, 4295, true, false)
    );
    // One loss family up by 1000000: v=1000000 in that kind and se=1000.
    let mut parent = stored.blank();
    parent[0].value = 128 * 1_000_000;
    let (measured, observed) = measure(&stored, &[parent.clone(), blank.clone()]);
    assert_eq!(decision(&measured[0]), (1000, 1000, 12295, true, false));
    assert!(observed[0].contains(&Statistic::StoredVariance {
        kind: 0,
        term: VarianceTerm {
            numerator: 299 * 1_000_000_000_000,
            divisor: 299 * 1_000_000,
            ceiling: 1_000_000,
        },
    }));
    // Separate ceilings: five tiny strata give 5, not the ceiling of their sum.
    let mut child = stored.blank();
    for kind in [0, 1, 2] {
        child[kind_start(kind)].value = 128;
    }
    for kind in [7, 8] {
        child[kind_start(kind)].value = 1;
    }
    let stats = measure_one(&stored, &blank, &child);
    assert_eq!((stats.variance, stats.se, stats.threshold), (5, 3, 4319));

    // Generated: one win and one loss in a band give D=0 with nonzero se.
    let draw = Draw::regular(schedule(&[0], 1, &[]));
    let [mut parent, mut child] = [draw.blank(), draw.blank()];
    draw.set_band([&mut parent, &mut child], (0, 0), [1, 1, 0]);
    let stats = measure_one(&draw, &parent, &child);
    let v = (u128::from(F) * 4).pow(2) * 32;
    let v = v.div_ceil(15 * 1024 * 1024);
    let se = v.isqrt() + u128::from(v.isqrt().pow(2) != v);
    assert_eq!(
        (stats.quality, u128::from(stats.se), stats.guards_pass),
        (0, se, true)
    );
    assert!(stats.se > 0 && !stats.quality_pass);
    // All success ties: zero variance with nonzero endpoints.
    let [mut parent, mut child] = [draw.blank(), draw.blank()];
    draw.set_band([&mut parent, &mut child], (0, 0), [0, 0, 16]);
    let stats = measure_one(&draw, &parent, &child);
    assert_eq!((stats.variance, stats.se, stats.quality), (0, 0, 0));
    assert_eq!(stats.endpoints, [(F / 16) as i64; 2]);
}

#[test]
fn guard_failure_with_quality_true() {
    let stored = Draw::new(Form::Migration, None);
    // From an integral endpoint, 4295 on every loss family passes.
    let [parent, child] = constant_loss(&stored, 128 * 4295, 0, 0);
    let mut both = [parent, child];
    for kind in 17..25 {
        both[0][kind_start(kind)].value = F;
        both[1][kind_start(kind)].value = F;
    }
    let passing = measure_one(&stored, &both[0], &both[1]);
    assert_eq!(decision(&passing), (4295, 0, 4295, true, true));
    for kind in 17..25 {
        let mut child = both[1].clone();
        child[kind_start(kind)].value = 0;
        let (measured, observed) = measure(&stored, &[both[0].clone(), child]);
        assert_eq!(decision(&measured[0]), (4295, 0, 4295, false, true));
        assert_eq!(failed_guards(&observed[0]), [(usize::from(kind), 0)]);
    }

    // A band veto despite quality_pass, at r=1 with one short loss.
    let draw = small_roster();
    let [mut parent, mut child] = constant_loss(&draw, 128 * 80_000_000, 0, 0);
    draw.set_band([&mut parent, &mut child], (0, 0), [0, 1, 0]);
    let stats = measure_one(&draw, &parent, &child);
    assert_eq!(
        decision(&stats),
        (
            80_000_000 - 8_388_608,
            1 << 23,
            4295 + 8 * (1 << 23),
            false,
            true
        )
    );
    // The veto binds a credited prefix even with the claimed quality.
    let mut prefix = CreditedPrefix::new(draw.id, model(0), 100, 100);
    let claim = Claim {
        after: model(1),
        quality: stats.quality,
        credit: 0,
        gain: stats.quality as u64,
    };
    assert_eq!(
        prefix.admit(stats, claim, 100, &OrderParameters::default()),
        Err(Error::InvalidValue("quality"))
    );
    assert_eq!(prefix, CreditedPrefix::new(draw.id, model(0), 100, 100));
}

// ---- Band identity, row order and retries ---------------------------------

#[test]
fn repeated_band_is_rejected() {
    let schedule = schedule(&[0, 3], 2, &[(0, 1)]);
    let bands = schedule.bands().to_vec();
    assert_eq!(
        bands
            .iter()
            .map(|b| (b.family().id, b.level(), b.quota()))
            .collect::<Vec<_>>(),
        [(0, 0, 16), (0, 1, 16), (3, 0, 128)]
    );
    let full = |quota: u32| BandTally {
        wins: 1,
        losses: 0,
        both_pass: 2,
        both_fail: quota - 3,
    };
    let score = |tallies: &[(nacre_rules::outcome::Band, BandTally)]| {
        score_bands(&schedule, [0; 2], 0, tallies, |_| {}).map(|s| s.outcome)
    };
    let exact: Vec<_> = bands.iter().map(|&b| (b, full(b.quota()))).collect();
    let good = score(&exact).unwrap();
    assert!(good.guards_pass && good.after > good.before);

    let repeated = Error::InvalidValue("repeated outcome band");
    // A duplicate replacing a missing member at equal count.
    let swap = [exact[0], exact[0], exact[2]];
    assert_eq!(score(&swap), Err(repeated.clone()));
    let appended = [exact[0], exact[1], exact[2], exact[2]];
    assert_eq!(score(&appended), Err(repeated.clone()));
    let late = [exact[0], exact[1], exact[0]];
    assert_eq!(score(&late), Err(repeated));
    let order = [exact[1], exact[0], exact[2]];
    assert_eq!(
        score(&order),
        Err(Error::InvalidValue("outcome band order"))
    );
    assert_eq!(
        score(&exact[..2]),
        Err(Error::InvalidValue("outcome band count"))
    );
    assert_eq!(score(&[]), Err(Error::InvalidValue("outcome band count")));
    let foreign = schedule_bands_elsewhere();
    assert_eq!(
        score(&[(foreign, full(16)), exact[1], exact[2]]),
        Err(Error::InvalidValue("outcome band order"))
    );
    for total in [15, 17] {
        let mut tallies = exact.clone();
        tallies[0].1.both_fail = total - 3;
        assert_eq!(
            score(&tallies),
            Err(Error::InvalidValue("outcome band tally"))
        );
    }

    // The row accumulator derives each band from position, so a repeated
    // band's positions or unreset ordinals are rejected before any tally.
    let draw = Draw::regular(schedule.clone());
    let blank = draw.blank();
    let feed = |rows: &mut dyn Iterator<Item = (u64, u8, u32)>| {
        let mut accumulator = Accumulator::new(Some(&schedule), 1);
        for (p, score) in blank.iter().enumerate().take(STORED + 16) {
            let kind = draw.recipes()[p].0;
            let pair = [(score.value, &score.checks[..]); 2];
            accumulator
                .push_row(1, p as u64, kind, draw.recipes()[p].1, pair)
                .unwrap();
        }
        for (p, kind, ordinal) in rows {
            accumulator.push_row(1, p, kind, ordinal, [(0, &[][..]); 2])?;
        }
        Ok(())
    };
    let first = (STORED as u64..STORED as u64 + 16).map(|p| (p, 25, (p - STORED as u64) as u32));
    assert_eq!(
        feed(&mut first.clone()),
        Err(Error::InvalidValue("statistics row order"))
    );
    let unreset = (16..32).map(|i| (STORED as u64 + i, 25, i as u32));
    assert_eq!(
        feed(&mut unreset.clone()),
        Err(Error::InvalidValue("statistics band row"))
    );
    let stored_kind = (16..17).map(|i| (STORED as u64 + i, 24, 0));
    assert!(feed(&mut stored_kind.clone()).is_err());

    // On the wire the copied band keeps its own positions, so the scan
    // rejects it at the position even with every ID and the root rebound.
    let body = Body::new(&draw, &[blank.clone(), blank.clone()], 1);
    let mut rows = body.rows.clone();
    for i in STORED..STORED + 16 {
        rows[i + 16] = rows[i].clone();
    }
    let copied = Body::from_rows(&draw, rows, body.models.clone(), 1);
    assert_eq!(
        measure_with(&draw, &copied, &OrderParameters::default()).unwrap_err(),
        Error::InvalidValue("item position")
    );

    // No frozen Plan can schedule a repeated band.
    let mut families = Registry::launch().families().to_vec();
    families.push(families[31]);
    assert!(Registry::new(families).is_err());
}

fn schedule_bands_elsewhere() -> nacre_rules::outcome::Band {
    schedule(&[1, 3], 2, &[(1, 1)]).bands()[0]
}

#[test]
fn streamed_comparisons_errors_and_clean_retry() {
    let draw = Draw::regular(schedule(&[0, 3], 2, &[(0, 1)]));
    let mut columns = Vec::new();
    for e in 0..4u64 {
        let mut column = draw.blank();
        for score in &mut column[..kind_start(7)] {
            score.value = 128 * (40 - 10 * e);
        }
        column[kind_start(9)].checks[0] = e;
        for i in 0..e as u32 * 3 {
            column[draw.band_position(3, 0, i)].value = F;
        }
        columns.push(column);
    }
    let body = Body::new(&draw, &columns, 1);
    let rules = OrderParameters::default();
    let (measured, observed) = measure_with(&draw, &body, &rules).unwrap();
    assert_eq!(measured.len(), 3);
    assert_eq!(observed.len(), 3);
    for (j, stats) in measured.iter().enumerate() {
        let single = measure_one(&draw, &columns[j], &columns[j + 1]);
        assert_eq!(
            *stats,
            PairedStatistics {
                binding: ComparisonBinding {
                    draw: draw.id,
                    before: model(j),
                    after: model(j + 1),
                },
                ..single
            }
        );
    }
    let total: i64 = measured.iter().map(|s| s.quality).sum();
    let direct = measure_one(&draw, &columns[0], &columns[3]);
    assert_eq!(total, direct.quality);

    // Nothing is returned before the root matches; the same bytes retry.
    let mut bad = Body::new(&draw, &columns, 1);
    bad.root[0] ^= 1;
    assert_eq!(
        measure_with(&draw, &bad, &rules).unwrap_err(),
        Error::InvalidValue("item root")
    );
    let mut short = Body::new(&draw, &columns, 1);
    short.list.pop();
    assert!(measure_with(&draw, &short, &rules).is_err());
    let mut count = Body::new(&draw, &columns, 1);
    count.count += 1;
    assert!(measure_with(&draw, &count, &rules).is_err());
    assert_eq!(measure_with(&draw, &body, &rules).unwrap().0, measured);

    // The schedule must be the layout's own.
    let layout = draw.row_layout();
    let other = schedule(&[0, 3], 1, &[]);
    let wrong = stats::scan(
        &body.list,
        Comparisons {
            layout: &layout,
            schedule: Some(&other),
            first: 1,
            models: &body.models,
        },
        body.count,
        &body.root,
        &rules,
        |_, _| {},
    );
    assert_eq!(
        wrong.unwrap_err(),
        Error::InvalidValue("statistics schedule")
    );

    // Row count, domains and coordinates checked on the accumulator itself.
    let schedule = draw.schedule.as_ref().unwrap();
    let recipes = draw.recipes();
    let binding = measured[0].binding;
    let filled = |rows: usize| {
        let mut accumulator = Accumulator::new(Some(schedule), 1);
        for (p, &(kind, ordinal, _)) in recipes.iter().enumerate().take(rows) {
            let score = &columns[0][p];
            let pair = [(score.value, &score.checks[..]); 2];
            accumulator
                .push_row(1, p as u64, kind, ordinal, pair)
                .unwrap();
        }
        accumulator
    };
    let rows = draw.rows();
    assert_eq!(
        filled(rows - 1)
            .finish(binding, &rules, |_| {})
            .unwrap_err(),
        Error::InvalidValue("statistics row count")
    );
    assert!(filled(rows).finish(binding, &rules, |_| {}).is_ok());
    assert_eq!(
        filled(rows).push_row(1, rows as u64, 25, 0, [(0, &[][..]); 2]),
        Err(Error::InvalidValue("statistics row count"))
    );
    assert_eq!(
        Accumulator::new(Some(schedule), 1).push_row(2, 0, 0, 0, [(0, &[][..]); 2]),
        Err(Error::InvalidValue("statistics comparison"))
    );
    let domain = |position: usize, kind: u8, score: (u64, &[u64])| {
        let mut accumulator = filled(position);
        let ordinal = recipes[position].1;
        accumulator.push_row(1, position as u64, kind, ordinal, [score, (0, score.1)])
    };
    let loss = kind_start(6);
    assert!(domain(loss, 6, (LOSS_MAX, &[])).is_ok());
    assert!(domain(loss, 6, (LOSS_MAX + 1, &[])).is_err());
    let graded = kind_start(9);
    assert!(domain(graded, 9, (F, &[F])).is_ok());
    assert!(domain(graded, 9, (F + 1, &[0])).is_err());
    assert!(domain(graded, 9, (0, &[F + 1])).is_err());
    assert!(domain(graded, 9, (0, &[])).is_err());
    let forced = kind_start(15);
    assert!(domain(forced, 15, (0, &[F])).is_ok());
    assert!(domain(forced, 15, (0, &[F - 1])).is_err());
    let complete = kind_start(16);
    assert!(domain(complete, 16, (0, &[F, 0])).is_ok());
    assert!(domain(complete, 16, (0, &[F])).is_err());
    let guard = kind_start(17);
    assert!(domain(guard, 17, (F, &[])).is_ok());
    assert!(domain(guard, 17, (F - 1, &[])).is_err());
    assert!(domain(guard, 17, (F, &[0])).is_err());
    assert!(domain(STORED, 25, (F, &[])).is_ok());
    assert!(domain(STORED, 25, (1, &[])).is_err());
    assert!(domain(STORED, 26, (F, &[])).is_err());
}
