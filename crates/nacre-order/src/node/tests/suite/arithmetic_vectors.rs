use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use nacre_codec::{Decode, Encode, Error, Hash, List};
use nacre_edit::{credited_gain, prune_credit};
use nacre_exam::{Catalog, DrawKey, DrawReceipt, Fixture, QUOTAS, Row, View, pick};
use nacre_ledger::{
    AcceptedCommit, Account, BlockFact, BountyRecord, BountyTag, BountyTerms, Ledger, LedgerKey,
    LedgerLeaf,
};
use nacre_replay::parse_hash;
use nacre_rules::{
    ParameterTable, PoolCommitments,
    outcome::{OutcomeDraw, Plan, Registry, Schedule, VarianceTerm},
};
use serde::Deserialize;

use super::{pins, tiny_genesis, upgrade};
use crate::{
    OrderParameters, improvement_target,
    outcome_settlement::{
        Claim, ComparisonBinding, CreditedPrefix, PairedStatistics, ScoreRow, Statistic,
        paired_statistics,
    },
};

const F: u64 = 1 << 32;
const SEED: Hash = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];
const STATISTICS: &str =
    include_str!("../../../../../../reference/traces-node/arithmetic/statistics.jsonl");
const SETTLEMENT: &str =
    include_str!("../../../../../../reference/traces-node/arithmetic/settlement.json");

type Decision = (i64, u64, u128, bool, bool);
type WireScore = (u64, Vec<u64>);
type StoredGuard = (usize, usize, i128, i128, bool);
type StoredVariance = (usize, u128, u128, u128);

#[derive(Deserialize)]
struct StoredSpan(u8, u32, u32, WireScore, WireScore);

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct BandExpected(u64, u8, u32, u32, u32, u32, u32, u128, u128, u128, bool);

#[derive(Deserialize)]
struct Expected {
    loss: [i128; 2],
    behavior: [i128; 2],
    base: [i128; 2],
    guards: Vec<StoredGuard>,
    stored_variance: Vec<StoredVariance>,
    bands: Vec<BandExpected>,
    weight_divisor: u128,
    weighted_successes: [u128; 2],
    variance_total: u128,
    ceiling_of_exact_sum: u128,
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

fn recipes() -> &'static BTreeMap<String, Recipe> {
    static RECIPES: OnceLock<BTreeMap<String, Recipe>> = OnceLock::new();
    RECIPES.get_or_init(|| {
        let mut recipes = BTreeMap::new();
        for line in STATISTICS.lines() {
            let recipe: Recipe = serde_json::from_str(line).expect("arithmetic recipe");
            assert!(recipes.insert(recipe.name.clone(), recipe).is_none());
        }
        recipes
    })
}

fn catalog() -> &'static Catalog<Fixture> {
    static CATALOG: OnceLock<Catalog<Fixture>> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let bundle = tiny_genesis::genesis(&ParameterTable::private_tiny());
        let genesis = &bundle.genesis;
        Catalog::stage_fixture(
            pins(genesis),
            genesis.network,
            genesis.zero_model,
            &mut tiny_genesis::CatalogFixture,
        )
        .unwrap()
    })
}

struct Panel {
    id: Hash,
    seed: Hash,
    stored: Vec<(Row, u32)>,
    schedule: Schedule,
}

impl Panel {
    fn new(recipe: &Recipe, seed: Hash) -> Self {
        let catalog = catalog();
        let families = Registry::launch()
            .families()
            .iter()
            .copied()
            .map(|mut family| {
                family.enabled = recipe.enabled.contains(&family.id);
                family
            })
            .collect();
        let registry = Registry::new(families).unwrap();
        assert_eq!(registry.enabled_count(), recipe.enabled.len());
        let plan = Plan::new(
            &registry,
            recipe.scale,
            registry
                .families()
                .iter()
                .map(|family| recipe.levels.get(&family.id).copied().unwrap_or_default())
                .collect(),
        )
        .unwrap();
        let schedule = plan.schedule(&registry).unwrap();
        let pins = catalog.pins();
        let mut raw = tiny_genesis::objects()
            .get("Pool", &pins.pool)
            .unwrap()
            .wire()
            .to_vec();
        raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
        raw.extend(registry.encode_extension().unwrap());
        let suites = tiny_genesis::objects()
            .get("Suites", &pins.suites)
            .unwrap()
            .wire();
        let pool = PoolCommitments::from_policy1_raw(&raw, suites, &registry).unwrap();
        let pool = View::new(pool.pool(), &[]).unwrap().hash();

        // The independent fixture reader uses a contiguous permutation. It
        // selects against the empty Pool 3 View while sharing the checked
        // membership of the identical Pool 2 fixture.
        let mut stored = Vec::new();
        for (kind, quota) in (0u8..).zip(QUOTAS) {
            let bucket = catalog.bucket(kind).unwrap();
            let count = u32::try_from(bucket.len()).unwrap();
            let mut permutation: Vec<_> = (0..count).collect();
            for i in 0..quota {
                let key = DrawKey {
                    seed,
                    pool,
                    purpose: 0,
                    kind,
                    i,
                };
                let other = i + pick(key.hash(), u64::from(count - i)).unwrap();
                permutation.swap(i as usize, other as usize);
                let ordinal = permutation[i as usize];
                let item = &bucket[ordinal as usize];
                let start = item.loss.map_or(0, |loss| {
                    let length = if kind == 6 { 2048 } else { 160 };
                    pick(
                        DrawKey { purpose: 1, ..key }.hash(),
                        u64::from(loss.ids - length + 1),
                    )
                    .unwrap()
                });
                stored.push((
                    Row {
                        kind,
                        i,
                        start,
                        family: item.entry.family,
                        problem: item.entry.problem,
                    },
                    ordinal,
                ));
            }
        }
        let draw = OutcomeDraw {
            base: DrawReceipt {
                seed,
                pool,
                rows: List::new(stored.iter().map(|&(row, _)| row).collect()).unwrap(),
            },
            plan,
        };
        let raw = draw.encode_to_vec();
        let decoded = OutcomeDraw::decode_exact(&raw, &registry).unwrap();
        decoded.verify(&draw.base, &draw.plan).unwrap();
        Self {
            id: decoded.hash(),
            seed,
            stored,
            schedule,
        }
    }

    fn rows<'a>(
        &'a self,
        recipe: &'a Recipe,
    ) -> impl Iterator<Item = (u64, u8, u32, [ScoreRow; 2])> + 'a {
        let mut stored = BTreeMap::new();
        for StoredSpan(kind, first, length, left, right) in &recipe.stored {
            assert!(first + length <= QUOTAS[usize::from(*kind)]);
            for i in *first..first + length {
                assert!(stored.insert((*kind, i), [left, right]).is_none());
            }
        }
        let mut outcomes = BTreeMap::new();
        for &(id, level, wins, losses, ties) in &recipe.outcomes {
            let key = (id, level);
            let band = self
                .schedule
                .bands()
                .iter()
                .find(|b| (b.family().id, b.level()) == key)
                .unwrap();
            assert!(wins + losses + ties <= band.quota());
            assert!(outcomes.insert(key, (wins, losses, ties)).is_none());
        }

        let stored = self
            .stored
            .iter()
            .enumerate()
            .map(move |(position, &(row, ordinal))| {
                let checks = match row.kind {
                    9 | 15 => 1,
                    16 => 2,
                    _ => 0,
                };
                let neutral = ScoreRow {
                    value: 0,
                    checks: List::new(vec![0; checks]).unwrap(),
                };
                let scores =
                    stored
                        .get(&(row.kind, row.i))
                        .map_or([neutral.clone(), neutral], |pair| {
                            pair.map(|(value, checks)| ScoreRow {
                                value: *value,
                                checks: List::new(checks.clone()).unwrap(),
                            })
                        });
                (position as u64, row.kind, ordinal, scores)
            });
        let generated = self.schedule.bands().iter().flat_map(move |band| {
            let (wins, losses, ties) = outcomes
                .get(&(band.family().id, band.level()))
                .copied()
                .unwrap_or_default();
            (0..band.quota()).map(move |i| {
                let left = i >= wins && i < wins + losses + ties;
                let right = i < wins || (i >= wins + losses && i < wins + losses + ties);
                (
                    band.first() + u64::from(i),
                    25,
                    i,
                    [left, right].map(|passes| ScoreRow {
                        value: if passes { F } else { 0 },
                        checks: List::new(vec![]).unwrap(),
                    }),
                )
            })
        });
        stored.chain(generated)
    }

    fn scores<'a>(
        &'a self,
        recipe: &'a Recipe,
    ) -> impl Iterator<Item = Result<[ScoreRow; 2], Error>> + 'a {
        self.rows(recipe)
            .enumerate()
            .map(|(index, (position, kind, ordinal, scores))| {
                assert_eq!(position, index as u64, "{}", recipe.name);
                if kind < 25 {
                    assert_eq!(
                        (kind, ordinal),
                        (self.stored[index].0.kind, self.stored[index].1)
                    );
                } else {
                    let key = self.schedule.job(self.seed, position).unwrap();
                    assert_eq!(key.ordinal, ordinal);
                }
                Ok(scores)
            })
    }

    fn measure(&self, recipe: &Recipe, before: Hash, after: Hash) -> PairedStatistics {
        paired_statistics(
            ComparisonBinding {
                draw: self.id,
                before,
                after,
            },
            &self.schedule,
            &OrderParameters::default(),
            self.scores(recipe),
            |_| {},
        )
        .unwrap()
    }
}

fn decision(stats: &PairedStatistics) -> Decision {
    (
        stats.quality,
        stats.se,
        stats.threshold,
        stats.guards_pass,
        stats.quality_pass,
    )
}

#[test]
fn literal_statistics_matrix() {
    for recipe in recipes().values() {
        let panel = Panel::new(recipe, SEED);
        let mut old_guards = Vec::new();
        let mut old_variances = Vec::new();
        let mut bands = Vec::new();
        let stats = paired_statistics(
            ComparisonBinding {
                draw: panel.id,
                before: [1; 32],
                after: [2; 32],
            },
            &panel.schedule,
            &OrderParameters::default(),
            panel.scores(recipe),
            |statistic| match statistic {
                Statistic::StoredGuard {
                    kind,
                    column,
                    sums: [a, b],
                    passed,
                } => {
                    old_guards.push((kind, column, a, b, passed));
                }
                Statistic::StoredVariance {
                    kind,
                    term:
                        VarianceTerm {
                            numerator,
                            divisor,
                            ceiling,
                        },
                } => {
                    old_variances.push((kind, numerator, divisor, ceiling));
                }
                Statistic::GeneratedBand(stat) => bands.push(BandExpected(
                    stat.band.family().id,
                    stat.band.level(),
                    stat.band.quota(),
                    stat.paired.wins,
                    stat.paired.losses,
                    stat.paired.both_pass,
                    stat.both_fail,
                    stat.variance.numerator,
                    stat.variance.divisor,
                    stat.variance.ceiling,
                    stat.guard_pass,
                )),
            },
        )
        .unwrap_or_else(|error| panic!("{}: {error}", recipe.name));
        let want = &recipe.expected;
        assert_eq!(decision(&stats), want.decision, "{}", recipe.name);
        assert_eq!(stats.loss, want.loss, "{}", recipe.name);
        assert_eq!(stats.graded, want.behavior, "{}", recipe.name);
        assert_eq!(stats.base, want.base, "{}", recipe.name);
        assert_eq!(stats.endpoints, want.endpoints, "{}", recipe.name);
        assert_eq!(stats.weight_divisor, want.weight_divisor, "{}", recipe.name);
        assert_eq!(
            stats.weighted_successes, want.weighted_successes,
            "{}",
            recipe.name
        );
        assert_eq!(stats.variance, want.variance_total, "{}", recipe.name);
        assert_eq!(bands, want.bands, "{}", recipe.name);

        let expected_guards = QUOTAS
            .iter()
            .enumerate()
            .flat_map(|(kind, _)| {
                let columns = match kind {
                    9 | 15 => 2,
                    16 => 3,
                    _ => 1,
                };
                (0..columns).map(move |column| {
                    want.guards
                        .iter()
                        .find(|g| (g.0, g.1) == (kind, column))
                        .copied()
                        .unwrap_or((kind, column, 0, 0, true))
                })
            })
            .collect::<Vec<_>>();
        let expected_variances = QUOTAS[..17]
            .iter()
            .enumerate()
            .map(|(kind, quota)| {
                let weight = if kind < 7 { 1000 } else { 2048 };
                want.stored_variance
                    .iter()
                    .find(|v| v.0 == kind)
                    .copied()
                    .unwrap_or((kind, 0, u128::from(quota - 1) * weight * weight, 0))
            })
            .collect::<Vec<_>>();
        assert_eq!(old_guards, expected_guards, "{}", recipe.name);
        assert_eq!(old_variances, expected_variances, "{}", recipe.name);

        if recipe.name == "separate-ceilings" {
            assert_eq!(old_variances.iter().filter(|v| v.3 == 1).count(), 5);
            assert_eq!(
                (want.ceiling_of_exact_sum, stats.variance, stats.se),
                (1, 5, 3)
            );
        }
    }

    for (name, id) in [
        (
            "credit-quality-0",
            "6d4c6ecd7522dec91860de1c4316144148220c33b7db9a9476e07cc6d7f92895",
        ),
        (
            "example-f0-r1-1-0",
            "60bd34c9ed99773a214e593c770b5bc7c7234a6f1145b55dfbe87f40c568c779",
        ),
        (
            "example-f0-r128-51-8",
            "c8423a90edd86224639841b8d13fd39bfb1fa906f75c33513d37099e3026b84e",
        ),
        (
            "perfect-family-0",
            "1e87646ad5a18b32e4909451ddf540d3609bd28adcf071abdfaddcf7f8bc86e1",
        ),
    ] {
        assert_eq!(
            Panel::new(&recipes()[name], SEED).id,
            parse_hash(id).unwrap(),
            "{name}"
        );
    }
}

#[derive(Deserialize)]
struct Credit {
    minimum: u128,
    after: u128,
    saved: u128,
    ticks: u64,
    remainder: u128,
}

#[derive(Deserialize)]
struct RecordLow {
    initial_cells: u128,
    steps: Vec<RecordStep>,
}

#[derive(Deserialize)]
struct RecordStep {
    size: u128,
    minimum: u128,
    credit: u64,
    gain: u64,
}

#[derive(Deserialize)]
struct Edit(String, u128, u128, u128, u64, u64, Option<String>);

#[derive(Deserialize)]
struct Clock {
    height: u64,
    anchor: u64,
    parent: u64,
    reset: u64,
    previous: u64,
    successes: Vec<u64>,
    retries: u64,
    demand: u64,
}

#[derive(Deserialize)]
struct Split {
    total_gain: u64,
    q: u128,
    r: u128,
    floors: Vec<u128>,
    remainders: Vec<u128>,
    extra: u128,
    pay: Vec<u128>,
}

#[derive(Deserialize)]
struct Award {
    gross: u128,
    issuance_ordinal: Option<u64>,
    gains: Vec<u64>,
    producer: u128,
    author_pool: u128,
    mint: u128,
    split: Split,
}

#[derive(Deserialize)]
struct Tie {
    amount: u128,
    gains: Vec<u64>,
    expected: Split,
}

#[derive(Deserialize)]
struct Effects {
    height: u64,
    unlock: u64,
    opening_supply: u128,
    bounty_amount: u128,
    bounty_work: u128,
    anchor: Vec<(u8, u8)>,
    landing: Vec<(u8, u8)>,
    signals: Vec<u32>,
    invalid_signals: Vec<u32>,
    tallies: Vec<(u8, u64, u64)>,
}

#[derive(Deserialize)]
struct Settlement {
    cells_per_tick: u128,
    credit: Vec<Credit>,
    record_low: RecordLow,
    edit: Vec<Edit>,
    aggregate: Vec<(u64, Option<String>)>,
    clock: Vec<Clock>,
    awards: BTreeMap<String, Award>,
    tied_remainders: Tie,
    peak_effects: Effects,
}

fn settlement() -> Settlement {
    serde_json::from_str(SETTLEMENT).unwrap()
}

fn error_stage<T: std::fmt::Debug>(result: Result<T, Error>, stage: &str) {
    match result {
        Err(Error::InvalidValue(actual)) => assert_eq!(actual, stage),
        other => panic!("expected {stage}, got {other:?}"),
    }
}

fn claim(stats: PairedStatistics, credit: u64, gain: u64) -> Claim {
    Claim {
        after: stats.binding.after,
        quality: stats.quality,
        credit,
        gain,
    }
}

#[test]
fn credited_edits_and_record_low() {
    let rules = OrderParameters::default();
    let settlement = settlement();
    let rate = settlement.cells_per_tick;
    for row in settlement.credit {
        let credit = prune_credit(row.minimum, row.after, rate).unwrap();
        assert_eq!(
            (credit.credit, credit.minimum, credit.saved_cells),
            (row.ticks, row.minimum.min(row.after), row.saved)
        );
        assert_eq!(
            credit.saved_cells - u128::from(credit.credit) * rate,
            row.remainder
        );
    }

    let mut before = settlement.record_low.initial_cells;
    let mut minimum = before;
    for step in settlement.record_low.steps {
        let credit = prune_credit(minimum, step.size, rate).unwrap();
        let charge = rules.growth().charge(before, step.size).unwrap();
        let gain = credited_gain(4295, before, step.size, credit.credit, charge).unwrap();
        assert_eq!(
            (gain, credit.credit, credit.minimum),
            (step.gain, step.credit, step.minimum)
        );
        before = step.size;
        minimum = credit.minimum;
    }
    let credit = prune_credit(128_100, 128_099, rate).unwrap();
    assert_eq!((credit.minimum, credit.credit), (128_099, 0));
    assert_eq!(prune_credit(128_100, 124_257, rate).unwrap().credit, 3);

    for Edit(name, before, after, minimum, credit, gain, stage) in settlement.edit {
        let recipe = &recipes()[&name];
        let panel = Panel::new(recipe, SEED);
        let stats = panel.measure(recipe, [1; 32], [2; 32]);
        assert_eq!(decision(&stats), recipe.expected.decision);
        let mut prefix = CreditedPrefix::new(panel.id, [1; 32], before, minimum);
        let claim = claim(stats, credit, gain);
        let original = prefix.clone();
        if let Some(stage) = stage {
            error_stage(prefix.admit(stats, claim, after, &rules), &stage);
            assert_eq!(prefix, original);
        } else {
            for wrong_quality in [claim.quality - 1, claim.quality + 1] {
                error_stage(
                    prefix.admit(
                        stats,
                        Claim {
                            quality: wrong_quality,
                            ..claim
                        },
                        after,
                        &rules,
                    ),
                    "quality",
                );
            }
            error_stage(
                prefix.admit(
                    stats,
                    Claim {
                        after: [3; 32],
                        ..claim
                    },
                    after,
                    &rules,
                ),
                "prefix model",
            );
            for wrong_gain in [claim.gain - 1, claim.gain + 1] {
                error_stage(
                    prefix.admit(
                        stats,
                        Claim {
                            gain: wrong_gain,
                            ..claim
                        },
                        after,
                        &rules,
                    ),
                    "gain and credit",
                );
            }
            for wrong_credit in claim
                .credit
                .checked_sub(1)
                .into_iter()
                .chain([claim.credit + 1])
            {
                error_stage(
                    prefix.admit(
                        stats,
                        Claim {
                            credit: wrong_credit,
                            ..claim
                        },
                        after,
                        &rules,
                    ),
                    "gain and credit",
                );
            }
            assert_eq!(prefix, original);
            prefix.admit(stats, claim, after, &rules).unwrap();
            assert_eq!(
                prefix.finish(1, gain).unwrap(),
                ([2; 32], minimum.min(after))
            );
        }
    }

    let recipe = &recipes()["all-old-vetoes-and-band-veto"];
    let panel = Panel::new(recipe, SEED);
    let stats = panel.measure(recipe, [1; 32], [2; 32]);
    assert!(stats.quality_pass);
    let mut prefix = CreditedPrefix::new(panel.id, [1; 32], 50_000, 50_000);
    let gain = u64::try_from(stats.quality).unwrap();
    error_stage(
        prefix.admit(stats, claim(stats, 0, gain), 50_000, &rules),
        "quality",
    );
}

fn prefix_model(index: usize) -> Hash {
    [u8::try_from(index + 12).unwrap(); 32]
}

fn admitted_prefix(
    names: &[&str],
    demand: u64,
    header_gain: u64,
    mut reading: impl FnMut(usize),
) -> Result<Vec<u64>, Error> {
    let rules = OrderParameters::default();
    let size = 10_000;
    let first = Panel::new(&recipes()[names[0]], SEED);
    let mut prefix = CreditedPrefix::new(first.id, prefix_model(0), size, size);
    let mut admitted = Vec::new();
    for (index, name) in names.iter().enumerate() {
        reading(index);
        let recipe = &recipes()[*name];
        let panel = Panel::new(recipe, SEED);
        if index > 0 {
            let previous = &recipes()[names[index - 1]];
            assert!(
                panel
                    .rows(previous)
                    .zip(panel.rows(recipe))
                    .all(|((_, _, _, [_, right]), (_, _, _, [left, _]))| right == left)
            );
        }
        let stats = panel.measure(recipe, prefix_model(index), prefix_model(index + 1));
        let gain = u64::try_from(recipe.expected.decision.0).unwrap_or(1);
        prefix.admit(stats, claim(stats, 0, gain), size, &rules)?;
        admitted.push(gain);
    }
    assert_eq!(
        prefix.finish(demand, header_gain)?,
        (prefix_model(names.len()), size)
    );
    Ok(admitted)
}

#[test]
fn live_parent_demand_and_checked_sum() {
    let rules = OrderParameters::default();
    let vectors = settlement();
    for (gain, stage) in vectors.aggregate {
        let name = format!("demand-second-{gain}");
        let result = admitted_prefix(&["demand-first", &name], 17180, gain, |_| {});
        if let Some(stage) = stage {
            error_stage(result, &stage);
        } else {
            assert_eq!(result.unwrap().iter().sum::<u64>(), gain);
        }
    }
    error_stage(
        admitted_prefix(
            &["demand-first", "demand-second-17180"],
            17180,
            17181,
            |_| {},
        ),
        "header gain",
    );
    for row in vectors.clock {
        let trial = rules.get("TrialBlocks");
        assert_eq!(row.height, row.parent + 1);
        let retries = (row.parent - row.reset) / trial;
        assert_eq!(retries, row.retries);
        let demand = improvement_target(&rules, &row.successes, row.previous, retries).unwrap();
        assert_eq!(demand, row.demand, "height {}", row.height);
        if row.anchor < row.reset && row.previous == 17180 {
            assert_eq!(
                improvement_target(&rules, &[0], 17180, row.anchor / trial).unwrap(),
                8590
            );
            assert_eq!(demand, 17180);
        }
    }
    for (step, want) in [(1, 8000), (2, 7000), (3, 7000)] {
        let heights: Vec<_> = (0..=155).map(|height| height * step).collect();
        assert_eq!(improvement_target(&rules, &heights, 8000, 0).unwrap(), want);
    }
    for retries in [62, 63, 64, u64::MAX - 1, u64::MAX] {
        assert_eq!(
            improvement_target(&rules, &[0], 17180, retries).unwrap(),
            4295
        );
    }
}

fn assert_split(amount: u128, gains: &[u64], expected: &Split) {
    let total = gains.iter().sum::<u64>();
    assert_eq!(total, expected.total_gain);
    let divisor = u128::from(total);
    let (q, r) = (amount / divisor, amount % divisor);
    assert_eq!((q, r), (expected.q, expected.r));
    let floors: Vec<_> = gains
        .iter()
        .map(|&gain| amount * u128::from(gain) / divisor)
        .collect();
    let remainders: Vec<_> = gains
        .iter()
        .map(|&gain| amount * u128::from(gain) % divisor)
        .collect();
    assert_eq!(floors, expected.floors);
    assert_eq!(remainders, expected.remainders);
    assert_eq!(amount - floors.iter().sum::<u128>(), expected.extra);
    assert_eq!(
        nacre_rewards::split_reward(amount, gains, total).unwrap(),
        expected.pay
    );
}

#[test]
fn reject_before_sum_and_apportion_admitted_gains() {
    for (wins, total) in [(32, 6_356_992), (33, 6_488_064), (34, 6_619_136)] {
        assert!(total > 17_180);
        let mut reads = Vec::new();
        let result = admitted_prefix(
            &[
                &format!("peak-retrieval-{wins}"),
                &format!("peak-loss-after-{wins}"),
            ],
            17_180,
            total,
            |index| reads.push(index),
        );
        if wins == 32 {
            error_stage(result, "quality");
            assert_eq!(reads, [0]);
        } else {
            assert_eq!(result.unwrap().iter().sum::<u64>(), total);
            assert_eq!(reads, [0, 1]);
        }
    }
    error_stage(
        admitted_prefix(
            &["illustrative-a", "illustrative-b-after-a"],
            17180,
            17600,
            |_| {},
        ),
        "quality gain",
    );
    error_stage(
        admitted_prefix(&["illustrative-a"], 17180, 9600, |_| {}),
        "demand",
    );

    let settlement = settlement();
    for (name, names) in [
        ("peak", ["peak-retrieval-33", "peak-loss-after-33"]),
        ("illustrative", ["illustrative-a", "illustrative-c-after-a"]),
    ] {
        let want = &settlement.awards[name];
        let gains = admitted_prefix(&names, 17180, want.split.total_gain, |_| {}).unwrap();
        assert_eq!(gains, want.gains);
        let gross = want.issuance_ordinal.map_or(want.gross, |ordinal| {
            nacre_rewards::reward(ordinal, Default::default())
                .unwrap()
                .0
        });
        assert_eq!(gross, want.gross);
        let awards = nacre_rewards::block_awards(gross, 0).unwrap();
        // The archived vector includes the original per-block payment.
        const ARCHIVED_BLOCK_PAY: u128 = 100_000;
        assert_eq!(want.mint, gross + ARCHIVED_BLOCK_PAY);
        assert_eq!(
            (awards.producer, awards.authors, awards.mint),
            (
                want.producer - ARCHIVED_BLOCK_PAY + nacre_rewards::BLOCK_PAY,
                want.author_pool,
                gross + nacre_rewards::BLOCK_PAY,
            )
        );
        assert_split(awards.authors, &gains, &want.split);
    }
    let Tie {
        amount,
        gains,
        expected,
    } = settlement.tied_remainders;
    assert_split(amount, &gains, &expected);
}

#[test]
fn telescope_with_bound_models_and_draw() {
    let ab = &recipes()["telescope-ab"];
    let bc = &recipes()["telescope-bc"];
    let ac = &recipes()["telescope-ac"];
    let panel = Panel::new(ab, SEED);
    assert!(
        panel
            .rows(ab)
            .zip(panel.rows(bc))
            .all(|((_, _, _, [_, b]), (_, _, _, [left, _]))| b == left)
    );
    let [a, b, c] = [[1; 32], [2; 32], [3; 32]];
    let ab = panel.measure(ab, a, b);
    let after_bc = panel.measure(bc, b, c);
    let ac = panel.measure(ac, a, c);
    assert_eq!(ab.endpoints[1], after_bc.endpoints[0]);
    assert_eq!(ab.quality + after_bc.quality, ac.quality);
    // Construct an otherwise valid second comparison with another seed.
    let other = Panel::new(bc, [9; 32]);
    let changed = other.measure(bc, b, c);
    assert_ne!(other.id, panel.id);
    let mut prefix = CreditedPrefix::new(panel.id, b, 10_000, 10_000);
    error_stage(
        prefix.admit(
            changed,
            claim(changed, 0, 1),
            10_000,
            &OrderParameters::default(),
        ),
        "changed draw",
    );
}

#[test]
fn complete_row_domains_and_retry() {
    let recipe = &recipes()["combined-roster"];
    let panel = Panel::new(recipe, SEED);
    let rules = OrderParameters::default();
    let binding = ComparisonBinding {
        draw: panel.id,
        before: [1; 32],
        after: [2; 32],
    };
    let measure = |rows: &mut dyn Iterator<Item = Result<[ScoreRow; 2], Error>>| {
        paired_statistics(binding, &panel.schedule, &rules, rows, |_| {})
    };
    let original = panel.measure(recipe, [1; 32], [2; 32]);

    for side in 0..2 {
        for (kind, maximum) in [(0, 128 * 525 * F), (7, F), (17, F), (25, F)] {
            let (position, _, _, _) = panel.rows(recipe).find(|row| row.1 == kind).unwrap();
            for value in [maximum - 1, maximum, maximum + 1] {
                let mut stream = panel.scores(recipe).enumerate().map(|(i, rows)| {
                    let mut rows = rows?;
                    if i as u64 == position {
                        rows[side].value = value;
                    }
                    Ok(rows)
                });
                let result = measure(&mut stream);
                if value > maximum || (kind >= 17 && value == maximum - 1) {
                    error_stage(result, "row domain");
                } else {
                    result.unwrap();
                }
            }
        }
        for (kind, checks) in [
            (9, vec![]),
            (9, vec![F + 1]),
            (15, vec![1]),
            (16, vec![0]),
            (16, vec![0, F - 1]),
            (16, vec![0, F, 0]),
        ] {
            let position = panel
                .stored
                .iter()
                .position(|(row, _)| row.kind == kind)
                .unwrap();
            let mut stream = panel.scores(recipe).enumerate().map(|(i, rows)| {
                let mut rows = rows?;
                if i == position {
                    rows[side].checks = List::new(checks.clone()).unwrap();
                }
                Ok(rows)
            });
            error_stage(measure(&mut stream), "row checks");
        }
    }
    let mut missing = panel
        .scores(recipe)
        .take(panel.schedule.rows() as usize - 1);
    error_stage(measure(&mut missing), "comparison row count");
    let mut extra = panel.scores(recipe).chain(panel.scores(recipe).take(1));
    error_stage(measure(&mut extra), "comparison row count");
    assert_eq!(measure(&mut panel.scores(recipe)).unwrap(), original);
}

#[test]
fn credited_width_failures_leave_the_prefix_retriable() {
    let rules = OrderParameters::default();
    let rate = settlement().cells_per_tick;
    let zero = &recipes()["credit-quality-0"];
    let positive = &recipes()["credit-quality-4311"];
    let panel = Panel::new(zero, SEED);
    let [a, b, c] = [[1; 32], [2; 32], [3; 32]];
    let zero = panel.measure(zero, a, b);
    let positive_first = panel.measure(positive, a, b);
    let positive = panel.measure(positive, b, c);
    let max = u64::MAX;
    let minimum = u128::from(max) * rate;
    for (low, stats, error) in [
        (minimum + rate, zero, "prune credit"),
        (minimum, positive_first, "gain width"),
    ] {
        let mut prefix = CreditedPrefix::new(panel.id, a, low, low);
        let original = prefix.clone();
        error_stage(
            prefix.admit(stats, claim(stats, max, max), 0, &rules),
            error,
        );
        assert_eq!(prefix, original);
    }
    let mut prefix = CreditedPrefix::new(panel.id, a, minimum, minimum);
    prefix
        .admit(zero, claim(zero, max, max), 0, &rules)
        .unwrap();
    let original = prefix.clone();
    error_stage(
        prefix.admit(positive, claim(positive, 0, 4311), 0, &rules),
        "prefix gain width",
    );
    assert_eq!(prefix, original);
    assert_eq!(prefix.finish(u64::MAX, u64::MAX).unwrap(), (b, 0));
}

#[test]
fn peak_prefix_tags_signals_and_private_reversal() {
    let vectors = settlement();
    let effects = vectors.peak_effects;
    let award = &vectors.awards["peak"];
    let gains = admitted_prefix(
        &["peak-retrieval-33", "peak-loss-after-33"],
        17180,
        award.split.total_gain,
        |_| {},
    )
    .unwrap();
    let height = effects.height;
    let [producer, first, second, bounty, rules] = [[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]];
    let models = [0, 1, 2].map(prefix_model);
    let accounts = [first, second];
    let commits = [[6; 32], [7; 32]];
    let mut parent = Ledger::new();
    parent
        .insert(
            LedgerKey::Account(first),
            LedgerLeaf::Account(Box::new(Account {
                balance: effects.opening_supply,
                ..Default::default()
            })),
        )
        .unwrap();
    let root = parent.root();

    let started = |rows: &[(u8, u8)]| {
        rows.iter()
            .map(|&(bit, id)| (bit, [id; 32]))
            .collect::<BTreeMap<_, _>>()
    };
    let current = started(&effects.landing);
    let mask = upgrade::signal_mask(&started(&effects.anchor), &current);
    assert_eq!(mask, 1);
    let split =
        nacre_rewards::split_reward(award.author_pool, &gains, award.split.total_gain).unwrap();

    // Exercise the arithmetic and typed ledger effects on a disposable prefix.
    // The pinned policy 1 block reader is owned by the replay handoff.
    let settle_private = |signals: &[u32]| {
        let mut child = parent.clone();
        let mut record = BountyRecord {
            depositor: first,
            rate: 1,
            deposit: 1,
            creator: first,
            terms: BountyTerms {
                amount: effects.bounty_amount,
                test_commitment: [11; 32],
                test_cost_units: effects.bounty_work,
                min_gain: 1,
                open_until: height,
                reveal_by: height + 1,
            },
            tags: List::new(vec![]).unwrap(),
            revealed: false,
            gains: List::new(vec![]).unwrap(),
        };
        let unlock = nacre_rewards::credit_unlock_height(height, 100).unwrap();
        assert_eq!(unlock, effects.unlock);
        for position in 0..gains.len() {
            assert!(record.accepts_tag(height));
            assert!(!record.accepts_tag(height + 1));
            let (commit, author, gain) = (commits[position], accounts[position], gains[position]);
            let (before, after) = (models[position], models[position + 1]);
            let position = position as u64;
            let tag = BountyTag {
                height,
                position,
                commit,
                author,
                before,
                after,
                rules,
            };
            let mut raw = height.to_le_bytes().to_vec();
            raw.extend(position.to_le_bytes());
            for id in [commit, author, before, after, rules] {
                raw.extend(id);
            }
            assert_eq!(tag.encode_to_vec(), raw);
            assert_eq!(BountyTag::decode_exact(&raw).unwrap(), tag);
            let mut tags = record.tags.into_inner();
            tags.push(tag);
            record.tags = List::new(tags).unwrap();
            child
                .insert(
                    LedgerKey::AcceptedCommit(commit),
                    LedgerLeaf::AcceptedCommit(AcceptedCommit {
                        height,
                        accepted_position: position,
                        author,
                        gain,
                        bounty: Some(bounty),
                    }),
                )
                .unwrap();
        }
        assert!(!record.accepts_tag(height));
        for (author, amount) in accounts.into_iter().zip(&split) {
            child.schedule_credit(unlock, author, *amount).unwrap();
        }
        child
            .schedule_credit(unlock, producer, award.producer)
            .unwrap();
        child
            .insert(
                LedgerKey::BlockFact { height },
                LedgerLeaf::BlockFact(BlockFact {
                    gain: award.split.total_gain,
                    model: models[2],
                }),
            )
            .unwrap();
        if signals.iter().any(|signals| signals & !mask != 0) {
            return Err(Error::InvalidValue("signals"));
        }
        let tallies: Vec<_> = current
            .iter()
            .map(|(&bit, id)| {
                let yes: u64 = signals
                    .iter()
                    .zip(&gains)
                    .filter_map(|(&signals, &gain)| (signals & (1 << bit) != 0).then_some(gain))
                    .sum();
                (id[0], yes, gains.iter().sum::<u64>())
            })
            .collect();
        assert_eq!(tallies, effects.tallies);
        Ok(child)
    };
    assert!(matches!(
        settle_private(&effects.invalid_signals),
        Err(Error::InvalidValue("signals"))
    ));
    assert_eq!(parent.root(), root);
    assert_eq!(parent.outstanding().unwrap(), effects.opening_supply);
    let child = settle_private(&effects.signals).unwrap();
    for (position, commit) in commits.into_iter().enumerate() {
        let leaf = child.get(&LedgerKey::AcceptedCommit(commit)).unwrap();
        assert!(matches!(leaf, Some(LedgerLeaf::AcceptedCommit(fact))
            if fact.accepted_position == position as u64 && fact.gain == gains[position]
            && fact.height == height && fact.bounty == Some(bounty)));
        assert!(
            parent
                .get(&LedgerKey::AcceptedCommit(commit))
                .unwrap()
                .is_none()
        );
    }
    assert!(child.get(&LedgerKey::BountyFact(bounty)).unwrap().is_none());
    assert_eq!(
        child.immature_credits(producer).unwrap(),
        BTreeMap::from([(effects.unlock, award.producer)])
    );
    for (author, amount) in accounts.into_iter().zip(split.iter().copied()) {
        assert_eq!(
            child.immature_credits(author).unwrap(),
            BTreeMap::from([(effects.unlock, amount)])
        );
    }
    assert_eq!(
        child.outstanding().unwrap(),
        nacre_rewards::closing_supply(effects.opening_supply, 0, award.mint).unwrap()
    );
    assert_eq!(
        child.root(),
        settle_private(&effects.signals).unwrap().root()
    );
    assert_eq!(parent.root(), root);
    assert!(parent.immature_credits(producer).unwrap().is_empty());
}
