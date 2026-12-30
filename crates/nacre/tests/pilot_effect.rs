#[path = "../src/analysis.rs"]
#[allow(
    dead_code,
    reason = "The shared pairing module also exposes a per-panel loss reducer"
)]
mod analysis;

use std::{io, mem::size_of, sync::OnceLock};

use analysis::behavior::{Behavior, BehaviorResult, Permission};
use analysis::effect::{
    CheckedPolicy, CombinedEffect, PolicyPanel, Ratio, analyze, check_row_allowance, combine,
};
use analysis::{
    Budget, Endpoint, Error, FrozenComparison, FrozenPack, FrozenPanel, FrozenRow, Observation,
    PairedRow, Resource, RowKey, Score, layout,
};
use nacre_codec::{Decode, Encode, Hash, List, Reader};
use nacre_edit::{credited_gain, prune_credit};
use nacre_rules::ParameterTable;
use nacre_scorer::rn;
use nacre_text::{END_OF_TEXT, OBSERVATION};

const F: u64 = 1 << 32;
const ROWS: usize = 1544;
const QUOTAS: [usize; 25] = [
    300, 200, 120, 120, 100, 100, 60, 64, 48, 48, 48, 48, 48, 48, 48, 48, 64, 4, 4, 4, 4, 4, 4, 4,
    4,
];
const ARM: Hash = [7; 32];
const ENDS: [Endpoint; 2] = [
    Endpoint {
        checkpoint: [8; 32],
        model: [10; 32],
    },
    Endpoint {
        checkpoint: [9; 32],
        model: [11; 32],
    },
];

type Pair = [Score<Behavior<'static>>; 2];
type Record = Observation<Behavior<'static>>;

fn parameters() -> &'static ParameterTable {
    static TABLE: OnceLock<ParameterTable> = OnceLock::new();
    TABLE.get_or_init(ParameterTable::default)
}

fn id(tag: u8, value: usize) -> Hash {
    let mut hash = [tag; 32];
    hash[..8].copy_from_slice(&(value as u64).to_le_bytes());
    hash
}

fn start(kind: usize) -> usize {
    QUOTAS[..kind].iter().sum()
}

fn generous() -> Budget {
    Budget::new(usize::MAX, usize::MAX, usize::MAX)
}

struct Fixture(Vec<Vec<FrozenRow>>);

impl Fixture {
    fn new(panels: usize) -> Self {
        Self(
            (0..panels)
                .map(|panel| {
                    QUOTAS
                        .into_iter()
                        .enumerate()
                        .flat_map(|(kind, quota)| {
                            (0..quota).map(move |i| FrozenRow {
                                kind: kind as u8,
                                ordinal: (i * 3 + 1) as u32,
                                family: id(1, panel * ROWS + start(kind) + i),
                                project: id(2, (panel + i) % 31),
                            })
                        })
                        .collect()
                })
                .collect(),
        )
    }

    fn policy(&self, scores: &[Pair]) -> Vec<PolicyPanel> {
        let (delta, se, guards_pass, quality_pass) = policy_fixture(scores);
        (0..self.0.len())
            .map(|panel| PolicyPanel {
                pack: id(3, panel / 4),
                panel: id(4, panel),
                draw: id(5, panel),
                delta,
                se,
                guards_pass,
                quality_pass,
            })
            .collect()
    }

    fn records(&self, scores: &[Pair]) -> Vec<Record> {
        let mut records = Vec::new();
        for (panel, rows) in self.0.iter().enumerate() {
            for (row, pair) in rows.iter().zip(scores) {
                for (score, endpoint) in pair.iter().copied().zip(ENDS) {
                    records.push(Observation {
                        key: RowKey {
                            pack: id(3, panel / 4),
                            panel: id(4, panel),
                            draw: id(5, panel),
                            kind: row.kind,
                            ordinal: row.ordinal,
                            family: row.family,
                        },
                        project: row.project,
                        arm: ARM,
                        endpoint,
                        score,
                    });
                }
            }
        }
        records
    }

    fn run<'a>(
        &self,
        policy: CheckedPolicy<'a>,
        budget: &mut Budget,
        rows: usize,
        read: impl FnMut() -> io::Result<Option<Record>>,
    ) -> Result<CombinedEffect<'a>, Error> {
        let panels: Vec<_> = self
            .0
            .iter()
            .enumerate()
            .map(|(i, rows)| FrozenPanel {
                id: id(4, i),
                draw: id(5, i),
                rows,
            })
            .collect();
        let packs: Vec<_> = panels
            .chunks(4)
            .enumerate()
            .map(|(i, panels)| FrozenPack {
                id: id(3, i),
                additional_panels: 0,
                panels,
            })
            .collect();
        let frozen = FrozenComparison {
            arm: ARM,
            endpoints: ENDS,
            packs: &packs,
        };
        analyze(&frozen, policy, budget, rows, read, parameters())
    }
}

fn checked(panels: &[PolicyPanel]) -> CheckedPolicy<'_> {
    CheckedPolicy {
        arm: ARM,
        endpoints: ENDS,
        panels,
    }
}

fn grade(value: u64, checks: &'static [u64]) -> Score<Behavior<'static>> {
    Score::Behavior(Behavior {
        result: BehaviorResult::Graded { value, checks },
        layers: &[],
    })
}

fn guard(kind: usize, success: u64) -> Score<Behavior<'static>> {
    Score::Behavior(Behavior {
        result: BehaviorResult::Generation {
            success,
            history: match kind {
                19 => &[1, OBSERVATION],
                20 => &[1, OBSERVATION, 2, OBSERVATION, 3, OBSERVATION],
                _ => &[1, END_OF_TEXT],
            },
            permission: matches!(kind, 19 | 20 | 23).then_some(Permission::NoError),
        },
        layers: &[],
    })
}

fn vector(values: impl Fn(usize, usize) -> [u64; 2]) -> Vec<Pair> {
    QUOTAS
        .into_iter()
        .enumerate()
        .flat_map(|(kind, n)| {
            let values = &values;
            (0..n).map(move |i| {
                values(kind, i).map(|value| match kind {
                    0..=6 => Score::Loss {
                        targets: 128,
                        sum: value,
                    },
                    7..=16 => grade(
                        value,
                        match kind {
                            9 | 15 => &[0],
                            16 => &[0, 0],
                            _ => &[],
                        },
                    ),
                    _ => guard(kind, value),
                })
            })
        })
        .collect()
}

fn uniform_loss(ticks: u64) -> Vec<Pair> {
    vector(|kind, _| if kind < 7 { [128 * ticks, 0] } else { [0, 0] })
}

fn values(score: Score<Behavior<'_>>) -> (u64, &[u64]) {
    match score {
        Score::Loss { sum, .. } => (sum, &[]),
        Score::Behavior(Behavior { result, .. }) => match result {
            BehaviorResult::Graded { value, checks } => (value, checks),
            BehaviorResult::Generation { success, .. } => (success, &[]),
        },
    }
}

// Independently derive fixture-only policy results from the 05 equations.
// Their numerical expectations are also checked against the vectors below.
fn policy_fixture(scores: &[Pair]) -> (i64, u64, bool, bool) {
    assert_eq!(scores.len(), ROWS);
    let mut utility = [0i128; 2];
    let mut se_squared = 0u128;
    let mut guards_pass = true;
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        let n = quota as i128;
        let group = &scores[start(kind)..start(kind) + quota];
        let check_count = values(group[0][0]).1.len();
        for column in 0..=check_count {
            let pairs = group.iter().map(|pair| {
                pair.map(|score| {
                    let (value, checks) = values(score);
                    match column {
                        0 if kind < 7 => -rn(i128::from(value), 128).unwrap(),
                        0 => i128::from(value),
                        _ => i128::from(checks[column - 1]),
                    }
                })
            });
            let mut sums = [0, 0];
            let mut squares = 0;
            for [old, new] in pairs {
                sums[0] += old;
                sums[1] += new;
                squares += (new - old).pow(2);
            }
            let change = sums[1] - sums[0];
            let margin = match (kind, column) {
                (0..=6, 0) => 42_949_673,
                (7..=16, 0) => 21_474_836,
                _ => 0,
            };
            guards_pass &= change >= -n * margin;
            if column == 0 && kind < 17 {
                let weight_denominator = if kind < 7 { 1000 } else { 2048 };
                for (total, sum) in utility.iter_mut().zip(sums) {
                    *total += sum * (2_048_000 / weight_denominator);
                }
                let spread = u128::try_from(n * squares - change.pow(2)).unwrap();
                let denominator = ((n - 1) * weight_denominator.pow(2)) as u128;
                se_squared += spread.div_ceil(denominator);
            }
        }
    }
    let [old, new] = utility.map(|value| rn(value, 2_048_000).unwrap());
    let delta = i64::try_from(new - old).unwrap();
    let floor = se_squared.isqrt();
    let se = u64::try_from(floor + u128::from(floor * floor < se_squared)).unwrap();
    (
        delta,
        se,
        guards_pass,
        i128::from(delta) >= 4295 + 8 * i128::from(se),
    )
}

fn assert_policy(report: CombinedEffect<'_>, expected: (i64, u64, bool, bool)) {
    assert!(!report.policy.panels.is_empty());
    assert_eq!(report.policy.arm, ARM);
    assert_eq!(report.policy.endpoints, ENDS);
    for (i, panel) in report.policy.panels.iter().enumerate() {
        assert_eq!(
            (panel.pack, panel.panel, panel.draw),
            (id(3, i / 4), id(4, i), id(5, i))
        );
        assert_eq!(
            (panel.delta, panel.se, panel.guards_pass, panel.quality_pass),
            expected,
            "policy panel {i}"
        );
    }
}

fn report<'a>(fixture: &Fixture, scores: &[Pair], policy: &'a [PolicyPanel]) -> CombinedEffect<'a> {
    // The full two-endpoint join uses the frozen order even with reversed input.
    let mut records = fixture.records(scores).into_iter().rev();
    let checked = checked(policy);
    let result = fixture
        .run(checked, &mut generous(), fixture.0.len() * ROWS, || {
            Ok(records.next())
        })
        .unwrap();
    assert_eq!(result.policy, checked);
    result
}

fn ratio_eq(numerator: i128, denominator: u128, expected: (i128, u128)) {
    assert_ne!(denominator, 0);
    assert_eq!(
        numerator
            .checked_mul(i128::try_from(expected.1).unwrap())
            .unwrap(),
        expected
            .0
            .checked_mul(i128::try_from(denominator).unwrap())
            .unwrap()
    );
}

fn effect_eq(report: CombinedEffect<'_>, expected: (i128, u128)) {
    ratio_eq(
        report.combined.numerator,
        report.combined.denominator,
        expected,
    );
    if expected.0 == 0 {
        assert_eq!(
            report.combined,
            Ratio {
                numerator: 0,
                denominator: 1
            }
        );
    }
}

fn check_exact_means(fixture: &Fixture) {
    let f = u128::from(F);
    let scores = vector(|kind, _| match kind {
        0..=6 => [16 * F, 0],
        7..=16 => [F / 2, 0],
        _ => [0, F],
    });
    let policy = fixture.policy(&scores);
    let result = report(fixture, &scores, &policy);
    ratio_eq(result.loss.reduction_ticks, result.loss.denominator, (1, 8));
    ratio_eq(
        result.grade.increase_ticks,
        result.grade.denominator,
        (-1, 2),
    );
    assert_eq!(
        (result.loss.old_ticks, result.loss.new_ticks),
        (64_000 * f, 0)
    );
    assert_eq!(
        (result.grade.old_ticks, result.grade.new_ticks),
        (1024 * f, 0)
    );
    effect_eq(result, (0, 1));
    assert_policy(result, (0, 0, false, false));

    for changed_kind in [0, 7] {
        for (old, new) in [(1, 0), (0, 1)] {
            let scores = vector(|kind, i| {
                if (kind, i) == (changed_kind, 0) {
                    [old, new]
                } else {
                    [0, 0]
                }
            });
            let policy = fixture.policy(&scores);
            let result = report(fixture, &scores, &policy);
            let difference = i128::from(old) - i128::from(new);
            let loss_ticks = if changed_kind == 0 { difference } else { 0 };
            let grade_ticks = if changed_kind == 7 { -difference } else { 0 };
            ratio_eq(
                result.loss.reduction_ticks,
                result.loss.denominator,
                (loss_ticks, 128_000 * f),
            );
            ratio_eq(
                result.grade.increase_ticks,
                result.grade.denominator,
                (grade_ticks, 512 * f),
            );
            effect_eq(result, (2 * loss_ticks + 125 * grade_ticks, 256_000 * f));
            assert_policy(result, (0, u64::from(changed_kind == 7), true, false));
        }
    }

    let scores = vector(|kind, i| {
        if i == 0 && kind < 17 {
            [0, kind as u64 + 1]
        } else {
            [0, 0]
        }
    });
    let policy = fixture.policy(&scores);
    let result = report(fixture, &scores, &policy);
    assert_eq!(result.loss.denominator, 4 * 128_000 * f);
    assert_eq!(result.grade.denominator, 4 * 512 * f);
    // Each of the seven raw loss and ten graded strata contributes once.
    assert_eq!(result.loss.reduction_ticks, -4 * 28);
    assert_eq!(result.grade.increase_ticks, 4 * 125);
    effect_eq(result, (125 * 125 - 2 * 28, 256_000 * f));

    let equal = uniform_loss(0);
    let policy = fixture.policy(&equal);
    let result = report(fixture, &equal, &policy);
    assert_policy(result, (0, 0, true, false));
    let minimum = 50_000 * 1281;
    for credit in [4294, 4295, 4296] {
        let child = minimum - u128::from(credit) * 1281;
        let prune = prune_credit(minimum, child, 1281).unwrap();
        assert_eq!(prune.credit, credit);
        let gain = credited_gain(result.policy.panels[0].delta, minimum, child, credit, 0).unwrap();
        assert_eq!(gain >= 4295, credit >= 4295);
        effect_eq(result, (0, 1));
    }
}

fn check_policy_vectors(fixture: &Fixture) {
    let f = u128::from(F);
    for (before, delta) in [(2, 4296), (6, 4294)] {
        let scores = vector(|kind, _| {
            if (7..17).contains(&kind) {
                [before, before + 4 * 4295]
            } else {
                [0, 0]
            }
        });
        let policy = fixture.policy(&scores);
        let result = report(fixture, &scores, &policy);
        assert_policy(result, (delta, 0, true, delta >= 4295));
        effect_eq(result, (4295, f));
    }
    let singleton = vector(|kind, i| {
        if (kind, i) == (0, 0) {
            [128 * 1_000_000, 0]
        } else {
            [0, 0]
        }
    });
    let policy = fixture.policy(&singleton);
    let result = report(fixture, &singleton, &policy);
    assert_policy(result, (1000, 1000, true, false));
    effect_eq(result, (1000, f));

    for (threshold, se) in [(4295, 0), (4311, 2)] {
        for delta in [threshold - 1, threshold, threshold + 1] {
            let scores = vector(|kind, i| {
                if kind < 7 {
                    [128 * (delta + u64::from(se == 2 && kind < 2 && i == 0)), 0]
                } else {
                    [0, 0]
                }
            });
            let policy = fixture.policy(&scores);
            let result = report(fixture, &scores, &policy);
            assert_policy(result, (delta as i64, se, true, delta >= threshold));
            effect_eq(
                result,
                (i128::from(delta) * 1000 + i128::from(se), 1000 * f),
            );
        }
    }
    let uniform = uniform_loss(5000);
    let policy = fixture.policy(&uniform);
    let result = report(fixture, &uniform, &policy);
    assert_policy(result, (5000, 0, true, true));
    effect_eq(result, (5000, f));

    // Exact supplied values survive independently of the unrounded means.
    let mut independent = policy.clone();
    independent[1].delta = i64::MIN;
    independent[1].se = u64::MAX;
    independent[1].guards_pass = false;
    independent[1].quality_pass = false;
    let supplied = report(fixture, &uniform, &independent);
    assert_eq!(supplied.policy.panels[1], independent[1]);
    assert_eq!(supplied.combined, result.combined);
}

fn check_vetoes(fixture: &Fixture) {
    let f = u128::from(F);
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        if kind >= 17 {
            for (old, new) in [(0, F), (F, F), (F, 0)] {
                let mut scores = uniform_loss(4295);
                scores[start(kind)] = [guard(kind, old), guard(kind, new)];
                let policy = fixture.policy(&scores);
                let result = report(fixture, &scores, &policy);
                assert_policy(result, (4295, 0, new >= old, true));
                effect_eq(result, (4295, f));
            }
            continue;
        }
        let margin = if kind < 7 { 42_949_673 } else { 21_474_836 };
        for decline in [margin - 1, margin, margin + 1] {
            let scores = vector(|k, _| match (k < 7, k == kind) {
                (true, true) => [0, 128 * decline],
                (true, false) => [128 * 100_000_000, 0],
                (false, true) => [decline, 0],
                (false, false) => [0, 0],
            });
            let policy = fixture.policy(&scores);
            let result = report(fixture, &scores, &policy);
            assert!(
                result.policy.panels.iter().all(|p| {
                    p.guards_pass == (decline <= margin) && p.quality_pass && p.se == 0
                }),
                "kind {kind}, decline {decline}"
            );
            let n = quota as i128;
            let loss_sum = if kind < 7 {
                (1000 - n) * 100_000_000 - n * i128::from(decline)
            } else {
                1000 * 100_000_000
            };
            let grade_sum = if kind < 7 {
                0
            } else {
                -n * i128::from(decline)
            };
            effect_eq(result, (2048 * loss_sum + 1000 * grade_sum, 2_048_000 * f));
        }
    }

    for (kind, old, new) in [
        (9, &[1][..], &[0][..]),
        (15, &[F][..], &[0][..]),
        (16, &[F, 0][..], &[0, 0][..]),
        (16, &[F, F][..], &[F, 0][..]),
    ] {
        for (before, after) in [(new, old), (old, old), (old, new)] {
            let mut scores = uniform_loss(4295);
            scores[start(kind)] = [grade(0, before), grade(0, after)];
            let policy = fixture.policy(&scores);
            let result = report(fixture, &scores, &policy);
            assert_policy(result, (4295, 0, before <= after, true));
            effect_eq(result, (4295, f));
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
struct ScoreRow(u64, List<u64, 4>);

impl Encode for ScoreRow {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
        self.1.encode(out);
    }
}

impl Decode for ScoreRow {
    const MIN_ENCODED_LEN: usize = 9;

    fn decode(reader: &mut Reader<'_>) -> Result<Self, nacre_codec::Error> {
        Ok(Self(u64::decode(reader)?, List::decode(reader)?))
    }
}

fn check_receipt(fixture: &Fixture) {
    type Column = List<ScoreRow, ROWS>;

    assert_eq!(nacre_exam::DRAW_ROWS, ROWS);
    assert_eq!(nacre_exam::QUOTAS.map(|n| n as usize), QUOTAS);
    assert_eq!((QUOTAS[..7].len(), QUOTAS[7..17].len()), (7, 10));
    assert_eq!(
        (start(7), start(17) - start(7), ROWS - start(17)),
        (1000, 512, 32)
    );
    let scores = uniform_loss(5000);
    for (end, endpoint) in ENDS.into_iter().enumerate() {
        let column: Vec<_> = scores
            .iter()
            .map(|pair| {
                let (value, checks) = values(pair[end]);
                ScoreRow(value, List::new(checks.to_vec()).unwrap())
            })
            .collect();
        assert_eq!(column.len(), ROWS);
        let mut bytes = 1u16.encode_to_vec();
        id(5, 0).encode(&mut bytes);
        endpoint.model.encode(&mut bytes);
        let column = Column::new(column).unwrap();
        column.encode(&mut bytes);
        assert_eq!(bytes.len(), 15_756);
        let mut reader = Reader::new(&bytes);
        assert_eq!(u16::decode(&mut reader).unwrap(), 1);
        assert_eq!(Hash::decode(&mut reader).unwrap(), id(5, 0));
        assert_eq!(Hash::decode(&mut reader).unwrap(), endpoint.model);
        assert_eq!(
            Column::decode_exact(reader.remaining_bytes()).unwrap(),
            column
        );
        let mut short = bytes[..15_755].to_vec();
        assert!(Column::decode_exact(&short[66..]).is_err());
        short.extend_from_slice(&[bytes[15_755], 0]);
        assert!(Column::decode_exact(&short[66..]).is_err());
    }

    let policy = fixture.policy(&scores);
    for rows in [ROWS - 1, ROWS + 1] {
        let mut wrong = Fixture::new(fixture.0.len());
        let panel = &mut wrong.0[0];
        let last = *panel.last().unwrap();
        panel.resize(rows, last);
        assert!(matches!(
            wrong.run(checked(&policy), &mut generous(), ROWS * fixture.0.len(), || {
                panic!("wrong row count reached the reader")
            }),
            Err(Error::Count { field: "rows per panel", expected: ROWS, actual })
                if actual == rows
        ));
    }
}

fn check_coverage(fixture: &Fixture) {
    let scores = uniform_loss(5000);
    let policy = fixture.policy(&scores);
    let rows = fixture.0.len() * ROWS;
    let reject_before_read = |policy: CheckedPolicy<'_>, field| {
        assert!(matches!(
            fixture.run(policy, &mut generous(), rows, || panic!("invalid policy reached the reader")),
            Err(Error::Invalid(which)) if which == field
        ));
    };

    let mut wrong_arm = checked(&policy);
    wrong_arm.arm[0] ^= 1;
    reject_before_read(wrong_arm, "policy arm or ordered endpoints");
    let mut swapped = checked(&policy);
    swapped.endpoints.swap(0, 1);
    reject_before_read(swapped, "policy arm or ordered endpoints");
    for i in [0, 1] {
        let mut wrong_checkpoint = checked(&policy);
        wrong_checkpoint.endpoints[i].checkpoint[0] ^= 1;
        reject_before_read(wrong_checkpoint, "policy arm or ordered endpoints");
        let mut wrong_model = checked(&policy);
        wrong_model.endpoints[i].model[0] ^= 1;
        reject_before_read(wrong_model, "policy arm or ordered endpoints");
    }
    for field in 0..3 {
        let mut wrong = policy.clone();
        let panel = wrong.last_mut().unwrap();
        match field {
            0 => panel.pack[0] ^= 1,
            1 => panel.panel[0] ^= 1,
            2 => panel.draw[0] ^= 1,
            _ => unreachable!(),
        }
        reject_before_read(checked(&wrong), "policy pack, panel or draw coverage");
    }
    let mut wrong = policy.clone();
    wrong.swap(0, 1);
    reject_before_read(checked(&wrong), "policy pack, panel or draw coverage");
    wrong[0] = wrong[1];
    reject_before_read(checked(&wrong), "policy pack, panel or draw coverage");

    let mut extended = policy.clone();
    extended.push(policy[0]);
    for panels in [&policy[..policy.len() - 1], &extended] {
        assert!(matches!(
            fixture.run(checked(panels), &mut generous(), rows, || panic!("wrong panel count")),
            Err(Error::Count { field: "policy panels", expected, actual })
                if expected == policy.len() && actual == panels.len()
        ));
    }

    let records = fixture.records(&scores);
    for count in [records.len() - 1, records.len() + 1] {
        let mut wrong = records.clone();
        wrong.resize(count, records[0]);
        let mut read = wrong.into_iter();
        assert!(matches!(
            fixture.run(checked(&policy), &mut generous(), rows, || Ok(read.next())),
            Err(Error::Count { field: "endpoint records", expected, actual })
                if expected == records.len() && actual == count
        ));
    }
    for i in [0, 1] {
        let mut wrong = records.clone();
        wrong[i].endpoint.checkpoint[0] ^= 1;
        let mut read = wrong.into_iter();
        assert!(matches!(
            fixture.run(checked(&policy), &mut generous(), rows, || Ok(read.next())),
            Err(Error::Unmatched(record)) if record == i
        ));
    }
}

fn check_arithmetic() {
    let exact = combine(3, 5, -5, 6).unwrap();
    ratio_eq(exact.numerator, exact.denominator, (47, 120));
    assert_eq!(
        combine(1, 8, -1, 2).unwrap(),
        Ratio {
            numerator: 0,
            denominator: 1
        }
    );
    for denominators in [[0, 1], [1, 0], [0, 0]] {
        assert!(matches!(
            combine(0, denominators[0], 0, denominators[1]),
            Err(Error::Invalid("effect denominator"))
        ));
    }
    for numerator in [i128::MIN, i128::MIN + 1, -1, 1, i128::MAX - 1, i128::MAX] {
        assert_eq!(
            combine(numerator, 4, 0, 1).unwrap(),
            Ratio {
                numerator,
                denominator: 4
            }
        );
    }
    assert_eq!(
        combine(i128::MIN, 4, i128::MAX, 1).unwrap(),
        Ratio {
            numerator: -1,
            denominator: 4
        }
    );
    assert_eq!(
        combine(i128::MAX, 2, i128::MIN, 1).unwrap(),
        Ratio {
            numerator: i128::MAX - 1,
            denominator: 4,
        }
    );
    for (loss, loss_den, grade, grade_den) in [
        (i128::MAX, 4, 1, 1),
        (i128::MIN, 4, -1, 1),
        (i128::MIN, 2, 0, 1),
        (i128::MIN, 4, i128::MIN, 1),
        (0, 5, 1, u128::MAX / 4),
        (1, 4, 1, u128::MAX / 4 + 1),
    ] {
        assert!(matches!(
            combine(loss, loss_den, grade, grade_den),
            Err(Error::Overflow)
        ));
    }

    let limit = usize::MAX / ROWS;
    assert!(check_row_allowance(limit - 1, usize::MAX).is_ok());
    assert!(check_row_allowance(limit, usize::MAX).is_ok());
    assert!(matches!(
        check_row_allowance(limit + 1, usize::MAX),
        Err(Error::Overflow)
    ));
    assert!(check_row_allowance(0, 0).is_ok());
    assert!(check_row_allowance(0, 1).is_ok());
    assert!(matches!(
        check_row_allowance(1, 0),
        Err(Error::Count {
            expected: ROWS,
            actual: 0,
            ..
        })
    ));

    let row_width = size_of::<PairedRow<Behavior<'_>>>();
    let addressable_panels = isize::MAX as usize / row_width / ROWS;
    assert!(layout::<Behavior<'_>>(addressable_panels - 1).is_ok());
    assert!(layout::<Behavior<'_>>(addressable_panels).is_ok());
    assert!(matches!(
        layout::<Behavior<'_>>(addressable_panels + 1),
        Err(Error::Overflow)
    ));
}

fn demands(panels: usize) -> [usize; 3] {
    let rows = panels * ROWS;
    let depth = rows.next_power_of_two().ilog2() as usize + 1;
    let check_coverage = panels / 4 + panels;
    let join_work = panels / 4 + rows + (panels + 4 * rows) * depth;
    let history_ids_per_panel = 2 * (32 * 2 + 4 * (6 - 2));
    let summary_work = panels * (1000 + ROWS + history_ids_per_panel);
    [
        2 * rows + 1,
        rows * (size_of::<PairedRow<Behavior<'_>>>() + size_of::<usize>()),
        check_coverage + join_work + summary_work,
    ]
}

fn check_allowances(fixture: &Fixture) {
    let scores = uniform_loss(5000);
    let records = fixture.records(&scores);
    let policy = fixture.policy(&scores);
    let policy = checked(&policy);
    let rows = fixture.0.len() * ROWS;
    let run = |budget: &mut Budget, allowance| {
        let mut read = records.iter().copied();
        fixture.run(policy, budget, allowance, || Ok(read.next()))
    };
    let [reader, bytes, work] = demands(fixture.0.len());
    let mut measured = generous();
    let expected = run(&mut measured, rows).unwrap();
    assert_eq!(usize::MAX - measured.remaining(Resource::Reader), reader);
    assert_eq!(usize::MAX - measured.remaining(Resource::Work), work);
    assert_eq!(measured.remaining(Resource::Memory), usize::MAX);

    for (i, resource) in [Resource::Reader, Resource::Memory, Resource::Work]
        .into_iter()
        .enumerate()
    {
        let demand = [reader, bytes, work][i];
        for allowance in [demand - 1, demand, demand + 1] {
            let mut limits = [reader + 1, bytes + 1, work + 1];
            limits[i] = allowance;
            let [r, m, w] = limits;
            let mut budget = Budget::new(r, m, w);
            let mut input = records.iter().copied();
            let mut calls = 0;
            let result = fixture.run(policy, &mut budget, rows, || {
                calls += 1;
                Ok(input.next())
            });
            assert_eq!(budget.remaining(Resource::Memory), m);
            if allowance < demand {
                assert!(matches!(result, Err(Error::Budget(which)) if which == resource));
                if resource == Resource::Memory {
                    assert_eq!(calls, 0);
                }
            } else {
                assert_eq!(result.unwrap(), expected);
                assert_eq!(calls, reader);
            }
        }
    }

    let mut budget = Budget::new(2 * reader, bytes, 2 * work);
    assert!(matches!(
        fixture.run(policy, &mut budget, rows - 1, || panic!("row allowance reached the reader")),
        Err(Error::Count { field: "combined effect row allowance", expected, actual })
            if expected == rows && actual == rows - 1
    ));
    assert_eq!(budget.remaining(Resource::Memory), bytes);
    assert_eq!(budget.remaining(Resource::Reader), 2 * reader);
    assert_eq!(
        budget.remaining(Resource::Work),
        2 * work - fixture.0.len() / 4
    );

    let mut budget = Budget::new(2 * reader, bytes, 2 * work);
    assert_eq!(run(&mut budget, rows).unwrap(), expected);
    assert_eq!(run(&mut budget, rows + 1).unwrap(), expected);
    assert_eq!(budget.remaining(Resource::Reader), 0);
    assert_eq!(budget.remaining(Resource::Work), 0);
    assert_eq!(budget.remaining(Resource::Memory), bytes);
    assert!(matches!(
        run(&mut budget, rows),
        Err(Error::Budget(Resource::Work))
    ));

    let mut budget = generous();
    assert!(matches!(
        fixture.run(policy, &mut budget, rows, || Err(io::Error::other("interrupted reader"))),
        Err(Error::Reader(error)) if error.to_string() == "interrupted reader"
    ));
    assert_eq!(budget.remaining(Resource::Reader), usize::MAX - 1);
    assert_eq!(budget.remaining(Resource::Memory), usize::MAX);
    assert_eq!(run(&mut budget, rows).unwrap(), expected);

    let larger = Fixture::new(8);
    let unchanged = uniform_loss(0);
    let mut records = larger.records(&scores);
    records[reader - 1..].copy_from_slice(&larger.records(&unchanged)[reader - 1..]);
    let mut panels = larger.policy(&scores);
    panels[4..].copy_from_slice(&larger.policy(&unchanged)[4..]);
    let policy = checked(&panels);
    let run_large = |budget: &mut Budget| {
        let mut input = records.iter().copied();
        larger.run(policy, budget, 8 * ROWS, || Ok(input.next()))
    };
    assert!(matches!(
        run_large(&mut Budget::new(reader, bytes, work)),
        Err(Error::Budget(Resource::Memory))
    ));
    let [r, m, w] = demands(8);
    let mut budget = Budget::new(r, m, w);
    let double = run_large(&mut budget).unwrap();
    assert_eq!(double.policy, policy);
    assert_eq!(double.policy.panels[3].delta, 5000);
    assert_eq!(double.policy.panels[4].delta, 0);
    effect_eq(double, (2500, u128::from(F)));
    assert_eq!(budget.remaining(Resource::Reader), 0);
    assert_eq!(budget.remaining(Resource::Work), 0);
    assert_eq!(budget.remaining(Resource::Memory), m);
    assert_eq!(double.loss.denominator, 2 * expected.loss.denominator);
    assert_eq!(double.grade.denominator, 2 * expected.grade.denominator);
}

#[test]
fn pilot_decision_combined_effect() {
    let fixture = Fixture::new(4);
    check_receipt(&fixture);
    check_exact_means(&fixture);
    check_policy_vectors(&fixture);
    check_vetoes(&fixture);
    check_coverage(&fixture);
    check_arithmetic();
    check_allowances(&fixture);
}
