use std::cell::{Cell, RefCell};

use nacre_codec::{Encode, HashContext, ListProof, VarU64, h};
use nacre_model::Profile;
use nacre_p2p::gossip::transport_hasher;
use nacre_p2p::sample::{SAMPLE_RESPONSE_BYTES, encode_part_prefix};
use nacre_rules::outcome::{Plan, Registry};

use super::*;

const NET: Net = Net {
    network: 1,
    fork: 0,
};
const BLOCK: Hash = [12; 32];
const DRAW: Hash = [34; 32];
const ARCHIVES: [Hash; 2] = [[87; 32], [97; 32]];
const EMPTY_BODY: [u8; 7] = [7, 0, 0, 0, 0, 0, 0];

fn memory() -> MemoryAllowance {
    MemoryAllowance::new(Some(64 << 20))
}

fn schedule(scale: u32, level: u8, enabled: impl Fn(u64) -> bool) -> Schedule {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = enabled(family.id);
    }
    let registry = Registry::new(families).unwrap();
    Plan::new(&registry, scale, vec![level; registry.families().len()])
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn inventory(kind: u8, wire: &[u8]) -> Inv {
    let mut hasher = transport_hasher(kind).unwrap();
    hasher.update(wire);
    Inv {
        net: NET,
        kind,
        id: hasher.finalize(),
        length: wire.len() as u64,
    }
}

fn leaf(bytes: &[u8]) -> Hash {
    h(HashContext::MerkleLeaf, bytes)
}

fn row(number: u64, position: u64, kind: u8, ordinal: u32, child: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    number.encode(&mut bytes);
    position.encode(&mut bytes);
    kind.encode(&mut bytes);
    ordinal.encode(&mut bytes);
    let diagnostics = match kind {
        9 | 15 => 1,
        16 => 2,
        _ => 0,
    };
    for value in [0u64, child] {
        value.encode(&mut bytes);
        VarU64(diagnostics).encode(&mut bytes);
        for _ in 0..diagnostics {
            0u64.encode(&mut bytes);
        }
    }
    if kind >= 17 {
        for _ in 0..2 {
            VarU64(1).encode(&mut bytes);
            45u32.encode(&mut bytes);
        }
    }
    bytes
}

// Build the tree once, independently of the proof checker and page parser.
struct Tree(Vec<Vec<Hash>>);

impl Tree {
    fn build(leaves: impl Iterator<Item = Hash>) -> Self {
        let mut levels = vec![leaves.collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let upper = levels
                .last()
                .unwrap()
                .chunks(2)
                .map(|p| {
                    if p.len() == 1 {
                        p[0]
                    } else {
                        let bytes = [p[0], p[1]].concat();
                        h(HashContext::MerkleNode, &bytes)
                    }
                })
                .collect();
            levels.push(upper);
        }
        Self(levels)
    }

    fn root(&self) -> Hash {
        self.0.last().unwrap()[0]
    }

    fn path(&self, index: u64) -> ListProof {
        let mut position = index as usize;
        let mut siblings = Vec::new();
        for level in &self.0[..self.0.len() - 1] {
            siblings.extend(level.get(position ^ 1).copied());
            position /= 2;
        }
        ListProof::new(index, self.0[0].len() as u64, siblings).unwrap()
    }
}

struct Archive {
    schedule: Schedule,
    stored: Vec<(u8, u32)>,
    endpoints: Vec<Hash>,
    rows: Vec<Vec<u8>>,
    tree: Tree,
    header: SampleHeader,
    migration: bool,
}

impl Archive {
    fn new(schedule: Schedule, endpoints: Vec<Hash>, migration: bool) -> Self {
        let stored: Vec<_> = QUOTAS
            .into_iter()
            .enumerate()
            .flat_map(|(kind, quota)| (0..quota).map(move |ordinal| (kind as u8, ordinal)))
            .collect();
        let mut rows = Vec::new();
        let mut leaves = Vec::new();
        for (offset, endpoints) in endpoints.windows(2).enumerate() {
            let prefix = [
                3u16.encode_to_vec(),
                DRAW.to_vec(),
                endpoints[0].to_vec(),
                endpoints[1].to_vec(),
            ]
            .concat();
            for position in 0..schedule.rows() {
                let (kind, ordinal) = stored
                    .get(position as usize)
                    .copied()
                    .unwrap_or_else(|| (25, schedule.job([0; 32], position).unwrap().ordinal));
                let child = if kind == 25 && ordinal == 0 {
                    1 << 32
                } else {
                    0
                };
                let bytes = row(
                    if migration { 0 } else { offset as u64 + 1 },
                    position,
                    kind,
                    ordinal,
                    child,
                );
                let result = h(
                    HashContext::ExamResult,
                    &[&prefix, bytes.as_slice()].concat(),
                );
                leaves.push(leaf(&result));
                rows.push(bytes);
            }
        }
        let tree = Tree::build(leaves.into_iter());
        let header = SampleHeader {
            net: NET,
            block: BLOCK,
            package_bytes: 7,
            part_root: leaf(&EMPTY_BODY),
            item_count: rows.len() as u64,
            item_root: tree.root(),
        };
        Self {
            schedule,
            stored,
            endpoints,
            rows,
            tree,
            header,
            migration,
        }
    }

    fn context(&self) -> ActiveComparisonContext<'_> {
        ActiveComparisonContext {
            block: BLOCK,
            draw: DRAW,
            schedule: &self.schedule,
            stored: &self.stored,
            endpoints: &self.endpoints,
            migration: self.migration,
        }
    }

    fn proof(&self, first: u64, length: u64, duplicate: bool) -> Vec<u8> {
        let offset = first / self.schedule.rows();
        let mut wire = Vec::new();
        2u16.encode(&mut wire);
        BLOCK.encode(&mut wire);
        DRAW.encode(&mut wire);
        self.endpoints[offset as usize].encode(&mut wire);
        self.endpoints[offset as usize + 1].encode(&mut wire);
        offset.encode(&mut wire);
        (first % self.schedule.rows()).encode(&mut wire);
        VarU64(length).encode(&mut wire);
        for index in first..first + length {
            let index = if duplicate && index == first + 1 {
                first
            } else {
                index
            };
            3u16.encode(&mut wire);
            BLOCK.encode(&mut wire);
            wire.extend_from_slice(&self.rows[index as usize]);
            self.tree.path(index).encode(&mut wire);
        }
        wire
    }

    fn fetch(&self, query: Find, limit: u64) -> Result<ProofReply> {
        let wire = match query.kind {
            71 => {
                assert_eq!((query.index, query.key), (0, [0; 32]));
                let mut wire = Vec::new();
                encode_part_prefix(BLOCK, EMPTY_BODY.len(), &mut wire);
                wire.extend_from_slice(&EMPTY_BODY);
                ListProof::new(0, 1, vec![]).unwrap().encode(&mut wire);
                wire
            }
            72 => {
                let rows = self.schedule.rows();
                let length = if query.key == SINGLE_ROW_KEY {
                    1
                } else {
                    31.min(rows - query.index % rows)
                };
                self.proof(query.index, length, false)
            }
            _ => panic!("unexpected fetch kind"),
        };
        assert!(wire.len() as u64 <= limit);
        Ok(Some((inventory(query.kind, &wire), wire)))
    }
}

#[derive(Default)]
struct Local {
    model: Option<Manifest>,
    history_ready: bool,
    admissions: Cell<u64>,
    histories: Cell<u64>,
    models: Cell<u64>,
    observed: RefCell<Vec<u64>>,
    wait: Cell<bool>,
}

impl LocalChecks for Local {
    fn admit_histories(&self, _: &ActiveComparisonContext<'_>, _: MemoryAllowance) -> Result<()> {
        self.admissions.set(self.admissions.get() + 1);
        if self.history_ready {
            Ok(())
        } else {
            Err(Failure::Pending)
        }
    }

    fn check_histories(&self, _: u64, row: &PairRow, _: MemoryAllowance) -> Result<()> {
        for endpoint in &row.endpoints {
            assert_eq!(endpoint.history, [45]);
        }
        self.histories.set(self.histories.get() + 2);
        Ok(())
    }

    fn local_model(&self, id: Hash) -> Option<&Manifest> {
        self.models.set(self.models.get() + 1);
        self.model.as_ref().filter(|model| model.model_hash() == id)
    }

    fn graded_prefixes(&self) -> impl Iterator<Item = usize> {
        std::iter::repeat_n(32, 512)
    }

    fn forward(
        &self,
        _: &Manifest,
        position: u64,
        _: &EndpointRow,
        _: MemoryAllowance,
    ) -> Result<bool> {
        self.observed.borrow_mut().push(position);
        if self.wait.get() {
            Err(Failure::Pending)
        } else {
            Ok(true)
        }
    }
}

fn inputs<'a>(
    rules: &'a OrderParameters,
    context: Option<ActiveComparisonContext<'a>>,
    proof_units: u128,
) -> SampleInputs<'a> {
    SampleInputs {
        rules,
        context,
        archives: &ARCHIVES,
        memory: memory(),
        proof_units,
    }
}

#[test]
fn budget_boundaries_and_path_only_reports() {
    let rules = OrderParameters::default();
    let archive = Archive::new(schedule(1, 0, |_| true), vec![[1; 32], [2; 32]], false);
    let local = Local {
        history_ready: true,
        ..Local::default()
    };
    let bytes = comparison_sample_bound(&archive.schedule, archive.header.item_count).unwrap();
    let units = history_units(&archive.schedule, 134_217_728, 134_217_728).unwrap();
    println!("launch pair preflight: {bytes} bytes and {units} units");
    assert_eq!((bytes, units), (1_607_212, 300_647_710_720));
    assert_eq!(SAMPLE_RESPONSE_BYTES, 21_005_184);
    assert!(history_units(&archive.schedule, u128::MAX, 1).is_err());
    let budget = rules.value(6, "CheckBudget");
    for allowance in [units - 1, units, units + 1] {
        let mut choose = || Some(u64::MAX);
        let mut sampler = PartialSampler::select(
            archive.header,
            false,
            inputs(&rules, Some(archive.context()), budget - allowance),
            &local,
            &mut choose,
        )
        .unwrap();
        let report = sampler
            .run(memory(), &local, |query, n| archive.fetch(query, n))
            .unwrap();
        let expected = if allowance < units {
            Coverage::MembershipOnly
        } else {
            Coverage::Comparison
        };
        println!(
            "history allowance {allowance}: expected {expected:?}, observed {:?}",
            report.coverage
        );
        assert_eq!(report.coverage, expected);
        assert_eq!(report.statistics.is_some(), allowance >= units);
        assert_eq!(report.scores, Scores::Unchecked);
        assert!(report.context_checked);
    }
    let mut sampler = PartialSampler::select(
        archive.header,
        true,
        inputs(&rules, None, 0),
        &local,
        &mut || Some(u64::MAX),
    )
    .unwrap();
    let models = local.models.get();
    let histories = local.histories.get();
    let mut query = None;
    assert!(matches!(
        sampler.run(memory(), &local, |find, n| {
            if find.kind == 72 {
                query = Some(find);
                return Ok(None);
            }
            archive.fetch(find, n)
        }),
        Err(Failure::Pending)
    ));
    let report = sampler
        .run(memory(), &local, |find, n| {
            if find.kind == 72 {
                let prior = query.unwrap();
                assert!(find.request > prior.request);
                assert_eq!(
                    Find {
                        request: prior.request,
                        ..find
                    },
                    prior
                );
                assert_eq!(find.key, SINGLE_ROW_KEY);
            }
            archive.fetch(find, n)
        })
        .unwrap();
    assert_eq!(report.coverage, Coverage::MembershipOnly);
    assert!(!report.context_checked);
    assert_eq!(
        (report.statistics, report.scores),
        (None, Scores::Unchecked)
    );
    assert_eq!(report.validating_archives, ARCHIVES);
    assert_eq!(
        (local.models.get(), local.histories.get()),
        (models, histories)
    );
}

#[test]
fn byte_refusal_precedes_history_admission_and_parts_stay_independent() {
    let rules = OrderParameters::default();
    let local = Local {
        history_ready: true,
        ..Local::default()
    };
    let cases = [schedule(16, 7, |id| id == 3), schedule(1, 0, |_| true)];
    let mut sets = Vec::new();
    for schedule in &cases {
        let rows = schedule.rows();
        let header = SampleHeader {
            net: NET,
            block: BLOCK,
            item_root: [0; 32],
            part_root: [0; 32],
            item_count: rows,
            package_bytes: 16 * PART_BYTES as u64 + 1,
        };
        // Context is needed for preflight only. No proof results are fabricated.
        let archive = Archive::new(schedule.clone(), vec![[1; 32], [2; 32]], false);
        let mut word = || Some(u64::MAX);
        let before = local.admissions.get();
        let sampler = PartialSampler::select(
            header,
            false,
            inputs(&rules, Some(archive.context()), 0),
            &local,
            &mut word,
        )
        .unwrap();
        let bound = comparison_sample_bound(schedule, rows).unwrap();
        println!(
            "comparison bound {bound} bytes, checker admissions {}",
            local.admissions.get() - before
        );
        assert_eq!(
            sampler.route.coverage(),
            if bound > u128::from(COMPARISON_SAMPLE_BYTES) {
                Coverage::MembershipOnly
            } else {
                Coverage::Comparison
            }
        );
        assert_eq!(
            local.admissions.get() - before,
            u64::from(bound <= u128::from(COMPARISON_SAMPLE_BYTES))
        );
        assert_eq!(sampler.parts.len(), 16);
        assert!(
            sampler
                .parts
                .windows(2)
                .all(|pair| pair[0] < pair[1] && pair[1] < 17)
        );
        sets.push(sampler.parts);
    }
    assert_eq!(sets[0], sets[1]);

    let archive = Archive::new(schedule(1, 0, |_| true), vec![[1; 32], [2; 32]], false);
    let unavailable = Local::default();
    let sampler = PartialSampler::select(
        archive.header,
        false,
        inputs(&rules, Some(archive.context()), 0),
        &unavailable,
        &mut || Some(u64::MAX),
    )
    .unwrap();
    assert_eq!(unavailable.admissions.get(), 1);
    assert_eq!(sampler.route.coverage(), Coverage::MembershipOnly);

    let mut words = [0, 4].into_iter();
    assert_eq!(uniform_index(3, &mut || words.next()), Some(1));
    assert_eq!(uniform_index(u64::MAX, &mut || Some(u64::MAX)), Some(0));
    assert_eq!(
        distinct_indices(15, 15, &mut || panic!("all parts need no entropy"))
            .unwrap()
            .len(),
        15
    );
}

#[test]
fn later_pages_are_bound_and_retry_keeps_the_same_comparison() {
    let rules = OrderParameters::default();
    let archive = Archive::new(
        schedule(1, 0, |_| true),
        vec![[1; 32], [2; 32], [3; 32]],
        false,
    );
    let local = Local {
        history_ready: true,
        ..Local::default()
    };
    let mut sampler = PartialSampler::select(
        archive.header,
        false,
        inputs(&rules, Some(archive.context()), 0),
        &local,
        &mut || Some(1),
    )
    .unwrap();
    let rows = archive.schedule.rows();
    let bad_page = rows + 31;
    for fault in 0..5 {
        let result = sampler.run_with_word(
            memory(),
            &local,
            |find, n| {
                if find.kind == 72 && find.index == bad_page {
                    if fault == 0 {
                        return Ok(None);
                    }
                    let mut wire = match fault {
                        1 => archive.proof(find.index, 31, true),
                        2 => archive.proof(find.index, 30, false),
                        3 => archive.proof(find.index, 32, false),
                        _ => archive.proof(find.index, 31, false),
                    };
                    if fault == 4 {
                        wire[66] ^= 1;
                    }
                    return Ok(Some((inventory(72, &wire), wire)));
                }
                archive.fetch(find, n)
            },
            &mut || panic!("no forward entropy without local models"),
        );
        if fault == 0 {
            assert!(matches!(result, Err(Failure::Pending)));
        } else {
            assert!(matches!(result, Err(Failure::Encoding(_))));
        }
        assert_eq!((local.histories.get(), local.models.get()), (0, 0));
    }
    let mut starts = Vec::new();
    let report = sampler
        .run(memory(), &local, |find, n| {
            if find.kind == 72 {
                starts.push(find.index);
            }
            archive.fetch(find, n)
        })
        .unwrap();
    assert_eq!(starts, (rows..2 * rows).step_by(31).collect::<Vec<_>>());
    assert_eq!(starts.len(), 68);
    assert_eq!((starts[0], 2 * rows - starts[67]), (2104, 27));
    assert_eq!(local.histories.get(), 2 * (560 + 32));
    let stats = report.statistics.unwrap();
    assert!(stats.quality > 0);
    assert!(stats.guards_pass);
    assert_eq!(stats.endpoints[0], 0);
    assert_eq!(report.scores, Scores::Unchecked);
}

#[test]
fn zero_bond_checks_every_row_and_backed_retry_reuses_forward_positions() {
    let rules = OrderParameters::default();
    let model = Manifest::genesis(Profile::NacreTiny).unwrap();
    let archive = Archive::new(schedule(0, 0, |_| false), vec![model.model_hash(); 2], true);
    let local = Local {
        model: Some(model),
        history_ready: true,
        ..Local::default()
    };
    for zero in [true, false] {
        let mut sampler = PartialSampler::select(
            archive.header,
            zero,
            inputs(&rules, Some(archive.context()), 0),
            &local,
            &mut || Some(0),
        )
        .unwrap();
        local.observed.borrow_mut().clear();
        local.wait.set(!zero);
        let finished_pages = Cell::new(false);
        let report = sampler
            .run_with_word(
                memory(),
                &local,
                |find, n| {
                    assert!(local.observed.borrow().is_empty());
                    if find.index + 31 >= archive.schedule.rows() {
                        finished_pages.set(true);
                    }
                    archive.fetch(find, n)
                },
                &mut || {
                    assert!(!zero && finished_pages.get());
                    Some(u64::MAX)
                },
            )
            .unwrap();
        if zero {
            assert_eq!(report.scores, Scores::Complete(1544));
            assert_eq!(local.observed.borrow().len(), 2 * 1544);
        } else {
            assert_eq!(report.scores, Scores::Unchecked);
            let first = local.observed.borrow()[0];
            assert_eq!(*local.observed.borrow(), [first, first]);
            local.observed.borrow_mut().clear();
            local.wait.set(false);
            let retry = sampler
                .run_with_word(
                    memory(),
                    &local,
                    |find, n| archive.fetch(find, n),
                    &mut || panic!("retry must reuse forward positions"),
                )
                .unwrap();
            assert_eq!(retry.scores, Scores::Sampled(49));
            assert_eq!(local.observed.borrow().len(), 98);
            assert_eq!(&local.observed.borrow()[..2], &[first, first]);
        }
        println!(
            "zero bond {zero}: initial score coverage {:?}",
            report.scores
        );
    }
}

#[test]
fn failed_forward_draw_keeps_the_sample_pending_without_a_reroll() {
    let rules = OrderParameters::default();
    let model = Manifest::genesis(Profile::NacreTiny).unwrap();
    let archive = Archive::new(schedule(0, 0, |_| false), vec![model.model_hash(); 2], true);
    let local = Local {
        model: Some(model),
        history_ready: true,
        ..Local::default()
    };
    let mut sampler = PartialSampler::select(
        archive.header,
        false,
        inputs(&rules, Some(archive.context()), 0),
        &local,
        &mut || Some(0),
    )
    .unwrap();
    let draws = Cell::new(0);
    for _ in 0..2 {
        assert!(matches!(
            sampler.run_with_word(
                memory(),
                &local,
                |find, n| archive.fetch(find, n),
                &mut || {
                    draws.set(draws.get() + 1);
                    None
                },
            ),
            Err(Failure::Pending)
        ));
    }
    assert_eq!(draws.get(), 1);
    assert!(local.observed.borrow().is_empty());
}

#[test]
fn byte_quota_is_aggregate_and_failed_charge_has_no_effect() {
    assert_eq!(SAMPLE_RESPONSE_BYTES, 21_005_184);
    for delta in [-1, 0, 1] {
        let mut meter = SampleQuota::new(COMPARISON_SAMPLE_BYTES);
        for _ in 0..PART_SAMPLES {
            assert!(meter.charge(71, PART_SAMPLE_BYTES));
        }
        assert!(!meter.charge(71, 1));
        assert!(meter.charge(72, 1_607_212));
        let next = (COMPARISON_SAMPLE_BYTES - 1_607_212)
            .checked_add_signed(delta)
            .unwrap();
        let observed = meter.charge(72, next);
        println!(
            "aggregate bytes {}, allowed {observed}",
            SAMPLE_RESPONSE_BYTES.checked_add_signed(delta).unwrap()
        );
        assert_eq!(observed, delta <= 0);
        if delta > 0 {
            assert_eq!(meter.comparison(), 1_607_212);
            assert!(meter.charge(72, next - 1));
            assert_eq!(meter.total(), SAMPLE_RESPONSE_BYTES);
        }
    }
    for delta in [-1, 0, 1] {
        let mut meter = SampleQuota::new(SINGLE_ROW_BYTES);
        assert_eq!(
            meter.charge(71, PART_SAMPLE_BYTES.checked_add_signed(delta).unwrap()),
            delta <= 0
        );
        assert_eq!(
            meter.charge(72, SINGLE_ROW_BYTES.checked_add_signed(delta).unwrap()),
            delta <= 0
        );
    }
}

#[test]
fn unknown_memory_waits_and_rowless_checks_only_the_package() {
    let rules = OrderParameters::default();
    let archive = Archive::new(schedule(0, 0, |_| false), vec![[1; 32], [2; 32]], false);
    let header = SampleHeader {
        item_count: 0,
        item_root: h(HashContext::MerkleEmpty, &[]),
        ..archive.header
    };
    let local = Local::default();
    let mut unknown = inputs(&rules, None, 0);
    unknown.memory = MemoryAllowance::new(None);
    assert!(matches!(
        PartialSampler::select(header, true, unknown, &local, &mut || panic!(
            "capacity first"
        )),
        Err(Failure::CapacityPending(_))
    ));
    let mut sampler =
        PartialSampler::select(header, true, inputs(&rules, None, 0), &local, &mut || {
            panic!("rowless entropy")
        })
        .unwrap();
    let mut calls = 0;
    let report = sampler
        .run(memory(), &local, |find, n| {
            calls += 1;
            assert_eq!(find.kind, 71);
            archive.fetch(find, n)
        })
        .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(report.coverage, Coverage::PartsOnly);
    assert_eq!(
        (report.statistics, report.scores),
        (None, Scores::Unchecked)
    );
    assert_eq!(
        (
            report.response_bytes,
            report.comparison_bytes,
            report.parts_checked
        ),
        (61, 0, 1)
    );
    assert_eq!((local.histories.get(), local.models.get()), (0, 0));
}

#[test]
fn contextless_leaf_binds_requested_path_and_checks_rebound_row_framing() {
    const F: u64 = 1 << 32;
    const POSITION: u64 = 65_536;
    let prefix = [
        3u16.encode_to_vec(),
        DRAW.to_vec(),
        [1; 32].to_vec(),
        [2; 32].to_vec(),
    ]
    .concat();
    let first = 654;
    let find = Find {
        request: 1,
        kind: 72,
        anchor: BLOCK,
        key: SINGLE_ROW_KEY,
        index: first,
    };
    for (kind, score, token, valid) in [
        (24, F, 154_879u32, true),
        (25, F, 154_879, true),
        (25, F - 1, 45, false),
        (25, F + 1, 45, false),
        (25, F, 154_880, false),
        (26, F, 45, false),
    ] {
        let mut row = row(9, POSITION, kind, u32::MAX, score);
        let token_start = row.len() - 4;
        row[token_start..].copy_from_slice(&token.to_le_bytes());
        let target = h(HashContext::ExamResult, &[&prefix, row.as_slice()].concat());
        let count = 1544;
        let tree =
            Tree::build((0..count).map(|i| leaf(if i == first { &target } else { &[0; 32] })));
        let mut wire = vec![];
        2u16.encode(&mut wire);
        BLOCK.encode(&mut wire);
        DRAW.encode(&mut wire);
        [1u8; 32].encode(&mut wire);
        [2u8; 32].encode(&mut wire);
        8u64.encode(&mut wire);
        POSITION.encode(&mut wire);
        VarU64(1).encode(&mut wire);
        3u16.encode(&mut wire);
        BLOCK.encode(&mut wire);
        wire.extend_from_slice(&row);
        tree.path(first).encode(&mut wire);
        let inv = inventory(72, &wire);
        let header = SampleHeader {
            net: NET,
            block: BLOCK,
            item_count: count,
            item_root: tree.root(),
            package_bytes: 7,
            part_root: leaf(&EMPTY_BODY),
        };
        let observed = verify_active_page(&header, find, inv, &wire, None).is_ok();
        println!(
            "single leaf kind {kind}, score {score}, final token {token}: expected {valid}, observed {observed}"
        );
        assert_eq!(observed, valid);
        for wrong in [
            Find {
                index: first - 1,
                ..find
            },
            Find {
                key: [0; 32],
                ..find
            },
            Find {
                key: [2; 32],
                ..find
            },
        ] {
            assert!(verify_active_page(&header, wrong, inv, &wire, None).is_err());
        }
    }
}
