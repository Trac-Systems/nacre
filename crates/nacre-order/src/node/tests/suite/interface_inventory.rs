//! Tests for exam/plan and the ordered operator fields on isolated tiny
//! active rules. The resolver uses test pins, the trial terms are frozen
//! at start, the draw releases an empty View, and the node supplies prices.
//! The tests recompute Plan bytes, band prefix sums, weights and the flat
//! leaf index independently.

use std::{
    path::Path,
    sync::{Arc, OnceLock},
};

use nacre_codec::{Decode, Encode, Hash, HashContext, List, Network, VarU64, exam::QUOTAS, h};
use nacre_exam::{Catalog, CatalogPins, CatalogSource, ExamHistory, Fixture, ObjectKey, TrialView};
use nacre_model::Profile;
use nacre_rules::{
    Formats, Genesis, GenesisBundle, GenesisDocuments, ParameterTable, PoolCommitments, RuleSet,
    capacity::Exponents,
    outcome::{Family, FamilyClass, PairedBand, Plan, Registry, Schedule, VarianceTerm},
    trials::{TrainingContext, TrialDraw, TrialHeights},
};
use nacre_scorer::F;
use nacre_store::Manifest;

use super::*;
use crate::{
    BlockVersion, ComparisonShape, DelayProof, DrawInput, OrderParameters,
    node::{
        At,
        policy1::{
            price::{PriceTerms, ScheduledPrice},
            trial::{Anchor, Burial, FrozenTrial, Released},
        },
    },
    outcome_settlement::{
        self, Claim, ComparisonBinding, CreditedPrefix, PairedStatistics, ScoreRow, Statistic,
    },
    parameters::profile::HistoricalDefinitions,
};

const POOL: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/pool.nbe");
const SUITES: &[u8] = include_bytes!("../../../../../nacre-rules/tests/fixtures/suites.nbe");
const NT1: u32 = u32::from_le_bytes(*b"NT1\0");
const NET: (u32, u32) = (NT1, 0);

fn block(height: u64) -> Hash {
    let mut id = [0xb0; 32];
    id[..8].copy_from_slice(&height.to_le_bytes());
    id
}

fn roster(enabled: impl Fn(u64) -> bool) -> Registry {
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

/// Tiny active rules for one roster, resolved with test pins and no approval.
struct Active {
    order: OrderParameters,
    table: ParameterTable,
    rules: Hash,
}

fn active_rules(registry: &Registry) -> Active {
    static BASE: OnceLock<(RuleSet, Formats)> = OnceLock::new();
    let (prepared, formats) = BASE.get_or_init(|| {
        let documents = GenesisDocuments::pinned().unwrap();
        let bundle = GenesisBundle::build(
            Network::from_id(NT1).unwrap(),
            1_800_000_000_000,
            Profile::NacreTiny,
            &documents,
            &ParameterTable::private_tiny(),
            PoolCommitments::from_raw(POOL, SUITES).unwrap(),
        )
        .unwrap();
        (bundle.rules, documents.formats().clone())
    });
    let table = ParameterTable::active()
        .with_values(&[
            (6, "InitialWork", 8),
            (6, "WorkMin", 1),
            (6, "Segments", 4),
            (6, "Steps", 32),
            (6, "StampBits", 8),
            (6, "FreeBits", 1),
        ])
        .unwrap();
    let mut raw = POOL.to_vec();
    raw[..5].copy_from_slice(&[3, 0, 0, 1, 0]);
    raw.extend(registry.encode_extension().unwrap());
    let pool = PoolCommitments::from_policy1_raw(&raw, SUITES, registry).unwrap();
    let mut next = prepared.clone();
    next.predecessor = prepared.hash();
    next.parameters = table.hash();
    next.pool = pool.pool();
    let order = OrderParameters::from_verified_rules(HistoricalDefinitions {
        installed: next.hash(),
        rules: &next,
        formats,
        prepared_pin: formats.hash(),
        table: &table,
        pool,
    })
    .unwrap();
    Active {
        order,
        table,
        rules: next.hash(),
    }
}

fn objects() -> &'static nacre_replay::TraceFile {
    static DATA: OnceLock<nacre_replay::TraceFile> = OnceLock::new();
    DATA.get_or_init(|| {
        nacre_replay::fixture_genesis_objects(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .unwrap()
    })
}

struct Objects;
impl CatalogSource for Objects {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(objects().get(key.kind.name(), &key.id).map(|record| {
            assert!(record.wire().len() <= max);
            record.wire().to_vec()
        }))
    }
}

fn exams() -> ExamHistory<Fixture> {
    let genesis =
        Genesis::decode_exact(objects().get("Genesis", &objects().tip()).unwrap().wire()).unwrap();
    let catalog = Catalog::stage_fixture(
        CatalogPins {
            pool: genesis.pool,
            suites: genesis.guards,
            tokenizer: genesis.tokenizer,
        },
        genesis.network,
        genesis.zero_model,
        &mut Objects,
    )
    .unwrap();
    ExamHistory::new(catalog)
}

/// Frozen trial start on anchor `height` with no reset or transition.
fn open(
    active: &Active,
    registry: &Registry,
    plan: &Plan,
    pool: Hash,
    height: u64,
) -> Arc<FrozenTrial> {
    FrozenTrial::open(
        &Anchor {
            net: NET,
            id: block(height),
            height,
            last_reset: 0,
            last_transition: 0,
            rules: active.rules,
            order: &active.order,
            table: &active.table,
            pool,
            registry,
            plan,
            capacity: Exponents::default(),
        },
        false,
    )
    .unwrap()
    .unwrap()
}

/// Release the start's empty View with a valid delay and a hand-framed
/// Draw 2: version 2, seed and View, the Plan, the counted 1,544 rows.
fn release<D>(
    frozen: &Arc<FrozenTrial>,
    order: &OrderParameters,
    view: &TrialView<D>,
) -> Released<D> {
    let heights = frozen.heights();
    let s = heights.draw_input;
    let input = DrawInput {
        network: NT1,
        fork: 0,
        s,
        block_id: block(s),
    };
    let (proof, seed) = DelayProof::generate(&input, order).unwrap();
    let seed = seed.hash();
    let stored = view.draw(seed).unwrap().encode_to_vec();
    let plan = frozen.plan().encode_to_vec();
    let wire = [&[2, 0], &stored[2..66], &plan[..], &stored[66..]].concat();
    assert_eq!(wire.len(), frozen.draw_bytes());
    let claim = TrialDraw {
        context: frozen.context(),
        input_height: s,
        input_block: block(s),
        seed,
        view: view.view().hash(),
        draw: h(HashContext::ExamItems, &wire),
    };
    frozen
        .release(
            Burial {
                checked: heights.buried,
                block_at_s: Some(block(s)),
            },
            view,
            &proof,
            claim,
        )
        .unwrap()
}

fn source(height: u64, verified: u64, start: u64, transition: Option<u64>) -> Source {
    Source {
        at: At {
            network: NT1,
            fork: 0,
            height,
            block_id: block(height),
        },
        verified,
        anchor: start.checked_sub(1).map(block),
        transition,
    }
}

fn plan_bytes(scale: u32, levels: &[u8]) -> Vec<u8> {
    let mut raw = vec![2, 0];
    raw.extend(scale.to_le_bytes());
    VarU64(levels.len() as u64).encode(&mut raw);
    raw.extend(levels);
    raw
}

type NoDraw = Fixture;

fn prepared<'a>(released: Option<Hash>) -> Option<Terms<'a, NoDraw>> {
    Some(Terms::Prepared {
        context: TrainingContext {
            net: NET,
            anchor: block(743),
            start: 744,
            trial: 3,
        },
        heights: TrialHeights {
            start: 744,
            close: 745,
            draw_input: 748,
            buried: 750,
            first_use: 751,
            landing: 761,
        },
        rules: [0x11; 32],
        pool: [0x22; 32],
        released,
    })
}

#[test]
fn policy_zero_plan_is_disabled_null_with_1544_rows() {
    let draw = [0x33; 32];
    let plan = exam_plan(&source(744, 744, 744, None), 744, prepared(None)).unwrap();
    assert_eq!(
        plan,
        ExamPlan {
            at: source(744, 744, 744, None).at,
            deadline: Deadline {
                anchor: block(743),
                start: 744,
                trial: 3,
                seal: 745,
                draw_height: 748,
                first: 751,
                last: 761,
            },
            rules: [0x11; 32],
            pool: [0x22; 32],
            enabled: false,
            plan: None,
            rows: 1544,
            draw: None,
            cancelled: false,
        }
    );
    // Before burial the released ID stays hidden, at s+K on checked
    // history it appears, and an unchecked burial still hides it.
    for (height, verified, expected) in [
        (749, 749, None),
        (750, 749, None),
        (750, 750, Some(draw)),
        (761, 761, Some(draw)),
    ] {
        let read = exam_plan(
            &source(height, verified, 744, None),
            744,
            prepared(Some(draw)),
        )
        .unwrap();
        assert_eq!(read.draw, expected, "{height}/{verified}");
        assert_eq!((read.enabled, read.plan, read.rows), (false, None, 1544));
    }
    // A transition in a+1..=b cancels: shown, and no draw is released.
    for (transition, cancelled) in [(745, true), (761, true), (762, false)] {
        let read = exam_plan(
            &source(770, 770, 744, Some(transition)),
            744,
            prepared(Some(draw)),
        )
        .unwrap();
        assert_eq!(read.cancelled, cancelled, "{transition}");
        assert_eq!(read.draw, (!cancelled).then_some(draw), "{transition}");
    }
    // A transition block opens no start at all.
    assert_eq!(
        exam_plan(&source(770, 770, 744, Some(744)), 744, prepared(None)),
        Err(PlanError::NotFound)
    );
}

#[test]
fn active_plan_keeps_levels_at_zero_scale_and_reports_r() {
    let registry = roster(|id| id != 7);
    let active = active_rules(&registry);
    let mut levels = vec![0; 32];
    levels[3] = 3;
    levels[7] = 5; // disabled entries keep their level
    let zero = Plan::new(&registry, 0, levels.clone()).unwrap();
    let frozen = open(&active, &registry, &zero, [0x70; 32], 19);
    let read = exam_plan::<NoDraw>(
        &source(20, 20, 20, None),
        20,
        Some(Terms::Active {
            frozen: &frozen,
            released: None,
        }),
    )
    .unwrap();
    assert!(read.enabled && !read.cancelled);
    assert_eq!(read.plan.as_deref(), Some(&plan_bytes(0, &levels)[..]));
    assert_eq!(read.plan.as_ref().unwrap().len(), 39);
    assert_eq!((read.rows, read.draw), (1544, None));
    assert_eq!((read.rules, read.pool), (active.rules, [0x70; 32]));
    assert_eq!(
        read.deadline,
        Deadline::new(frozen.context(), frozen.heights())
    );

    // R = 1544 + Σ N[k] over enabled families; a raised level splits N[k].
    for (enabled, family_level, rows) in [
        (&(|_| true) as &dyn Fn(u64) -> bool, 0, 1544 + 31 * 32 + 128),
        (&|_| true, 2, 1544 + 31 * 32 + 128),
        (&|id| id != 7, 0, 1544 + 30 * 32 + 128),
        (&|id| id == 3, 0, 1544 + 128),
    ] {
        let registry = roster(enabled);
        let active = active_rules(&registry);
        let mut levels = vec![0; 32];
        levels[0] = family_level;
        let plan = Plan::new(&registry, 2, levels.clone()).unwrap();
        let frozen = open(&active, &registry, &plan, [0x70; 32], 19);
        let read = exam_plan::<NoDraw>(
            &source(20, 20, 20, None),
            20,
            Some(Terms::Active {
                frozen: &frozen,
                released: None,
            }),
        )
        .unwrap();
        assert_eq!(read.rows, rows);
        assert_eq!(read.plan.unwrap(), plan_bytes(2, &levels));
    }
}

#[test]
fn draw_only_after_release_and_never_for_a_cancelled_start() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let exams = exams();
    let pool = exams.active().pins().pool;
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let frozen = open(&active, &registry, &plan, pool, 19);
    let other = open(&active, &registry, &plan, pool, 20);
    let mut history = exams.clone();
    let view = frozen
        .rebuild_view(&mut history, &[], |_| unreachable!())
        .unwrap();
    let released = release(&frozen, &active.order, view);
    let heights = frozen.heights();
    let read = |at: Source, released| {
        exam_plan(
            &at,
            20,
            Some(Terms::Active {
                frozen: &frozen,
                released,
            }),
        )
    };
    // Pre-release: no Released value, or a source before s+K.
    let b = heights.landing;
    assert_eq!(read(source(b, b, 20, None), None).unwrap().draw, None);
    for (height, verified, draw) in [
        (heights.buried - 1, heights.buried - 1, None),
        (heights.buried, heights.buried - 1, None),
        (heights.buried, heights.buried, Some(released.id())),
        (b, b, Some(released.id())),
    ] {
        let plan = read(source(height, verified, 20, None), Some(&released)).unwrap();
        assert_eq!(plan.draw, draw, "{height}/{verified}");
        assert_eq!(plan.rows, 1544 + 31 * 16 + 64);
    }
    // Cancelled by a scheduled transition at a+1..=b, even once released.
    for transition in [21, heights.draw_input, b] {
        let plan = read(source(b, b, 20, Some(transition)), Some(&released)).unwrap();
        assert!(plan.cancelled, "{transition}");
        assert_eq!(plan.draw, None, "{transition}");
    }
    let after = read(source(b + 1, b + 1, 20, Some(b + 1)), Some(&released)).unwrap();
    assert_eq!((after.cancelled, after.draw), (false, Some(released.id())));
    // A release of another start never stands in for this one.
    let mut later = exams.clone();
    let other_view = other
        .rebuild_view(&mut later, &[], |_| unreachable!())
        .unwrap();
    let other_released = release(&other, &active.order, other_view);
    assert_ne!(other_released.id(), released.id());
    assert_eq!(
        read(source(b, b, 20, None), Some(&other_released)),
        Err(PlanError::WrongBranch)
    );
}

#[test]
fn errors_not_found_unverified_missing_and_wrong_branch() {
    let registry = roster(|_| true);
    let active = active_rules(&registry);
    let plan = Plan::new(&registry, 0, vec![0; 32]).unwrap();
    let frozen = open(&active, &registry, &plan, [0x70; 32], 19);
    let terms = || {
        Some(Terms::<NoDraw>::Active {
            frozen: &frozen,
            released: None,
        })
    };
    let at = |height, verified| source(height, verified, 20, None);
    assert_eq!(exam_plan(&at(20, 20), 0, terms()), Err(PlanError::NotFound));
    // A = start − 1 must exist on the source: 19 is the last, 20 not yet.
    assert_eq!(
        exam_plan(&at(18, 18), 20, terms()),
        Err(PlanError::NotFound)
    );
    assert!(exam_plan(&at(19, 19), 20, terms()).is_ok());
    assert_eq!(
        exam_plan(&source(19, 19, 21, None), 21, terms()),
        Err(PlanError::NotFound)
    );
    // Frozen on unchecked history.
    assert_eq!(
        exam_plan(&at(25, 18), 20, terms()),
        Err(PlanError::Unverified)
    );
    assert!(exam_plan(&at(25, 19), 20, terms()).is_ok());
    // Required inputs absent.
    assert_eq!(
        exam_plan::<NoDraw>(&at(25, 25), 20, None),
        Err(PlanError::MissingData)
    );
    let no_anchor = Source {
        anchor: None,
        ..at(25, 25)
    };
    assert_eq!(
        exam_plan(&no_anchor, 20, terms()),
        Err(PlanError::MissingData)
    );
    // Stale branch: another domain, another anchor block, another start.
    let other_net = Source {
        at: At {
            network: NT1 + 1,
            ..at(25, 25).at
        },
        ..at(25, 25)
    };
    assert_eq!(
        exam_plan(&other_net, 20, terms()),
        Err(PlanError::WrongBranch)
    );
    let other_fork = Source {
        at: At {
            fork: 1,
            ..at(25, 25).at
        },
        ..at(25, 25)
    };
    assert_eq!(
        exam_plan(&other_fork, 20, terms()),
        Err(PlanError::WrongBranch)
    );
    let mut reorged = block(19);
    reorged[31] ^= 1;
    let reorg = Source {
        anchor: Some(reorged),
        ..at(25, 25)
    };
    assert_eq!(exam_plan(&reorg, 20, terms()), Err(PlanError::WrongBranch));
    assert_eq!(
        exam_plan(&source(25, 25, 21, None), 21, terms()),
        Err(PlanError::WrongBranch)
    );
    // Precedence: absent before unchecked before missing before stale.
    assert_eq!(
        exam_plan::<NoDraw>(&at(18, 10), 20, None),
        Err(PlanError::NotFound)
    );
    assert_eq!(
        exam_plan::<NoDraw>(&at(25, 10), 20, None),
        Err(PlanError::Unverified)
    );
}

#[test]
fn item_proof_index_above_u32_on_the_largest_roster() {
    // 87354 families fit the Pool cap with the 304-byte base. One retrieval
    // and 87353 short families at r = 8192 give R = 11450058248 > 2^32.
    let families: Vec<_> = (0..87354)
        .map(|id| Family {
            id,
            generator: 1,
            class: if id == 3 {
                FamilyClass::Retrieval
            } else {
                FamilyClass::Short
            },
            enabled: true,
        })
        .collect();
    let registry = Registry::new(families.clone()).unwrap();
    let one_more = Family {
        id: 87354,
        generator: 1,
        class: FamilyClass::Short,
        enabled: true,
    };
    assert!(Registry::new([families, vec![one_more]].concat()).is_err());
    let plan = Plan::new(&registry, 8192, vec![0; 87354]).unwrap();
    assert_eq!(Plan::wire_bytes(&registry), 87363);
    assert_eq!(
        nacre_codec::exam::DRAW_BYTES + Plan::wire_bytes(&registry),
        200143
    );
    let schedule = plan.schedule(&registry).unwrap();
    let r = schedule.rows();
    assert_eq!(r, 1544 + 64 * 8192 + 87353 * 16 * 8192);
    assert_eq!(r, 11_450_058_248);
    let high = 1u64 << 32;

    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap();
    assert_eq!(shape.item_count(), 2 * r);
    for (comparison, position, index) in [
        (1, 0, 0),
        (1, high - 1, high - 1),
        (1, high, high),
        (1, r - 1, r - 1),
        (2, 0, r),
        (2, high, r + high),
        (2, r - 1, 2 * r - 1),
    ] {
        assert_eq!(shape.index(comparison, position).unwrap(), index);
        assert_eq!(shape.locate(index).unwrap(), (comparison, position));
    }
    for (comparison, position) in [(1, r), (2, r), (3, 0), (0, 0), (1, u64::MAX)] {
        assert!(
            shape.index(comparison, position).is_err(),
            "{comparison}/{position}"
        );
    }
    assert!(shape.locate(2 * r).is_err());
    // R × pairs at floor(u64::MAX / R) fits, one pair more does not.
    let most = u64::MAX / r;
    let widest = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), most).unwrap();
    assert_eq!(widest.index(most, r - 1).unwrap(), most * r - 1);
    assert!(ComparisonShape::regular(BlockVersion::Active, Some(&schedule), most + 1).is_err());

    // Policy 0 positions are also u64 on the interface, range-checked at R.
    let prepared = ComparisonShape::regular(BlockVersion::Prepared, None, 1).unwrap();
    assert_eq!(prepared.index(1, 1543).unwrap(), 1543);
    assert!(prepared.index(1, 1544).is_err());
    assert!(prepared.index(1, high).is_err());
}

fn names(rows: &[Metric]) -> Vec<&str> {
    rows.iter().map(|row| row.name.as_str()).collect()
}

fn find(rows: &[Metric], name: &str) -> i128 {
    rows.iter()
        .find(|row| row.name == name)
        .unwrap_or_else(|| panic!("{name}"))
        .value
}

#[test]
fn plan_fields_list_every_family_in_registry_order() {
    let registry = roster(|id| id != 7);
    let active = active_rules(&registry);
    let mut levels = vec![0; 32];
    levels[0] = 2;
    levels[3] = 1;
    levels[7] = 5;
    let plan = Plan::new(&registry, 2, levels).unwrap();
    let frozen = open(&active, &registry, &plan, [0x70; 32], 19);
    let rows = plan_fields(&frozen);

    // Header, then 32 families, each with its scheduled bands only.
    let bands = frozen.schedule().bands().len();
    assert_eq!(bands, 31 + 2);
    assert_eq!(rows.len(), 7 + 32 * FAMILY_FIELDS.len() + bands * 5);
    let header: Vec<_> = rows[..7]
        .iter()
        .map(|row| (row.name.as_str(), row.value, row.unit))
        .collect();
    assert_eq!(
        header,
        [
            ("plan/anchor", 19, "height"),
            ("plan/start", 20, "height"),
            ("plan/scale", 2, "scale"),
            ("plan/rows", 1544 + 30 * 32 + 128, "rows"),
            ("plan/families", 32, "families"),
            ("plan/enabled", 31, "families"),
            ("plan/next_update", 168, "height"),
        ]
    );
    let mut expected = Vec::new();
    let mut first = 1544;
    for id in 0..32u64 {
        for (name, _) in FAMILY_FIELDS {
            expected.push(format!("family/{id}/{name}"));
        }
        if id == 7 {
            continue;
        }
        let (jobs, high) = match id {
            3 => (128, 1),
            0 => (32, 2),
            _ => (32, 0),
        };
        let quota = if high == 0 { jobs } else { jobs / 2 };
        for e in std::iter::once(0).chain((high > 0).then_some(high)) {
            for (name, _) in BAND_FIELDS {
                expected.push(format!("family/{id}/e{e}/{name}"));
            }
            assert_eq!(find(&rows, &format!("family/{id}/e{e}/first")), first);
            assert_eq!(find(&rows, &format!("family/{id}/e{e}/quota")), quota);
            first += quota;
        }
    }
    assert_eq!(names(&rows[7..]), expected);
    assert_eq!(i128::from(frozen.schedule().rows()), first);

    // Exact weights 1/(16M), disabled 0/1 with its retained level.
    assert_eq!(find(&rows, "family/0/weight_numerator"), 1);
    assert_eq!(find(&rows, "family/0/weight_denominator"), 16 * 31);
    for (name, value) in [
        ("enabled", 0),
        ("generator", 1),
        ("class", 0),
        ("weight_numerator", 0),
        ("weight_denominator", 1),
        ("level", 5),
        ("factor", 32),
        ("rows", 0),
        ("quota", 0),
        ("input_ids", 16384),
        ("generation_ids", 4096),
    ] {
        assert_eq!(find(&rows, &format!("family/7/{name}")), value, "{name}");
    }
    // Factors and caps: short 512f input, retrieval 8192f, 128f generation.
    for (band, factor, input, generation) in [
        ("family/0/e0", 1, 512, 128),
        ("family/0/e2", 4, 2048, 512),
        ("family/3/e0", 1, 8192, 128),
        ("family/3/e1", 2, 16384, 256),
    ] {
        assert_eq!(find(&rows, &format!("{band}/factor")), factor);
        assert_eq!(find(&rows, &format!("{band}/input_ids")), input);
        assert_eq!(find(&rows, &format!("{band}/generation_ids")), generation);
    }
    assert_eq!(find(&rows, "family/3/class"), 1);
    assert_eq!(find(&rows, "family/0/rows"), 32);
    assert_eq!(find(&rows, "family/3/rows"), 128);
    assert!(
        rows.iter()
            .all(|row| row.name.len() <= 128 && row.unit.len() <= 128)
    );
    // The same immutable terms answer before registration and before opening.
    assert_eq!(plan_fields(&frozen), rows);

    // Zero scale: every family row, no band rows, R = 1544.
    let zero = Plan::new(&registry, 0, vec![1; 32]).unwrap();
    let frozen = open(&active, &registry, &zero, [0x70; 32], 19);
    let rows = plan_fields(&frozen);
    assert_eq!(rows.len(), 7 + 32 * FAMILY_FIELDS.len());
    assert_eq!(find(&rows, "plan/rows"), 1544);
    assert_eq!(find(&rows, "family/5/level"), 1);
    assert_eq!(find(&rows, "family/5/rows"), 0);
    // The Plan clock: X = t + 24 for positive multiples t of 144.
    for (height, next) in [(0, 168), (167, 168), (168, 312), (743, 744), (744, 888)] {
        assert_eq!(next_update(height), Some(next), "{height}");
    }
    assert_eq!(next_update(u64::MAX), None);
}

fn checked_comparison(
    schedule: &Schedule,
    rules: &OrderParameters,
    counts: impl Iterator<Item = PairedBand>,
    stored_veto: bool,
) -> (PairedStatistics, Vec<BandStatistics>) {
    let stored = QUOTAS.into_iter().enumerate().flat_map(|(kind, quota)| {
        let checks = match kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        };
        (0..quota).map(move |row| {
            let before = u64::from(stored_veto && kind == 17 && row == 0) * F;
            Ok([before, 0].map(|value| ScoreRow {
                value,
                checks: List::new(vec![0; checks]).unwrap(),
            }))
        })
    });
    let generated = schedule
        .bands()
        .iter()
        .zip(counts)
        .flat_map(|(band, count)| {
            let mismatches = count.wins + count.losses;
            (0..band.quota()).map(move |row| {
                let before = count.wins <= row && row < mismatches + count.both_pass;
                let after =
                    row < count.wins || (mismatches..mismatches + count.both_pass).contains(&row);
                Ok([before, after].map(|passed| ScoreRow {
                    value: u64::from(passed) * F,
                    checks: List::new(vec![]).unwrap(),
                }))
            })
        });
    let mut bands = Vec::new();
    let checked = outcome_settlement::paired_statistics(
        ComparisonBinding {
            draw: [1; 32],
            before: [2; 32],
            after: [3; 32],
        },
        schedule,
        rules,
        stored.chain(generated),
        |stat| {
            if let Statistic::GeneratedBand(band) = stat {
                bands.push(band);
            }
        },
    )
    .unwrap();
    (checked, bands)
}

#[test]
fn outcome_fields_show_the_checked_stored_guard_veto() {
    let registry = roster(|id| id == 0);
    let active = active_rules(&registry);
    let schedule = Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    for veto in [false, true] {
        let (checked, bands) = checked_comparison(
            &schedule,
            &active.order,
            [PairedBand::default()].into_iter(),
            veto,
        );
        assert_eq!(
            (checked.quality, checked.se, checked.guards_pass),
            (0, 0, !veto)
        );
        let size = 1 + checked.threshold * active.order.value(4, "CellsPerTick");
        let credit = u64::try_from(checked.threshold).unwrap();
        let binding = checked.binding;
        let mut prefix = CreditedPrefix::new(binding.draw, binding.before, size, size);
        let claim = Claim {
            after: binding.after,
            quality: checked.quality,
            credit,
            gain: credit,
        };
        assert_eq!(
            prefix.admit(checked, claim, 1, &active.order),
            if veto {
                Err(nacre_codec::Error::InvalidValue("quality"))
            } else {
                Ok(())
            }
        );
        let rows = outcome_fields(&checked, &bands, None).unwrap();
        assert_eq!(find(&rows, "outcome/0/e0/veto"), 0);
        assert_eq!(find(&rows, "outcome/guards_pass"), i128::from(!veto));
    }
}

#[test]
fn workload_and_outcome_fields_follow_the_band_order() {
    let registry = roster(|id| id != 7);
    let active = active_rules(&registry);
    let mut levels = vec![0; 32];
    levels[0] = 2;
    let plan = Plan::new(&registry, 2, levels).unwrap();
    let frozen = open(&active, &registry, &plan, [0x70; 32], 19);
    let manifest = Manifest::genesis(Profile::NacreTiny).unwrap();
    let price = ScheduledPrice::new(
        PriceTerms::from_table(&active.table).unwrap(),
        &manifest,
        frozen.schedule(),
        Exponents::default(),
    )
    .unwrap();
    let rows = workload_fields(&frozen, &price, Exponents::default(), 0, 0).unwrap();
    let limits = price.limits(Exponents::default(), 0, 0).unwrap();
    let head: Vec<_> = rows[..8]
        .iter()
        .map(|row| (row.name.as_str(), row.value, row.unit))
        .collect();
    let wide = |value: u128| i128::try_from(value).unwrap();
    assert_eq!(
        head,
        [
            ("workload/small", wide(price.small()), "work"),
            ("workload/worst", wide(price.worst()), "work"),
            (
                "workload/comparison_bytes",
                wide(price.comparison_bytes()),
                "bytes"
            ),
            ("workload/live_budget", wide(limits.live), "work"),
            ("workload/landing_budget", wide(limits.landing), "work"),
            ("workload/slots", limits.slots.into(), "slots"),
            ("workload/sample", wide(price.sample().unwrap()), "work"),
            (
                "workload/sample_positions",
                price.sample_positions().unwrap().into(),
                "positions"
            ),
        ]
    );
    let band_names: Vec<_> = frozen
        .schedule()
        .bands()
        .iter()
        .flat_map(|band| {
            ["production", "check"]
                .map(|name| format!("workload/{}/e{}/{name}", band.family().id, band.level()))
        })
        .collect();
    assert_eq!(names(&rows[8..]), band_names);
    let raised = frozen.schedule().bands()[1];
    assert_eq!((raised.family().id, raised.level()), (0, 2));
    let (production, check) = price.single_job(raised).unwrap();
    assert_eq!(find(&rows, "workload/0/e2/production"), wide(production));
    assert_eq!(find(&rows, "workload/0/e2/check"), wide(check));
    assert!(production > find(&rows, "workload/0/e0/production") as u128);

    // work/results: totals, then every band in schedule order, then the
    // settled decision. Band 0/e2 vetoes: 8 losses, 0 wins of 16.
    let schedule = frozen.schedule();
    let counts = schedule
        .bands()
        .iter()
        .enumerate()
        .map(|(i, band)| match i {
            1 => PairedBand {
                wins: 0,
                losses: 8,
                both_pass: 4,
            },
            _ => PairedBand {
                wins: band.quota() / 2,
                losses: 0,
                both_pass: band.quota() / 4,
            },
        });
    let (statistics, observed) = checked_comparison(schedule, &active.order, counts, false);
    assert!(!statistics.guards_pass);
    let settled = Settled {
        credit: 12,
        gain: 4312,
        demand: 4300,
        payment: 625_100_000,
    };
    let rows = outcome_fields(&statistics, &observed, Some(settled)).unwrap();
    let head: Vec<_> = rows[..6]
        .iter()
        .map(|row| (row.name.as_str(), row.value))
        .collect();
    assert_eq!(
        head,
        [
            ("outcome/before", statistics.endpoints[0].into()),
            ("outcome/after", statistics.endpoints[1].into()),
            ("outcome/gain", statistics.quality.into()),
            ("outcome/standard_error", statistics.se.into()),
            ("outcome/variance", wide(statistics.variance)),
            ("outcome/guards_pass", 0),
        ]
    );
    assert_eq!(rows.len(), 6 + observed.len() * 6 + 4);
    let mut expected = Vec::new();
    for band in schedule.bands() {
        for (name, _) in BAND_OUTCOME_FIELDS {
            expected.push(format!(
                "outcome/{}/e{}/{name}",
                band.family().id,
                band.level()
            ));
        }
    }
    expected.extend(SETTLED_FIELDS.map(|(name, _)| name.to_owned()));
    assert_eq!(names(&rows[6..]), expected);
    for (name, value) in [
        ("wins", 0),
        ("losses", 8),
        ("both_pass", 4),
        ("both_fail", 4),
        ("veto", 1),
    ] {
        assert_eq!(
            find(&rows, &format!("outcome/0/e2/{name}")),
            value,
            "{name}"
        );
    }
    let VarianceTerm { ceiling, .. } = observed[1].variance;
    assert_eq!(find(&rows, "outcome/0/e2/variance"), wide(ceiling));
    assert_eq!(find(&rows, "outcome/0/e0/veto"), 0);
    assert_eq!(
        rows[rows.len() - 4..]
            .iter()
            .map(|row| (row.value, row.unit))
            .collect::<Vec<_>>(),
        [
            (12, "ticks"),
            (4312, "ticks"),
            (4300, "ticks"),
            (625_100_000, "base")
        ]
    );
    // Before settlement the decision rows are absent, not zero.
    assert_eq!(
        outcome_fields(&statistics, &observed, None).unwrap().len(),
        6 + observed.len() * 6
    );
}

/// H("api-object", name TAB value TAB unit LF ...) over the ordered rows.
fn digest(rows: &[Metric]) -> String {
    let text: String = rows
        .iter()
        .map(|row| format!("{}\t{}\t{}\n", row.name, row.value, row.unit))
        .collect();
    h(HashContext::ApiObject, text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[test]
fn operator_rows_match_the_python_reference() {
    // reference/py/tests/test_interfaces.py builds the same rows from the
    // Python outcome reference: this plan view, then the work/results rows
    // of a second Plan with one vetoing band, settled.
    let registry = roster(|id| id != 7);
    let active = active_rules(&registry);
    let mut levels = vec![0; 32];
    levels[0] = 2;
    levels[3] = 1;
    levels[7] = 5;
    let plan = Plan::new(&registry, 2, levels).unwrap();
    let mut rows = plan_fields(&open(&active, &registry, &plan, [0x70; 32], 19));

    let mut levels = vec![0; 32];
    levels[0] = 2;
    let plan = Plan::new(&registry, 2, levels).unwrap();
    let frozen = open(&active, &registry, &plan, [0x70; 32], 19);
    let schedule = frozen.schedule();
    let counts = schedule.bands().iter().enumerate().map(|(i, band)| {
        if i == 1 {
            PairedBand {
                wins: 0,
                losses: 8,
                both_pass: 4,
            }
        } else {
            PairedBand {
                wins: band.quota() / 2,
                losses: 0,
                both_pass: band.quota() / 4,
            }
        }
    });
    let (statistics, observed) = checked_comparison(schedule, &active.order, counts, false);
    rows.extend(
        outcome_fields(
            &statistics,
            &observed,
            Some(Settled {
                credit: 12,
                gain: 4312,
                demand: 4300,
                payment: 625_100_000,
            }),
        )
        .unwrap(),
    );
    assert_eq!(
        digest(&rows),
        "0398bbed5e756df48dc1a4bc00cd6847761b37f1e5771fbe9d017f4b771b0f29"
    );
}
