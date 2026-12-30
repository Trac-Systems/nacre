//! Policy-1 tests at the rules and generated-history interfaces.

use std::io::{self, BufRead, Read, Write};

use nacre_codec::{Decode, Encode, Hash, VarU64};
use nacre_model::Config;
use nacre_rules::{
    ParameterTable, PoolCommitments,
    capacity::POSITION_COST,
    outcome::{
        CheckedHeight, Difficulty, DifficultyError, Family, FamilyClass, FamilyNotImplemented,
        GenerationKey, Observation, OutcomeDraw, PairedBand, Plan, Price, Registry, Schedule,
        score_outcomes,
    },
    trials::TrialParameters,
};
use nacre_text::{
    ASSISTANT, END_OF_TEXT, OBSERVATION, RESPONSE_CLOSE, RESPONSE_OPEN, THINK_CLOSE, THINK_OPEN,
    VALUE_CLOSE, VALUE_OPEN, VOCAB_SIZE,
};

use super::{
    BuildUsage, Counters, Error, GENERATED_KIND, Job, SpanDecoder, StageUsage, Streams, Turn,
    TurnInput, Verdict, WorkLimits,
    api::test_support::{NoDecoder, RuleJobs, base_receipt, shadow_jobs, shadow_registry},
    build, check_tokenizer_mapping, history, witness,
};
use crate::{DRAW_BYTES, DRAW_ROWS, DrawReceipt, View};

const STORED: u64 = DRAW_ROWS as u64;
const F: u64 = 1 << 32;
const SEED: Hash = [7; 32];

fn registry_with(enabled: impl Fn(u64) -> bool) -> Registry {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = enabled(family.id);
    }
    Registry::new(families).unwrap()
}

fn draw_with(base: DrawReceipt, plan: &Plan) -> OutcomeDraw {
    OutcomeDraw {
        base,
        plan: plan.clone(),
    }
}

fn bind(
    registry: &Registry,
    draw: &OutcomeDraw,
    base: &DrawReceipt,
    plan: &Plan,
) -> super::Result<RuleJobs, RuleJobs> {
    RuleJobs::new(
        registry,
        draw,
        base,
        plan,
        &ParameterTable::active(),
        [u128::MAX; 2],
    )
}

fn jobs(registry: &Registry, plan: &Plan, seed: Hash) -> RuleJobs {
    let base = base_receipt(seed);
    bind(registry, &draw_with(base.clone(), plan), &base, plan).unwrap()
}

#[test]
fn parameter_profiles_and_pool_registry_are_bound_before_dispatch() {
    let prepared = ParameterTable::default();
    let active = ParameterTable::active();
    for (profile, version, enabled) in [(&prepared, 6, 0), (&active, 7, 1)] {
        let wire = profile.encode_to_vec();
        assert_eq!(&wire[..4], &[1, 0, 176, 1]);
        assert_eq!(wire.len(), 12_084);
        let row = profile.row(6, "Version").unwrap();
        assert_eq!((row.value, row.low, row.high), (version, version, version));
        assert_eq!(profile.value(5, "OutcomeEnabled"), Some(enabled));
        assert_eq!(profile.outcome_enabled(), enabled == 1);
    }
    assert_eq!(
        prepared
            .rows()
            .iter()
            .zip(active.rows())
            .filter(|(a, b)| a != b)
            .count(),
        2
    );

    let launch = Registry::launch();
    assert_eq!(launch.enabled_count(), 0);
    for (id, family) in (0..32).zip(launch.families()) {
        assert_eq!(family.id, id);
        assert_eq!(family.generator, 1);
        assert_eq!(
            family.class,
            if id == 3 {
                FamilyClass::Retrieval
            } else {
                FamilyClass::Short
            }
        );
        assert_eq!(launch.weight(id).unwrap(), (0, 1));
    }
    assert!(launch.encode_extension().is_err());
    assert!(Plan::new(&launch, 1, vec![0; 32]).is_err());
    let mut duplicate = launch.families().to_vec();
    duplicate[1].id = 0;
    assert!(Registry::new(duplicate).is_err());
    let mut zero_version = launch.families().to_vec();
    zero_version[0].generator = 0;
    assert!(Registry::new(zero_version).is_err());

    let registry = registry_with(|id| id == 0 || id == 3);
    assert_eq!(registry.enabled_count(), 2);
    assert_eq!(registry.weight(0).unwrap(), (1, 32));
    assert_eq!(registry.weight(3).unwrap(), (1, 32));
    assert_eq!(registry.weight(1).unwrap(), (0, 1));
    let extension = registry.encode_extension().unwrap();
    // Byte 11 of the first 12-byte entry is the enabled share.
    assert_eq!(extension[30], 1);
    let mut nonbinary = extension;
    nonbinary[30] = 2;
    assert!(Registry::decode_extension(&nonbinary, &registry).is_err());

    let base = base_receipt(SEED);
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let draw = draw_with(base.clone(), &plan);
    assert!(matches!(
        RuleJobs::new(&registry, &draw, &base, &plan, &prepared, [u128::MAX; 2]),
        Err(Error::InvalidRules("policy-1 parameters"))
    ));
    for (id, class) in [(0, FamilyClass::Retrieval), (3, FamilyClass::Short)] {
        let mut families = registry.families().to_vec();
        families[id].class = class;
        let wrong_class = Registry::new(families).unwrap();
        assert!(matches!(
            bind(&wrong_class, &draw, &base, &plan),
            Err(Error::InvalidRules("generated family class"))
        ));
    }
    let source = bind(&registry, &draw, &base, &plan).unwrap();
    assert_eq!(source.schedule().job(SEED, STORED + 16).unwrap().family, 3);
    assert!(matches!(
        Job::validate(&source, STORED + 80, GENERATED_KIND, 0),
        Err(Error::InvalidCommitment("generated position"))
    ));

    let mut families = registry.families().to_vec();
    families[0].generator = 2;
    let future = Registry::new(families).unwrap();
    assert!(registry.check_successor(&future, false).is_err());
    let source = bind(&future, &draw, &base, &plan).unwrap();
    let job = Job::validate(&source, STORED, GENERATED_KIND, 0).unwrap();
    let mut counters = Counters::default();
    assert_eq!(
        history::replay(
            &job,
            &NoDecoder,
            &[END_OF_TEXT],
            Verdict::Fail,
            &mut counters
        ),
        Err(Error::FamilyNotImplemented(FamilyNotImplemented {
            id: 0,
            generator: 2
        }))
    );
    assert_eq!(counters, Counters::default());
}

#[test]
fn stored_receipt_and_generated_draw_reject_substitutions() {
    // Preserve the shipped policy-0 Pool and exercise the separate Draw codecs.
    let pool = include_bytes!("../../../nacre-rules/tests/fixtures/pool.nbe");
    let suites = include_bytes!("../../../nacre-rules/tests/fixtures/suites.nbe");
    assert_eq!(PoolCommitments::from_raw(pool, suites).unwrap().policy(), 0);
    let base = base_receipt(SEED);
    let stored_wire = base.encode_to_vec();
    assert_eq!(&stored_wire[..2], &[1, 0]);
    assert_eq!(stored_wire.len(), DRAW_BYTES);
    assert_eq!(DrawReceipt::decode_exact(&stored_wire).unwrap(), base);

    let registry = shadow_registry();
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let draw = draw_with(base.clone(), &plan);
    let raw = draw.encode_to_vec();
    assert_eq!(&raw[..2], &[2, 0]);
    assert_eq!(raw.len(), 112_819);
    assert_eq!(&raw[2..66], &stored_wire[2..66]);
    assert_eq!(&raw[105..], &stored_wire[66..]);
    assert_eq!(OutcomeDraw::decode_exact(&raw, &registry).unwrap(), draw);
    assert!(OutcomeDraw::decode_exact(&stored_wire, &registry).is_err());
    assert!(DrawReceipt::decode_exact(&raw).is_err());

    let mut wrong_seed = raw.clone();
    wrong_seed[2] ^= 1;
    let mut wrong_plan = raw.clone();
    wrong_plan[68] = 2;
    for wire in [&wrong_seed, &wrong_plan] {
        let other_draw = OutcomeDraw::decode_exact(wire, &registry).unwrap();
        assert!(matches!(
            bind(&registry, &other_draw, &base, &plan),
            Err(Error::InvalidCommitment("outcome Draw binding"))
        ));
    }
    let mut wrong_kind = raw;
    let row_count = VarU64(STORED).encode_to_vec().len();
    wrong_kind[105 + row_count] = GENERATED_KIND;
    assert!(OutcomeDraw::decode_exact(&wrong_kind, &registry).is_err());

    let source = bind(&registry, &draw, &base, &plan).unwrap();
    for (position, kind) in [(1543, GENERATED_KIND), (1544, 24)] {
        assert!(matches!(
            Job::validate(&source, position, kind, 0),
            Err(Error::InvalidCommitment("generated kind or position"))
        ));
    }
}

#[test]
fn schedule_covers_all_scales_and_resets_each_band_ordinal() {
    let registry = shadow_registry();
    for scale in [
        1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192,
    ] {
        let plan = Plan::new(&registry, scale, vec![0; 32]).unwrap();
        let schedule = plan.schedule(&registry).unwrap();
        assert_eq!(schedule.rows(), 1544 + 560 * u64::from(scale));
        assert_eq!(schedule.bands().len(), 32);
        assert_eq!(schedule.bands()[0].quota(), 16 * scale);
        assert_eq!(schedule.bands()[3].quota(), 64 * scale);
        assert!(schedule.bands().iter().all(|band| band.factor() == 1));
        assert_band_boundaries(&schedule);
    }
    for scale in [3, 8193, 16384] {
        assert!(Plan::new(&registry, scale, vec![0; 32]).is_err());
    }

    let registry = registry_with(|id| [0, 3, 31].contains(&id));
    let mut levels = vec![0; 32];
    levels[3] = 2;
    levels[31] = 7;
    assert!(Plan::new(&registry, 1, levels.clone()).is_err());
    let plan = Plan::new(&registry, 8, levels.clone()).unwrap();
    let schedule = plan.schedule(&registry).unwrap();
    let actual: Vec<_> = schedule
        .bands()
        .iter()
        .map(|band| {
            (
                band.family().id,
                band.level(),
                band.factor(),
                band.first(),
                band.quota(),
            )
        })
        .collect();
    assert_eq!(
        actual,
        [
            (0, 0, 1, 1544, 128),
            (3, 0, 1, 1672, 256),
            (3, 2, 4, 1928, 256),
            (31, 0, 1, 2184, 64),
            (31, 7, 126, 2248, 64),
        ]
    );
    assert_band_boundaries(&schedule);
    let zero = Plan::new(&registry, 0, levels.clone()).unwrap();
    assert_eq!(zero.levels(), levels);
    assert_eq!(zero.schedule(&registry).unwrap().rows(), 1544);
    assert!(zero.schedule(&registry).unwrap().bands().is_empty());
    assert_eq!(Plan::initial(&registry).levels(), [0; 32]);
    assert_eq!(Plan::initial(&registry).scale(), 0);

    let one = registry_with(|id| id == 31);
    assert_eq!(one.weight(31).unwrap(), (1, 16));
    let schedule = Plan::new(&one, 2, levels.clone())
        .unwrap()
        .schedule(&one)
        .unwrap();
    assert_eq!(schedule.rows(), 1576);
    assert_eq!(
        schedule
            .bands()
            .iter()
            .map(|band| band.quota())
            .collect::<Vec<_>>(),
        [16, 16]
    );
    assert_band_boundaries(&schedule);

    let no_retrieval = registry_with(|id| id != 3);
    assert_eq!(no_retrieval.weight(31).unwrap(), (1, 496));
    assert!(registry.check_successor(&no_retrieval, false).is_err());
    let changed = plan.successor(&registry, &no_retrieval, true).unwrap();
    assert_eq!((changed.scale(), changed.levels()), (0, levels.as_slice()));
    let schedule = Plan::new(&no_retrieval, 2, levels)
        .unwrap()
        .schedule(&no_retrieval)
        .unwrap();
    assert_eq!(schedule.rows(), 2536);
    assert_eq!(schedule.retrieval_positions(), 0);
    assert_band_boundaries(&schedule);
}

fn assert_band_boundaries(schedule: &Schedule) {
    let mut position = STORED;
    let mut last = None;
    for band in schedule.bands() {
        let family = band.family();
        let current = (family.id, band.level());
        assert!(last.is_none_or(|previous| previous < current));
        assert_eq!(band.first(), position);
        for ordinal in [0, band.quota() - 1] {
            assert_eq!(
                schedule.job(SEED, position + u64::from(ordinal)).unwrap(),
                GenerationKey {
                    generator: family.generator,
                    seed: SEED,
                    family: family.id,
                    level: band.level(),
                    ordinal,
                }
            );
        }
        position += u64::from(band.quota());
        last = Some(current);
    }
    assert_eq!(position, schedule.rows());
    assert!(schedule.job(SEED, STORED - 1).is_err());
    assert!(schedule.job(SEED, position).is_err());
}

#[test]
fn roster_count_and_view_changes_preserve_the_generation_tuple() {
    let mut roster = shadow_registry().families().to_vec();
    roster.extend((32..128).map(|id| Family {
        id,
        generator: 1,
        class: FamilyClass::Short,
        enabled: false,
    }));
    for (count, prefix, plan_bytes) in [(127, &[127][..], 134), (128, &[128, 1][..], 136)] {
        let registry = Registry::new(roster[..count].to_vec()).unwrap();
        let ext = registry.encode_extension().unwrap();
        assert_eq!(&ext[18..18 + prefix.len()], prefix);
        assert_eq!(
            Registry::decode_extension(&ext, &registry).unwrap(),
            registry
        );
        let plan = Plan::new(&registry, 1, vec![0; count]).unwrap();
        let raw_plan = plan.encode_to_vec();
        assert_eq!(&raw_plan[6..6 + prefix.len()], prefix);
        assert_eq!(Plan::wire_bytes(&registry), plan_bytes);
        assert_eq!(Plan::decode_exact(&raw_plan, &registry).unwrap(), plan);
        let mut overlong = raw_plan;
        overlong[6 + prefix.len() - 1] |= 128;
        overlong.insert(6 + prefix.len(), 0);
        assert!(Plan::decode_exact(&overlong, &registry).is_err());

        let mut old_base = base_receipt(SEED);
        old_base.pool = View::new([1; 32], &[]).unwrap().hash();
        let mut new_base = old_base.clone();
        new_base.pool = View::new([1; 32], &[[2; 32]]).unwrap().hash();
        let old_draw = draw_with(old_base.clone(), &plan);
        let new_draw = draw_with(new_base.clone(), &plan);
        assert_ne!(old_draw.hash(), new_draw.hash());
        assert!(bind(&registry, &new_draw, &old_base, &plan).is_err());
        let old = bind(&registry, &old_draw, &old_base, &plan).unwrap();
        let new = bind(&registry, &new_draw, &new_base, &plan).unwrap();
        for position in [STORED, old.schedule().rows() - 1] {
            let key = old.schedule().job(SEED, position).unwrap();
            let a = Job::validate(&old, position, GENERATED_KIND, key.ordinal).unwrap();
            let b = Job::validate(&new, position, GENERATED_KIND, key.ordinal).unwrap();
            assert_eq!(a.resolved().key, b.resolved().key);
            let initial = |job| build(job, &mut BuildUsage::default()).unwrap().0;
            assert!(initial(&a) == initial(&b), "position {position}");
        }
    }
}

const FIXTURE_SPACE_ID: u32 = 220;

struct GraphicDecoder;

impl SpanDecoder for GraphicDecoder {
    fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
        if ids.len() > remaining {
            return Err(nacre_text::Error::Invalid("fixture byte limit"));
        }
        ids.iter()
            .map(|&id| match id {
                0..=93 => Ok(char::from(b'!' + id as u8)),
                FIXTURE_SPACE_ID => Ok(' '),
                _ => Err(nacre_text::Error::UndecodableId(id)),
            })
            .collect()
    }
}

pub(super) fn assert_protocol_work_limits(families: &[u64]) {
    let registry = shadow_registry();
    for level in 0..=7 {
        let source = shadow_jobs(&registry, 2, level);
        for &family in families {
            let band = source
                .schedule()
                .bands()
                .iter()
                .find(|band| band.family().id == family && band.level() == level)
                .unwrap();
            let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
            let coordinate = format!("family={family} level={level}");
            let expected = if family < 4 {
                WorkLimits {
                    words: 131_072,
                    swap_entries: 131_072,
                    arithmetic_cells: None,
                    scalar_visits: None,
                }
            } else {
                WorkLimits {
                    words: 256,
                    swap_entries: 256,
                    arithmetic_cells: Some(65_536),
                    scalar_visits: Some(1_048_576),
                }
            };
            assert_draw_limits(&job, expected, &coordinate);
            if let (Some(cells), Some(visits)) = (expected.arithmetic_cells, expected.scalar_visits)
            {
                assert_phase_limits(&job, cells, visits, &coordinate);
            }
            assert_eq!(WorkLimits::for_family(family), expected, "{coordinate}");
        }
    }
}

fn assert_draw_limits(job: &Job<RuleJobs>, expected: WorkLimits, coordinate: &str) {
    let mut streams = Streams::new(job);
    for _ in 0..expected.words - 1 {
        streams.pick(0, 1).unwrap();
    }
    assert_eq!(streams.usage().words, expected.words - 1, "{coordinate}");
    assert_eq!(streams.pick(0, 1), Ok(0), "{coordinate} at word limit");
    assert_eq!(streams.usage().words, expected.words, "{coordinate}");
    assert_eq!(
        streams.pick(1, 1),
        Err(Error::InvalidRules("generated word limit")),
        "{coordinate} one word over"
    );
    assert_eq!(streams.usage().words, expected.words, "{coordinate}");

    let limit = expected.swap_entries as u32;
    for entries in limit - 1..=limit + 1 {
        // Disjoint swaps add two entries. Reuse the first partner for odd peaks,
        // with one extra draw to reach the entry above the even limit.
        let count = entries.div_ceil(2);
        let population = 2 * count;
        let shared = entries % 2;
        let picks: Vec<_> = (0..count)
            .map(|index| {
                let partner = count + index.saturating_sub(shared);
                (0, index, u64::from(population - index), partner - index)
            })
            .collect();
        let mut streams = Streams::prescribed(job, &picks).unwrap();
        let mut ids = vec![u32::MAX; count as usize];
        let result = streams.distinct(0, u64::from(population), &mut ids);
        let (expected_result, peak) = if entries <= limit {
            (Ok(()), entries)
        } else {
            (
                Err(Error::InvalidRules("generated swap entry limit")),
                limit - 1,
            )
        };
        assert_eq!(
            result, expected_result,
            "{coordinate} swap entries={entries}"
        );
        assert_eq!(streams.usage().swap_entries, peak as usize, "{coordinate}");
        assert_eq!(streams.usage().words, count, "{coordinate}");
    }
}

fn assert_phase_limits(job: &Job<RuleJobs>, cells: usize, visits: u32, coordinate: &str) {
    let space = check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID).unwrap();
    let ids = witness(job, space, &mut BuildUsage::default()).unwrap();
    let answer = GraphicDecoder
        .decode_span(
            &ids[1..ids.len() - 1],
            job.resolved().reservations.decoded_bytes,
        )
        .unwrap();
    let mut baseline = BuildUsage::default();
    let (_, attempt) = build(job, &mut baseline).unwrap();
    let mut check = StageUsage::default();
    assert!(
        matches!(
            attempt.check_turn(TurnInput::Answer(&answer), &mut check),
            Ok(Turn::Pass)
        ),
        "{coordinate}"
    );

    for delta in [-1, 0, 1] {
        let cell_total = cells.checked_add_signed(delta).unwrap();
        let visit_total = visits.checked_add_signed(delta as i32).unwrap();
        for (total_cells, total_visits, error) in [
            (cell_total, 0, "arithmetic scratch limit"),
            (0, visit_total, "scalar visit limit"),
        ] {
            let seed = |baseline: StageUsage| StageUsage {
                arithmetic_cells: total_cells,
                scalar_visits: if total_visits == 0 {
                    0
                } else {
                    total_visits - baseline.scalar_visits
                },
                ..StageUsage::default()
            };
            let mut building = BuildUsage {
                stage: seed(baseline.stage),
                ..BuildUsage::default()
            };
            let mut checking = seed(check);
            let built = build(job, &mut building).map(|_| true);
            let (_, attempt) = build(job, &mut BuildUsage::default()).unwrap();
            let checked = attempt
                .check_turn(TurnInput::Answer(&answer), &mut checking)
                .map(|turn| matches!(turn, Turn::Pass));
            let expected = if delta <= 0 {
                Ok(true)
            } else {
                Err(Error::InvalidRules(error))
            };
            assert_eq!(
                (built, checked),
                (expected.clone(), expected),
                "{coordinate} build and check: {error}, delta={delta}"
            );
            if delta <= 0 {
                for (used, baseline) in [(building.stage, baseline.stage), (checking, check)] {
                    assert_eq!(
                        used.arithmetic_cells,
                        total_cells.max(baseline.arithmetic_cells)
                    );
                    assert_eq!(used.scalar_visits, total_visits.max(baseline.scalar_visits));
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Claim<'a> {
    ids: &'a [u32],
    verdict: Verdict,
}

// Keep the two endpoint results separate, including after a left-side error.
fn replay_pair(
    job: &Job<RuleJobs>,
    decoder: &dyn SpanDecoder,
    claims: [Claim<'_>; 2],
) -> [(super::Result<Verdict, RuleJobs>, Counters); 2] {
    claims.map(|claim| {
        let mut counters = Counters::default();
        let result = history::replay(job, decoder, claim.ids, claim.verdict, &mut counters);
        (result, counters)
    })
}

fn late_failure(ids: &[u32]) -> Vec<u32> {
    let mut ids = ids.to_vec();
    let stop = ids.last_mut().unwrap();
    *stop = if *stop == OBSERVATION {
        END_OF_TEXT
    } else {
        OBSERVATION
    };
    ids
}

fn assert_reservations(job: &Job<RuleJobs>, counters: Counters) {
    let meta = job.resolved();
    let limits = meta.reservations;
    let work = WorkLimits::for_family(meta.family);
    assert!(counters.build.draws.words <= work.words);
    assert!(counters.build.draws.swap_entries <= work.swap_entries);
    for stage in [counters.build.stage, counters.check] {
        assert!(stage.input_ids <= limits.input.ids());
        assert!(stage.output_ids <= limits.output_ids);
        assert!(stage.decoded_bytes <= limits.decoded_bytes);
        if let Some(cap) = work.arithmetic_cells {
            assert!(stage.arithmetic_cells <= cap);
        }
        if let Some(cap) = work.scalar_visits {
            assert!(stage.scalar_visits <= cap);
        }
    }
    if meta.family == 3 {
        assert_eq!(counters.build.stage.input_ids, limits.input.ids());
    }
}

fn update_stage_peaks(peaks: &mut StageUsage, usage: StageUsage) {
    peaks.arithmetic_cells = peaks.arithmetic_cells.max(usage.arithmetic_cells);
    peaks.scalar_visits = peaks.scalar_visits.max(usage.scalar_visits);
    peaks.input_ids = peaks.input_ids.max(usage.input_ids);
    peaks.output_ids = peaks.output_ids.max(usage.output_ids);
    peaks.decoded_bytes = peaks.decoded_bytes.max(usage.decoded_bytes);
    peaks.turns = peaks.turns.max(usage.turns);
}

#[derive(Default, Debug)]
struct Coverage {
    jobs: usize,
    histories: usize,
    peaks: Counters,
}

impl Coverage {
    fn record(&mut self, job: &Job<RuleJobs>, ordinal: u32) {
        let space = check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID).unwrap();
        let correct = witness(job, space, &mut BuildUsage::default()).unwrap_or_else(|error| {
            panic!(
                "witness failed at position {} ordinal {ordinal}: {error}",
                job.position()
            );
        });
        let wrong = late_failure(&correct);
        let claims = [
            Claim {
                ids: &correct,
                verdict: Verdict::Pass,
            },
            Claim {
                ids: &wrong,
                verdict: Verdict::Fail,
            },
        ];
        for (endpoint, (result, counters)) in replay_pair(job, &GraphicDecoder, claims)
            .into_iter()
            .enumerate()
        {
            let meta = job.resolved();
            assert_eq!(
                result,
                Ok(claims[endpoint].verdict),
                "family {} level {} ordinal {ordinal} endpoint {endpoint}",
                meta.family,
                meta.level
            );
            assert_eq!(counters.check.output_ids, claims[endpoint].ids.len());
            assert_eq!(
                counters.check.turns,
                if meta.family == 2 {
                    3 + usize::from(meta.level)
                } else {
                    1
                }
            );
            assert_reservations(job, counters);
            let peak_draws = &mut self.peaks.build.draws;
            peak_draws.words = peak_draws.words.max(counters.build.draws.words);
            peak_draws.swap_entries = peak_draws
                .swap_entries
                .max(counters.build.draws.swap_entries);
            update_stage_peaks(&mut self.peaks.build.stage, counters.build.stage);
            update_stage_peaks(&mut self.peaks.check, counters.check);
            self.histories += 1;
        }
        self.jobs += 1;
    }
}

#[test]
fn all_32_families_build_and_check_from_the_frozen_draw() {
    let registry = shadow_registry();
    let mut coverage: [Coverage; 5] = std::array::from_fn(|_| Coverage::default());
    let mut visited = [[false; 8]; 32];
    for level in 0..=7 {
        let scale = if level == 0 { 1 } else { 2 };
        let plan = Plan::new(&registry, scale, vec![level; 32]).unwrap();
        let source = jobs(&registry, &plan, SEED);
        for band in source
            .schedule()
            .bands()
            .iter()
            .filter(|band| band.level() == level)
        {
            let family = band.family().id as usize;
            visited[family][usize::from(level)] = true;
            for ordinal in 0..band.quota() {
                if level > 0 && ordinal != 0 && ordinal != band.quota() - 1 {
                    continue;
                }
                let job = Job::validate(
                    &source,
                    band.first() + u64::from(ordinal),
                    GENERATED_KIND,
                    ordinal,
                )
                .unwrap();
                coverage[family.min(4)].record(&job, ordinal);
            }
        }
    }
    assert_eq!(visited, [[true; 8]; 32]);
    assert_eq!(coverage.iter().map(|entry| entry.jobs).sum::<usize>(), 1008);
    assert_eq!(
        coverage.iter().map(|entry| entry.histories).sum::<usize>(),
        2016
    );
    for (group, entry) in coverage.iter().enumerate() {
        println!("coverage group {group}: {entry:?}");
    }
}

#[test]
fn incomplete_and_substituted_histories_are_distinguished_from_model_failure() {
    let registry = registry_with(|id| id == 2);
    let source = jobs(
        &registry,
        &Plan::new(&registry, 1, vec![0; 32]).unwrap(),
        SEED,
    );
    let job = Job::validate(&source, STORED, GENERATED_KIND, 0).unwrap();
    let space = check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID).unwrap();
    let good = witness(&job, space, &mut BuildUsage::default()).unwrap();
    let mut wrong = good.clone();
    let last_digit = good.iter().rposition(|&id| id == VALUE_CLOSE).unwrap() - 1;
    wrong[last_digit] = if wrong[last_digit] == u32::from(b'0' - b'!') {
        u32::from(b'1' - b'!')
    } else {
        u32::from(b'0' - b'!')
    };
    let claims = [
        Claim {
            ids: &good,
            verdict: Verdict::Pass,
        },
        Claim {
            ids: &wrong,
            verdict: Verdict::Fail,
        },
    ];
    let (initial, _) = build(&job, &mut BuildUsage::default()).unwrap();
    let reproduced = claims.map(|claim| reproduce_calls(&job, &initial, &good, claim));

    let mut extended = wrong.clone();
    extended.push(END_OF_TEXT);
    let mut different_thought = good.clone();
    assert_eq!(different_thought[0], THINK_CLOSE);
    different_thought.insert(0, 0);
    let over_cap = vec![0; job.resolved().reservations.output_ids + 1];
    let bad_id = [VOCAB_SIZE];
    let scenarios = [
        (
            &[][..],
            Verdict::Fail,
            Err(Error::InvalidCommitment("generated history shape")),
        ),
        (
            &over_cap,
            Verdict::Fail,
            Err(Error::InvalidCommitment("generated history shape")),
        ),
        (
            &bad_id,
            Verdict::Fail,
            Err(Error::InvalidCommitment("generated history shape")),
        ),
        (
            &wrong[..wrong.len() - 1],
            Verdict::Fail,
            Err(Error::InvalidCommitment("truncated generated history")),
        ),
        (
            &extended,
            Verdict::Fail,
            Err(Error::InvalidCommitment("extended generated history")),
        ),
        (
            &wrong,
            Verdict::Pass,
            Err(Error::InvalidCommitment("generated verdict")),
        ),
        (&wrong, Verdict::Fail, Ok(Verdict::Fail)),
        (&different_thought, Verdict::Pass, Ok(Verdict::Pass)),
    ];
    for (index, (ids, claimed, result)) in scenarios.into_iter().enumerate() {
        let [(first, _), (second, second_counts)] = replay_pair(
            &job,
            &GraphicDecoder,
            [
                Claim {
                    ids,
                    verdict: claimed,
                },
                Claim {
                    ids: &good,
                    verdict: Verdict::Pass,
                },
            ],
        );
        assert_eq!(first, result, "history case {index}");
        assert_eq!(second, Ok(Verdict::Pass));
        assert_eq!(second_counts.check.turns, 3);
    }
    // A different thought preserves the verdict but differs from the causal
    // output at the first ID. Check both endpoints even when the first differs.
    let substituted = [&different_thought[..], &wrong[..]];
    let matches = reproduced
        .each_ref()
        .into_iter()
        .zip(substituted)
        .map(|(actual, claimed)| actual.as_slice() == claimed)
        .collect::<Vec<_>>();
    assert_eq!(matches, [false, true]);
}

fn reproduce_calls(
    job: &Job<RuleJobs>,
    initial: &[u32],
    accepted: &[u32],
    claim: Claim<'_>,
) -> Vec<u32> {
    let mut expected = initial.to_vec();
    let mut remaining = claim.ids.iter().copied();
    let (output, verdict) = history::greedy(
        job,
        &GraphicDecoder,
        |prefix| {
            assert!(prefix == expected, "causal prefix differs");
            let next = remaining.next().expect("Greedy read past terminal verdict");
            expected.push(next);
            if next == OBSERVATION && remaining.len() != 0 {
                // The next legitimate call must supply the ticket returned here.
                let suffix = &accepted[accepted.len() - remaining.len()..];
                let start = suffix.iter().position(|&id| id == VALUE_OPEN).unwrap() + 1;
                let ticket = &suffix[start..];
                let end = ticket.iter().position(|&id| id == VALUE_CLOSE).unwrap();
                let ticket = &ticket[..end];
                assert_eq!(ticket.len(), 8);
                expected.push(RESPONSE_OPEN);
                expected.extend_from_slice(ticket);
                expected.extend([RESPONSE_CLOSE, ASSISTANT, THINK_OPEN]);
            }
            Ok(next)
        },
        &mut Counters::default(),
    )
    .unwrap();
    assert!(remaining.next().is_none());
    assert!(output == claim.ids, "generated output differs");
    assert_eq!(verdict, claim.verdict);
    output
}

#[test]
fn scores_shape_counts_include_all_stored_and_generated_rows() {
    let registry = shadow_registry();
    for (scale, level, rows, bytes) in [
        (0, 7, 1544, 15_756),
        (1, 0, 2104, 20_796),
        (8192, 7, 4_589_064, 41_303_438),
    ] {
        let schedule = Plan::new(&registry, scale, vec![level; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        assert_eq!((schedule.rows(), schedule.score_bytes()), (rows, bytes));
    }
}

#[test]
fn paired_scores_match_the_spec_examples() {
    let registry = shadow_registry();
    let parameters = ParameterTable::active();
    let floor = parameters.value(6, "Floor").unwrap();
    let z = parameters.value(6, "ZScore").unwrap();
    for (r, level, family, wins, losses, gain, se, minimum, clears) in [
        (1, 0, 0, 1, 0, 524_288, 524_288, 4_198_599, false),
        (1, 0, 0, 12, 0, 6_291_456, 937_875, 7_507_295, false),
        (1, 0, 0, 13, 0, 6_815_744, 845_389, 6_767_407, true),
        (4, 0, 0, 32, 0, 4_194_304, 528_433, 4_231_759, false),
        (4, 0, 0, 33, 0, 4_325_376, 528_175, 4_229_695, true),
        (128, 5, 0, 51, 8, 352_256, 43_830, 354_935, false),
        (128, 5, 0, 51, 7, 360_448, 43_412, 351_591, true),
        (1, 0, 3, 32, 0, 4_194_304, 528_433, 4_231_759, false),
        (1, 0, 3, 33, 0, 4_325_376, 528_175, 4_229_695, true),
    ] {
        let mut levels = vec![0; 32];
        levels[family] = level;
        let schedule = Plan::new(&registry, r, levels)
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let counts = schedule
            .bands()
            .iter()
            .map(|band| {
                if band.family().id == family as u64 {
                    PairedBand {
                        wins,
                        losses,
                        both_pass: 0,
                    }
                } else {
                    PairedBand::default()
                }
            })
            .collect::<Vec<_>>();
        let result = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
        let threshold = floor + z * result.standard_error;
        assert_eq!(
            (result.gain(), result.standard_error, threshold),
            (gain, se, minimum)
        );
        assert!(result.guards_pass);
        assert_eq!(u128::try_from(result.gain()).unwrap() >= threshold, clears);
    }
    let schedule = Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let counts = schedule
        .bands()
        .iter()
        .map(|band| PairedBand {
            wins: if band.family().id == 3 { 8 } else { 2 },
            ..PairedBand::default()
        })
        .collect::<Vec<_>>();
    let result = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
    assert_eq!(
        (
            result.gain(),
            result.standard_error,
            floor + z * result.standard_error
        ),
        (33_554_432, 4_003_553, 32_032_719)
    );
}

#[test]
fn scores_round_once_per_endpoint_and_preserve_band_vetoes() {
    let registry = registry_with(|id| id < 3);
    let schedule = Plan::new(&registry, 1, vec![0; 32])
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let mut scores = vec![PairedBand::default(); 3];
    // One perfect family contributes F / 48, or 89,478,485 + 1/3 ticks.
    scores[0].both_pass = 16;
    let round = score_outcomes(&schedule, [-1_024_000, 1_024_000], 4, &scores).unwrap();
    assert_eq!(
        (
            round.before,
            round.after,
            round.gain(),
            round.standard_error
        ),
        (89_478_485, 89_478_486, 1, 2)
    );
    let next = score_outcomes(&schedule, [1_024_000, 3_072_000], 0, &scores).unwrap();
    assert_eq!(round.after, next.before);
    assert_eq!(round.gain() + next.gain(), next.after - round.before);
    assert_eq!(next.standard_error, 0);

    let zero = Plan::initial(&registry).schedule(&registry).unwrap();
    for (base, expected) in [
        ([-3_072_000, -1_024_000], (-2, 0)),
        ([1_024_000, 3_072_000], (0, 2)),
    ] {
        let result = score_outcomes(&zero, base, 0, &[]).unwrap();
        assert_eq!((result.before, result.after), expected);
    }
    for registry in [registry, shadow_registry(), registry_with(|id| id == 3)] {
        let schedule = Plan::new(&registry, 2, vec![1; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let counts = schedule
            .bands()
            .iter()
            .map(|band| PairedBand {
                wins: band.quota(),
                ..PairedBand::default()
            })
            .collect::<Vec<_>>();
        let perfect = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
        assert_eq!(
            (perfect.gain(), perfect.standard_error, perfect.guards_pass),
            (i128::from(F / 16), 0, true)
        );
    }

    let registry = registry_with(|id| id == 0);
    for (scale, losses, allowed) in [(4, 1, false), (8, 1, true), (8, 2, false)] {
        let schedule = Plan::new(&registry, scale, vec![1; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let counts = [
            PairedBand {
                losses,
                both_pass: 7,
                ..PairedBand::default()
            },
            PairedBand {
                wins: 3,
                ..PairedBand::default()
            },
        ];
        let result = score_outcomes(&schedule, [0; 2], 0, &counts).unwrap();
        assert_eq!(result.guards_pass, allowed);
        assert!(result.gain() > 0);
        let mut no_passing_ties = counts;
        no_passing_ties[0].both_pass = 0;
        let baseline = score_outcomes(&schedule, [0; 2], 0, &no_passing_ties).unwrap();
        assert_eq!(baseline.gain(), result.gain());
        assert_eq!(baseline.standard_error, result.standard_error);
    }
}

fn price(exponent: u64) -> Price {
    let config = Config::nacre();
    Price::new(
        &config,
        config.service_work().unwrap(),
        65_536,
        720_000_000_000_000,
        exponent,
    )
    .unwrap()
}

fn evidence(
    first: u64,
    observation: impl Fn(u64, usize) -> Vec<Observation>,
) -> Vec<CheckedHeight> {
    (first..first + 288)
        .enumerate()
        .map(|(offset, height)| CheckedHeight {
            height,
            regular_baseline: observation(height, offset % 144),
        })
        .collect()
}

fn idle(first: u64) -> Vec<CheckedHeight> {
    evidence(first, |_, _| Vec::new())
}

fn advance_idle_difficulty(
    registry: &Registry,
    mut difficulty: Difficulty,
    first_delivery: u64,
    last_delivery: u64,
    price: &Price,
) -> Difficulty {
    for height in (first_delivery..=last_delivery).step_by(144) {
        let history = height.checked_sub(24 + 288 - 1).map_or_else(Vec::new, idle);
        difficulty = difficulty
            .update(registry, height, &history, price)
            .unwrap();
    }
    difficulty
}

fn observation(id: u64, level: u8, successes: usize) -> Observation {
    Observation {
        id,
        level,
        first_jobs: std::array::from_fn(|i| i < successes),
    }
}

#[test]
fn difficulty_finality_windows_and_trial_timing_match_the_spec() {
    let registry = shadow_registry();
    let initial = Difficulty::new(Plan::initial(&registry), 1);
    let at_168 = initial.update(&registry, 168, &[], &price(1)).unwrap();
    let at_312 = at_168.update(&registry, 312, &idle(1), &price(2)).unwrap();
    let at_456 = at_312
        .update(&registry, 456, &idle(145), &price(3))
        .unwrap();
    assert_eq!(
        [
            at_168.plan().scale(),
            at_312.plan().scale(),
            at_456.plan().scale()
        ],
        [0, 0, 1]
    );

    let at_600 = at_456
        .update(&registry, 600, &idle(289), &price(3))
        .unwrap();
    let trial = TrialParameters::default();
    let first = trial.opening(457).unwrap();
    assert_eq!((first.start, first.landing), (457, 474));
    assert_eq!(576 - first.landing + 1, 103);
    let clock = |first_window: usize, second_window: usize, successes| {
        evidence(433, |height, offset| {
            let minimum = if height <= 576 {
                first_window
            } else {
                second_window
            };
            if (height >= first.landing) && offset >= 144 - minimum {
                vec![observation(0, 0, successes)]
            } else {
                Vec::new()
            }
        })
    };
    let qualified = clock(96, 96, 12);
    assert!(
        at_456
            .update(&registry, 743, &qualified, &price(5))
            .is_err()
    );
    let stepped = at_600
        .update(&registry, 744, &qualified, &price(5))
        .unwrap();
    assert_eq!(stepped.plan().levels()[0], 1);
    let next = trial.opening(745).unwrap();
    assert_eq!((next.start, next.landing), (745, 762));
    assert_eq!(trial.due(761, 0).unwrap().unwrap().start, 744);
    assert_eq!(at_456.plan().levels()[0], 0);

    for history in [
        clock(95, 96, 12),
        clock(96, 95, 12),
        clock(96, 96, 11),
        idle(433),
    ] {
        let held = at_600.update(&registry, 744, &history, &price(5)).unwrap();
        assert_eq!(held.plan().levels()[0], 0);
    }
    let mut excluded = qualified.clone();
    excluded
        .iter_mut()
        .find(|row| !row.regular_baseline.is_empty())
        .unwrap()
        .regular_baseline
        .clear();
    assert_eq!(
        at_600
            .update(&registry, 744, &excluded, &price(5))
            .unwrap()
            .plan()
            .levels()[0],
        0
    );
    assert_eq!(
        at_600.update(&registry, 744, &qualified[1..], &price(5)),
        Err(DifficultyError::MissingHistory)
    );
    let mut duplicate = qualified.clone();
    duplicate
        .last_mut()
        .unwrap()
        .regular_baseline
        .push(observation(0, 0, 16));
    assert!(matches!(
        at_600.update(&registry, 744, &duplicate, &price(5)),
        Err(DifficultyError::Invalid(_))
    ));

    let after_break = advance_idle_difficulty(
        &registry,
        Difficulty::new(at_456.plan().clone(), 434),
        456,
        600,
        &price(3),
    );
    assert_eq!(
        after_break
            .update(&registry, 744, &qualified, &price(5))
            .unwrap()
            .plan()
            .levels()[0],
        0
    );
    let later = evidence(577, |_, _| vec![observation(0, 0, 16)]);
    assert_eq!(
        stepped
            .update(&registry, 888, &later, &price(5))
            .unwrap()
            .plan()
            .levels()[0],
        1
    );

    // Revisit the parent on the alternative branch using surviving evidence.
    let mut branch = vec![at_600, stepped.clone()];
    branch.pop();
    let alternative = branch
        .last()
        .unwrap()
        .update(&registry, 744, &excluded, &price(5))
        .unwrap();
    assert_eq!(alternative.plan().levels()[0], 0);
    assert_eq!(
        branch
            .last()
            .unwrap()
            .update(&registry, 744, &qualified, &price(5))
            .unwrap(),
        stepped
    );
}

#[test]
fn difficulty_counts_checked_baseline_jobs_at_the_tested_level() {
    let registry = registry_with(|id| id == 0);
    let mut levels = vec![0; 32];
    levels[0] = 1;
    let plan = Plan::new(&registry, 4, levels).unwrap();
    let source = jobs(&registry, &plan, SEED);
    let tested_band = source.schedule().bands()[1];
    assert_eq!((tested_band.level(), tested_band.quota()), (1, 32));
    let space = check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID).unwrap();
    let mut baseline = [false; 16];
    for (ordinal, slot) in baseline.iter_mut().enumerate() {
        let job = Job::validate(
            &source,
            tested_band.first() + ordinal as u64,
            GENERATED_KIND,
            ordinal as u32,
        )
        .unwrap();
        let correct = witness(&job, space, &mut BuildUsage::default()).unwrap();
        let failure = late_failure(&correct);
        let before = if ordinal < 12 {
            Claim {
                ids: &correct,
                verdict: Verdict::Pass,
            }
        } else {
            Claim {
                ids: &failure,
                verdict: Verdict::Fail,
            }
        };
        let after = Claim {
            ids: &correct,
            verdict: Verdict::Pass,
        };
        let [(checked, _), (child, _)] = replay_pair(&job, &GraphicDecoder, [before, after]);
        *slot = checked.unwrap() == Verdict::Pass;
        assert_eq!(child, Ok(Verdict::Pass));
    }

    let hold = Price::new(&Config::nacre(), 0, 0, u128::MAX, 3).unwrap();
    let current = advance_idle_difficulty(&registry, Difficulty::new(plan, 1), 168, 600, &hold);
    for (first_jobs, expected) in [
        (baseline, 2),
        (
            {
                let mut eleven = baseline;
                eleven[0] = false;
                eleven
            },
            1,
        ),
    ] {
        let history = evidence(433, |_, _| {
            vec![Observation {
                id: 0,
                level: 1,
                first_jobs,
            }]
        });
        let next = current.update(&registry, 744, &history, &price(5)).unwrap();
        assert_eq!(next.plan().levels()[0], expected);
    }
}

#[test]
fn difficulty_rotates_skips_and_preserves_earned_levels() {
    let registry = registry_with(|id| [0, 1, 3].contains(&id));
    let initial = Difficulty::new(Plan::new(&registry, 1, vec![0; 32]).unwrap(), 1);
    let config = Config::nacre();
    let service = config.service_work().unwrap();
    let mut levels = vec![0; 32];
    levels[0] = 1;
    let schedule = Plan::new(&registry, 2, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap();
    let needed = 4 * price(5).panel(&schedule).unwrap().work + POSITION_COST + service;
    let unit = needed.div_ceil(32);
    let exact = service + 32 * unit - needed;
    let constrained = |service| Price::new(&config, service, 65_536, unit, 5).unwrap();
    let equal = constrained(exact);
    let one_short = constrained(exact + 1);
    let all_qualify = |first| {
        evidence(first, |_, _| {
            [0, 1, 3].map(|id| observation(id, 0, 16)).to_vec()
        })
    };

    let hold = Price::new(&config, 0, 0, u128::MAX, 1).unwrap();
    let initial = advance_idle_difficulty(&registry, initial, 168, 600, &hold);
    let first = initial
        .update(&registry, 744, &all_qualify(433), &equal)
        .unwrap();
    let rotated = advance_idle_difficulty(&registry, initial.clone(), 744, 888, &hold)
        .update(&registry, 1032, &all_qualify(721), &equal)
        .unwrap();
    assert_eq!(
        (first.plan().scale(), &first.plan().levels()[..4]),
        (2, &[1, 0, 0, 0][..])
    );
    assert_eq!(
        (rotated.plan().scale(), &rotated.plan().levels()[..4]),
        (2, &[0, 1, 0, 0][..])
    );
    let held = initial
        .update(&registry, 744, &all_qualify(433), &one_short)
        .unwrap();
    assert_eq!(held.plan().levels(), initial.plan().levels());
    let cut = first
        .update(&registry, 888, &all_qualify(577), &price(0))
        .unwrap();
    assert_eq!(cut.plan().scale(), 0);
    assert_eq!(cut.plan().levels(), first.plan().levels());

    let disabled = registry_with(|id| [1, 3].contains(&id));
    let suspended = cut.successor(&registry, &disabled, true, 888).unwrap();
    let resumed = suspended
        .successor(&disabled, &registry, true, 889)
        .unwrap();
    assert_eq!(resumed.plan().levels(), first.plan().levels());
    assert_eq!(disabled.weight(0).unwrap(), (0, 1));
    assert_eq!(registry.weight(0).unwrap(), (1, 48));
    let recovered = resumed.update(&registry, 1032, &[], &price(5)).unwrap();
    assert!(recovered.plan().scale() >= 2);
    assert_eq!(recovered.plan().levels(), first.plan().levels());

    let one_family = registry_with(|id| id == 0);
    let saturated = Difficulty::new(Plan::new(&one_family, 2, vec![7; 32]).unwrap(), 1);
    let hold = Price::new(&config, 0, 0, u128::MAX, 3).unwrap();
    let saturated = advance_idle_difficulty(&one_family, saturated, 168, 600, &hold);
    let history = evidence(433, |_, _| vec![observation(0, 7, 16)]);
    let after = saturated
        .update(&one_family, 744, &history, &price(5))
        .unwrap();
    assert_eq!(after.plan().levels(), saturated.plan().levels());
}

fn read_bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut raw = [0; N];
    input.read_exact(&mut raw)?;
    Ok(raw)
}

enum ChannelClaim {
    History { ids: Vec<u32>, verdict: Verdict },
    Oversized,
}

fn read_claim(input: &mut impl Read, cap: usize) -> io::Result<ChannelClaim> {
    let verdict = match read_bytes::<1>(input)?[0] {
        0 => Verdict::Fail,
        1 => Verdict::Pass,
        _ => return Err(io::Error::other("channel verdict byte")),
    };
    let len = u32::from_le_bytes(read_bytes(input)?);
    if len as usize > cap {
        // Drain the declared frame to reach the next claim without collecting IDs.
        let bytes = u64::from(len) * 4;
        if io::copy(&mut input.take(bytes), &mut io::sink())? != bytes {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "channel history payload",
            ));
        }
        return Ok(ChannelClaim::Oversized);
    }
    let ids = (0..len)
        .map(|_| read_bytes(input).map(u32::from_le_bytes))
        .collect::<io::Result<_>>()?;
    Ok(ChannelClaim::History { ids, verdict })
}

// Read one job at a time and flush its report before waiting for another.
fn run_channel(
    mut input: impl BufRead,
    mut output: impl Write,
    decoder: &dyn SpanDecoder,
) -> io::Result<()> {
    if &read_bytes::<4>(&mut input)? != b"NRI1" {
        return Err(io::Error::other("channel format"));
    }
    while !input.fill_buf()?.is_empty() {
        run_channel_job(&mut input, &mut output, decoder)?;
        output.flush()?;
    }
    Ok(())
}

fn run_channel_job(
    mut input: impl Read,
    mut output: impl Write,
    decoder: &dyn SpanDecoder,
) -> io::Result<()> {
    let seed_index = u32::from_le_bytes(read_bytes(&mut input)?);
    let seed = read_bytes(&mut input)?;
    let position = u64::from_le_bytes(read_bytes(&mut input)?);
    let generator = u16::from_le_bytes(read_bytes(&mut input)?);
    let family = u64::from_le_bytes(read_bytes(&mut input)?);
    let level = read_bytes::<1>(&mut input)?[0];
    let factor = u16::from_le_bytes(read_bytes(&mut input)?);
    let ordinal = u32::from_le_bytes(read_bytes(&mut input)?);
    let scale = u32::from_le_bytes(read_bytes(&mut input)?);
    let shares = u32::from_le_bytes(read_bytes(&mut input)?);
    let levels: [u8; 32] = read_bytes(&mut input)?;

    let coordinate = format!(
        "seed={seed_index} family={family} level={level} ordinal={ordinal} position={position}"
    );
    let registry = registry_with(|id| shares & (1 << id) != 0);
    let setup = |stage| io::Error::other(format!("{coordinate} stage={stage}"));
    let plan = Plan::new(&registry, scale, levels.to_vec()).map_err(|_| setup("plan"))?;
    let base = base_receipt(seed);
    let source = bind(&registry, &draw_with(base.clone(), &plan), &base, &plan)
        .map_err(|_| setup("draw"))?;
    let job =
        Job::validate(&source, position, GENERATED_KIND, ordinal).map_err(|_| setup("position"))?;
    let meta = job.resolved();
    if (meta.generator, meta.family, meta.level, meta.factor) != (generator, family, level, factor)
    {
        return Err(setup("tuple"));
    }

    let mut read_endpoint = |endpoint| {
        read_claim(&mut input, meta.reservations.output_ids).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("{coordinate} endpoint={endpoint} stage=transport ({error})"),
            )
        })
    };
    let claims = [read_endpoint(0)?, read_endpoint(1)?];
    let mut mismatches = 0;
    for (endpoint, claim) in claims.into_iter().enumerate() {
        let mut counters = Counters::default();
        let result = match claim {
            ChannelClaim::History { ids, verdict } => {
                history::replay(&job, decoder, &ids, verdict, &mut counters)
            }
            ChannelClaim::Oversized => Err(Error::InvalidCommitment("generated history shape")),
        };
        let stage = match result {
            Ok(_) => "checked",
            Err(Error::FamilyNotImplemented(_)) => "unsupported",
            Err(Error::InvalidRules(_)) => "rules",
            Err(Error::PendingDependency(_)) => "pending",
            Err(Error::InvalidCommitment(_)) => "history",
        };
        mismatches += usize::from(result.is_err());
        writeln!(
            output,
            "{coordinate} endpoint={endpoint} stage={stage} {counters:?}"
        )?;
    }
    writeln!(
        output,
        "{coordinate} jobs=1 histories=2 discrepancies={mismatches}"
    )
}

#[test]
#[ignore = "reads binary requests from an ephemeral stdin pipe"]
fn integration_history_channel() {
    let tokenizer = std::env::var_os("NACRE_NOTATION_TOKENIZER")
        .map(|path| nacre_text::Tokenizer::load(std::path::Path::new(&path)).unwrap());
    let decoder: &dyn SpanDecoder = match &tokenizer {
        Some(tokenizer) => tokenizer,
        None => &GraphicDecoder,
    };
    run_channel(io::stdin().lock(), io::stdout().lock(), decoder).unwrap();
}

fn write_channel_job_header(
    request: &mut Vec<u8>,
    seed_index: u32,
    position: u64,
    level: u8,
    factor: u16,
    scale: u32,
) {
    seed_index.encode(request);
    SEED.encode(request);
    position.encode(request);
    1u16.encode(request); // generator
    0u64.encode(request); // family
    level.encode(request);
    factor.encode(request);
    0u32.encode(request); // ordinal
    scale.encode(request);
    1u32.encode(request); // enabled family 0
    let mut levels = [0; 32];
    levels[0] = level;
    request.extend(levels);
}

fn write_channel_claim(request: &mut Vec<u8>, verdict: Verdict, ids: &[u32]) {
    u8::from(verdict == Verdict::Pass).encode(request);
    u32::try_from(ids.len()).unwrap().encode(request);
    for id in ids {
        id.encode(request);
    }
}

#[test]
fn channel_checks_both_histories_and_reports_only_coordinates_and_usage() {
    let mut request = b"NRI1".to_vec();
    write_channel_job_header(&mut request, 11, STORED, 0, 1, 1);
    let mut wrong_tuple = b"NRI1".to_vec();
    write_channel_job_header(&mut wrong_tuple, 11, STORED, 0, 2, 1);
    for verdict in [Verdict::Pass, Verdict::Fail] {
        write_channel_claim(&mut request, verdict, &[END_OF_TEXT]);
        write_channel_claim(&mut wrong_tuple, verdict, &[END_OF_TEXT]);
    }
    let mut report = Vec::new();
    run_channel(request.as_slice(), &mut report, &GraphicDecoder).unwrap();
    let report = String::from_utf8(report).unwrap();
    assert!(
        report
            .contains("seed=11 family=0 level=0 ordinal=0 position=1544 endpoint=0 stage=history")
    );
    assert!(report.contains("endpoint=1 stage=checked"));
    assert!(report.contains("jobs=1 histories=2 discrepancies=1"));
    assert!(!report.contains(&END_OF_TEXT.to_string()));

    let mut report = Vec::new();
    let error = run_channel(wrong_tuple.as_slice(), &mut report, &NoDecoder).unwrap_err();
    assert!(error.to_string().ends_with("stage=tuple"));
    assert!(report.is_empty());
}

#[test]
fn fallback_decoder_uses_the_ascii_space_id() {
    assert_eq!(GraphicDecoder.decode_span(&[220], 1).unwrap(), " ");
    assert!(matches!(
        GraphicDecoder.decode_span(&[154819], 1),
        Err(nacre_text::Error::UndecodableId(154819))
    ));
}

#[test]
fn channel_reports_oversized_claims_and_continues_at_both_band_extremes() {
    for (level, factor, cap) in [(0, 1, 128), (7, 126, 16_128)] {
        let registry = registry_with(|id| id == 0);
        let mut levels = vec![0; 32];
        levels[0] = level;
        let plan = Plan::new(&registry, 2, levels).unwrap();
        let source = jobs(&registry, &plan, SEED);
        let band = source.schedule().bands().last().unwrap();
        let position = band.first();
        let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
        let space = check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID).unwrap();
        let witness = witness(&job, space, &mut BuildUsage::default()).unwrap();

        let cases = [(cap - 1, 0), (cap, 1), (cap + 1, 0), (cap + 1, 1), (cap, 0)];
        let mut request = b"NRI1".to_vec();
        for (index, (len, tested_endpoint)) in cases.into_iter().enumerate() {
            write_channel_job_header(&mut request, index as u32, position, level, factor, 2);
            let mut padded = vec![FIXTURE_SPACE_ID; len - witness.len()];
            padded.extend_from_slice(&witness);
            for endpoint in 0..2 {
                let ids = if endpoint == tested_endpoint {
                    &padded
                } else {
                    &witness
                };
                write_channel_claim(&mut request, Verdict::Pass, ids);
            }
        }

        let mut report = Vec::new();
        run_channel(request.as_slice(), &mut report, &GraphicDecoder).unwrap();
        let report = String::from_utf8(report).unwrap();
        let mut lines = report.lines();
        for (index, (len, tested_endpoint)) in cases.into_iter().enumerate() {
            let coordinate =
                format!("seed={index} family=0 level={level} ordinal=0 position={position}");
            for endpoint in 0..2 {
                let stage = if len > cap && endpoint == tested_endpoint {
                    "history"
                } else {
                    "checked"
                };
                let prefix = format!("{coordinate} endpoint={endpoint} stage={stage} ");
                let line = lines.next().unwrap();
                assert!(line.starts_with(&prefix), "{line}");
                if stage == "history" {
                    assert_eq!(line, format!("{prefix}{:?}", Counters::default()));
                }
            }
            let mismatches = usize::from(len > cap);
            assert_eq!(
                lines.next().unwrap(),
                format!("{coordinate} jobs=1 histories=2 discrepancies={mismatches}")
            );
        }
        assert_eq!(lines.next(), None);
    }
}

#[test]
fn channel_reports_truncated_claims_as_transport_errors() {
    for len in [128u32, 129] {
        let mut request = b"NRI1".to_vec();
        write_channel_job_header(&mut request, 11, STORED, 0, 1, 1);
        write_channel_claim(&mut request, Verdict::Fail, &[END_OF_TEXT]);
        1u8.encode(&mut request); // claimed pass
        len.encode(&mut request);
        request.push(0); // truncated first ID

        let mut report = Vec::new();
        let error = run_channel(request.as_slice(), &mut report, &NoDecoder).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(error.to_string().contains(
            "seed=11 family=0 level=0 ordinal=0 position=1544 endpoint=1 stage=transport"
        ));
        assert!(report.is_empty());
    }
}
