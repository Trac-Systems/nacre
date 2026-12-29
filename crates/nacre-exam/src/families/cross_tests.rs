//! Test-only pipe adapter for the independent Python comparison.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io::{self, Read, Write},
    path::Path,
};

use nacre_codec::{Encode, Hash, HashContext, VarU64, h};
use nacre_rules::{
    ParameterTable,
    outcome::{
        FamilyNotImplemented, GenerationKey, OutcomeDraw, PairedBand, Plan, Registry,
        score_outcomes,
    },
};
use nacre_text::Tokenizer;

use super::{
    BuildUsage, Counters, Error, GENERATED_KIND, Job, JobSource, ResolvedJob, SpaceId, StageUsage,
    Verdict,
    api::test_support::{RuleJobs, base_receipt},
    build, check_tokenizer_mapping, history, witness,
};

const MAX_HISTORY: usize = 16_129;
const MAX_CASES: usize = 16;

type PickTape = BTreeMap<(u8, u32), (u64, u32)>;

thread_local! {
    static PRESCRIBED: RefCell<PickTape> = const { RefCell::new(BTreeMap::new()) };
    static PICK_EXTREME: Cell<Option<bool>> = const { Cell::new(None) };
    static DRAW_BYTES: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

fn record(stream: u8, index: u32, range: u64, pick: u32, word: Hash) {
    DRAW_BYTES.with_borrow_mut(|trace| {
        if let Some(trace) = trace {
            let start = trace.len();
            stream.encode(trace);
            index.encode(trace);
            range.encode(trace);
            pick.encode(trace);
            word.encode(trace);
            debug_assert_eq!(trace.len() - start, 49);
        }
    });
}

struct ObservedJobs(RuleJobs);

impl JobSource for ObservedJobs {
    type Key = GenerationKey;
    type Refusal = FamilyNotImplemented;

    fn resolve(&self, position: u64) -> super::Result<ResolvedJob<Self::Key>, Self> {
        self.0.resolve(position).map_err(|error| match error {
            Error::FamilyNotImplemented(refusal) => Error::FamilyNotImplemented(refusal),
            Error::InvalidRules(message) => Error::InvalidRules(message),
            Error::InvalidCommitment(message) => Error::InvalidCommitment(message),
            Error::PendingDependency(message) => Error::PendingDependency(message),
        })
    }

    fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
        RuleJobs::family_not_implemented(family, generator)
    }

    fn word(key: &Self::Key, stream: u8, index: u32) -> Hash {
        let word = RuleJobs::word(key, stream, index);
        record(stream, index, 0, 0, word);
        word
    }

    fn pick(key: &Self::Key, stream: u8, index: u32, n: u64) -> Result<u32, nacre_codec::Error> {
        let prescribed = PRESCRIBED
            .with_borrow(|tape| (!tape.is_empty()).then(|| tape.get(&(stream, index)).copied()));
        if let Some(entry) = prescribed {
            let Some((population, pick)) = entry else {
                return Err(nacre_codec::Error::InvalidValue(
                    "cross prescribed pick missing",
                ));
            };
            if n != population || u64::from(pick) >= n {
                return Err(nacre_codec::Error::InvalidValue(
                    "cross prescribed pick population",
                ));
            }
            record(stream, index, n, pick, [0; 32]);
            return Ok(pick);
        }
        if let Some(high) = PICK_EXTREME.get() {
            let pick = if high { (n - 1) as u32 } else { 0 };
            record(stream, index, n, pick, [0; 32]);
            return Ok(pick);
        }
        let pick = RuleJobs::pick(key, stream, index, n)?;
        if DRAW_BYTES.with_borrow(Option::is_some) {
            record(stream, index, n, pick, RuleJobs::word(key, stream, index));
        }
        Ok(pick)
    }
}

fn read<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_ids(input: &mut impl Read) -> io::Result<Vec<u32>> {
    let count = u32::from_le_bytes(read(input)?) as usize;
    if count > MAX_HISTORY {
        return Err(io::Error::other("cross history count"));
    }
    (0..count)
        .map(|_| read(input).map(u32::from_le_bytes))
        .collect()
}

fn counted_ids(ids: &[u32], out: &mut Vec<u8>) {
    (ids.len() as u32).encode(out);
    for id in ids {
        id.encode(out);
    }
}

fn packed_stage(stage: StageUsage, out: &mut Vec<u8>) {
    for value in [
        stage.input_ids,
        stage.output_ids,
        stage.decoded_bytes,
        stage.arithmetic_cells,
        stage.scalar_visits as usize,
        stage.turns,
    ] {
        (value as u64).encode(out);
    }
}

fn packed_build(usage: BuildUsage, out: &mut Vec<u8>) {
    (u64::from(usage.draws.words)).encode(out);
    (usage.draws.swap_entries as u64).encode(out);
    packed_stage(usage.stage, out);
}

fn write_packet(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    output.write_all(&(bytes.len() as u32).to_le_bytes())?;
    output.write_all(bytes)?;
    output.flush()
}

struct Panel {
    source: ObservedJobs,
    draw_id: Hash,
    results: Vec<GeneratedResult>,
}

struct GeneratedResult {
    position: u64,
    verdicts: [u8; 2],
    id: Hash,
}

fn panel(input: &mut impl Read, output: &mut impl Write) -> io::Result<Panel> {
    let seed = read(input)?;
    let scale = u32::from_le_bytes(read(input)?);
    let enabled = u32::from_le_bytes(read(input)?);
    let levels: [u8; 32] = read(input)?;
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = enabled & (1 << family.id) != 0;
    }
    let registry = Registry::new(families).map_err(io::Error::other)?;
    let plan = Plan::new(&registry, scale, levels.to_vec()).map_err(io::Error::other)?;
    let base = base_receipt(seed);
    let draw = OutcomeDraw {
        base: base.clone(),
        plan,
    };
    let source = ObservedJobs(
        RuleJobs::new(
            &registry,
            &draw,
            &base,
            &draw.plan,
            &ParameterTable::active(),
            [u128::MAX; 2],
        )
        .map_err(io::Error::other)?,
    );
    let schedule = source.0.schedule();
    let mut bytes = Vec::new();
    schedule.rows().encode(&mut bytes);
    schedule.score_bytes().encode(&mut bytes);
    (schedule.bands().len() as u32).encode(&mut bytes);
    for band in schedule.bands() {
        band.family().id.encode(&mut bytes);
        band.level().encode(&mut bytes);
        band.factor().encode(&mut bytes);
        band.quota().encode(&mut bytes);
        band.first().encode(&mut bytes);
    }
    let extension = registry.encode_extension().map_err(io::Error::other)?;
    VarU64(extension.len() as u64).encode(&mut bytes);
    bytes.extend(extension);
    let draw_id = draw.hash();
    draw_id.encode(&mut bytes);
    draw.encode(&mut bytes);
    write_packet(output, &bytes)?;
    Ok(Panel {
        source,
        draw_id,
        results: Vec::new(),
    })
}

fn result_class(result: super::Result<Verdict, ObservedJobs>, expected: Verdict) -> u8 {
    match result {
        Ok(Verdict::Fail) => 0,
        Ok(Verdict::Pass) => 1,
        Err(Error::InvalidCommitment("generated verdict")) => u8::from(expected == Verdict::Fail),
        Err(Error::InvalidCommitment("generated history shape")) => 2,
        Err(Error::InvalidCommitment("truncated generated history")) => 3,
        Err(Error::InvalidCommitment("extended generated history")) => 4,
        Err(Error::InvalidRules(_)) => 5,
        Err(_) => 6,
    }
}

// Capture scripted IDs from the actual causal prefix between emitted IDs.
fn call_replies(job: &Job<ObservedJobs>, tokenizer: &Tokenizer, ids: &[u32]) -> Vec<u32> {
    let mut index = 0;
    let mut end = 0;
    let mut replies = Vec::new();
    let _ = history::greedy(
        job,
        tokenizer,
        |prefix| {
            if index != 0 && end < prefix.len() {
                replies.push(index as u32);
                replies.push((prefix.len() - end) as u32);
                replies.extend_from_slice(&prefix[end..]);
            }
            let id = ids
                .get(index)
                .copied()
                .ok_or(Error::InvalidCommitment("missing causal ID"))?;
            index += 1;
            end = prefix.len() + 1;
            Ok(id)
        },
        &mut Counters::default(),
    );
    replies
}

fn item_result(position: u64, ordinal: u32, endpoints: &[(u8, &[u32]); 2]) -> Vec<u8> {
    let mut bytes = Vec::new();
    1u64.encode(&mut bytes); // regular comparison index
    position.encode(&mut bytes);
    GENERATED_KIND.encode(&mut bytes);
    ordinal.encode(&mut bytes);
    for (verdict, _) in endpoints {
        (u64::from(*verdict) << 32).encode(&mut bytes);
        0u8.encode(&mut bytes); // empty ScoreRow checks
    }
    for (_, ids) in endpoints {
        VarU64(ids.len() as u64).encode(&mut bytes);
        for id in *ids {
            id.encode(&mut bytes);
        }
    }
    bytes
}

fn job(
    input: &mut impl Read,
    output: &mut impl Write,
    panel: &mut Panel,
    tokenizer: &Tokenizer,
    space: SpaceId,
) -> io::Result<()> {
    let position = u64::from_le_bytes(read(input)?);
    let ordinal = u32::from_le_bytes(read(input)?);
    let Ok(job) = Job::validate(&panel.source, position, GENERATED_KIND, ordinal) else {
        return write_packet(output, &[0]);
    };
    let mut usage = BuildUsage::default();
    DRAW_BYTES.with_borrow_mut(|trace| *trace = Some(Vec::new()));
    let built = build(&job, &mut usage);
    let draws = DRAW_BYTES.with_borrow_mut(|trace| trace.take().unwrap());
    let Ok((prompt, _)) = built else {
        return write_packet(output, &[2]);
    };
    let Ok(answer) = witness(&job, space, &mut BuildUsage::default()) else {
        return write_packet(output, &[3]);
    };
    let meta = job.resolved();
    let mut bytes = vec![1];
    // 05's generation preimage prefix. Each trace record gives the actual
    // stream and index suffix, indexed word, range and chosen value.
    meta.generator.encode(&mut bytes);
    meta.seed.encode(&mut bytes);
    meta.family.encode(&mut bytes);
    meta.level.encode(&mut bytes);
    meta.ordinal.encode(&mut bytes);
    meta.factor.encode(&mut bytes);
    for count in [
        meta.reservations.input.ids(),
        meta.reservations.output_ids,
        meta.reservations.decoded_bytes,
    ] {
        (count as u64).encode(&mut bytes);
    }
    meta.reservations.build_work.encode(&mut bytes);
    meta.reservations.check_work.encode(&mut bytes);
    packed_build(usage, &mut bytes);
    counted_ids(&answer, &mut bytes);
    counted_ids(&prompt, &mut bytes);
    bytes.extend(draws);
    write_packet(output, &bytes)?;
    drop(bytes);

    let count = usize::from(read::<1>(input)?[0]);
    if !(2..=MAX_CASES).contains(&count) {
        return Err(io::Error::other("cross case count"));
    }
    let mut endpoints = Vec::new();
    let mut bytes = Vec::new();
    for case in 0..count {
        let expected = if read::<1>(input)?[0] == 1 {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        let ids = read_ids(input)?;
        let mut counters = Counters::default();
        let verdict = result_class(
            history::replay(&job, tokenizer, &ids, expected, &mut counters),
            expected,
        );
        verdict.encode(&mut bytes);
        packed_build(counters.build, &mut bytes);
        packed_stage(counters.check, &mut bytes);
        let replies =
            if meta.family == 2 && !ids.is_empty() && ids.len() <= meta.reservations.output_ids {
                call_replies(&job, tokenizer, &ids)
            } else {
                Vec::new()
            };
        counted_ids(&replies, &mut bytes);
        if case < 2 {
            endpoints.push((verdict, ids));
        } else if case == 2 && meta.family % 3 < 2 {
            endpoints[usize::from(meta.family.is_multiple_of(3))] = (verdict, ids);
        }
    }
    let endpoints: [(u8, Vec<u32>); 2] = endpoints.try_into().ok().unwrap();
    let item = item_result(
        position,
        ordinal,
        &endpoints
            .each_ref()
            .map(|(value, ids)| (*value, ids.as_slice())),
    );
    (item.len() as u32).encode(&mut bytes);
    bytes.extend(&item);
    let id = result_id(panel.draw_id, &item);
    id.encode(&mut bytes);
    panel.results.push(GeneratedResult {
        position,
        verdicts: endpoints.map(|(verdict, _)| verdict),
        id,
    });
    write_packet(output, &bytes)
}

#[test]
#[ignore = "binary pipe driven by nacre_ref.families.cross"]
fn cross_channel() -> io::Result<()> {
    let path = std::env::var_os("NACRE_NOTATION_TOKENIZER")
        .ok_or_else(|| io::Error::other("set NACRE_NOTATION_TOKENIZER"))?;
    let tokenizer = Tokenizer::load(Path::new(&path)).map_err(io::Error::other)?;
    let space = check_tokenizer_mapping(&tokenizer, 220).map_err(io::Error::other)?;
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    output.write_all(b"\nNACRE-D24-CROSS-1\n")?;
    output.flush()?;
    let mut current = None;
    loop {
        match read::<1>(&mut input)?[0] {
            b'P' => current = Some(panel(&mut input, &mut output)?),
            b'J' => job(
                &mut input,
                &mut output,
                current
                    .as_mut()
                    .ok_or_else(|| io::Error::other("cross panel missing"))?,
                &tokenizer,
                space,
            )?,
            mode @ (b'E' | b'F') => {
                if mode == b'F' {
                    let tape = read_tape(&mut input)?;
                    PRESCRIBED.with_borrow_mut(|current| *current = tape);
                } else {
                    let extreme = read::<1>(&mut input)?[0];
                    if extreme > 1 {
                        return Err(io::Error::other("cross pick endpoint"));
                    }
                    PICK_EXTREME.set(Some(extreme != 0));
                }
                let result = job(
                    &mut input,
                    &mut output,
                    current
                        .as_mut()
                        .ok_or_else(|| io::Error::other("cross panel missing"))?,
                    &tokenizer,
                    space,
                );
                PICK_EXTREME.set(None);
                PRESCRIBED.with_borrow_mut(PickTape::clear);
                result?;
            }
            b'W' => indexed_word(&mut input, &mut output)?,
            b'S' => panel_results(
                &mut output,
                current
                    .as_ref()
                    .ok_or_else(|| io::Error::other("cross panel missing"))?,
            )?,
            b'D' => {
                let (draw, _) = archived_delay_draw();
                let mut wire = draw.hash().encode_to_vec();
                draw.encode(&mut wire);
                write_packet(&mut output, &wire)?;
            }
            b'Q' => return Ok(()),
            _ => return Err(io::Error::other("cross request")),
        }
    }
}

fn release_layout() -> nacre_model::Config {
    use nacre_model::{
        AttentionKind, AttentionShape, Config, ExpertSlot, FeedForward, LayerConfig,
    };

    // 01 release sizes on the Nacre layout rules, including the MTP owner.
    let mut config = Config::nacre();
    config.h = 4096;
    config.n = 45;
    let slots: Vec<_> = (0..288)
        .map(|id| ExpertSlot { id, enabled: true })
        .collect();
    let layer = |i| {
        let sparse = i == config.n || i % 4 == 3;
        let (attention, shape) = if sparse {
            (
                AttentionKind::Sparse,
                AttentionShape::Sparse {
                    a: 64,
                    u: 256,
                    w: 256,
                    q: 1536,
                    k: 512,
                    j: 32,
                    i: 128,
                },
            )
        } else {
            (
                AttentionKind::Linear,
                AttentionShape::Linear { b: 64, c: 128 },
            )
        };
        let feed_forward = if i < 3 {
            FeedForward::Dense { width: 12288 }
        } else {
            FeedForward::Moe {
                width: 2048,
                slots: slots.clone(),
            }
        };
        LayerConfig {
            attention,
            shape,
            feed_forward,
            h: 4096,
            bypass: false,
        }
    };
    let layers = (0..config.n).map(&layer).collect();
    config.mtp = layer(config.n);
    config.layers = layers;
    config
}

#[test]
fn packing_table_uses_the_frozen_price_and_schedule() {
    use nacre_model::Config;
    use nacre_rules::outcome::Price;

    let launch = Config::nacre();
    let release = release_layout();
    assert_eq!(release.parameter_counts().unwrap().total, 320_759_404_382);
    let registry = super::api::test_support::shadow_registry();
    let rows = [
        (&launch, 0, 0, 0, 1544, 15756, 145840, 131437182843904, 1),
        (&launch, 1, 0, 3, 2104, 20796, 743360, 1282446778629120, 3),
        (&launch, 2, 0, 4, 2664, 25836, 1340880, 2433456374414336, 3),
        (&launch, 2, 1, 5, 2664, 25836, 1914320, 3610961153686528, 5),
        (&launch, 4, 2, 7, 3784, 35916, 5976560, 11919893527919616, 6),
        (
            &launch,
            8,
            3,
            10,
            6024,
            56076,
            20982320,
            43019998952946688,
            16,
        ),
        (
            &launch,
            32,
            5,
            15,
            19464,
            177037,
            303692720,
            661903366334970880,
            34,
        ),
        (
            &launch,
            8192,
            7,
            34,
            4589064,
            41303438,
            298496309680,
            773921170243569843200,
            15981,
        ),
        (
            &release,
            1,
            0,
            9,
            2104,
            20796,
            743360,
            107503534384910080,
            2,
        ),
        (
            &release,
            2,
            1,
            11,
            2664,
            25836,
            1914320,
            294376662773796608,
            4,
        ),
    ];
    for (config, scale, level, exponent, positions, scores, bytes, work, slots) in rows {
        let schedule = Plan::new(&registry, scale, vec![level; 32])
            .unwrap()
            .schedule(&registry)
            .unwrap();
        let price = Price::new(
            config,
            config.service_work().unwrap(),
            65536,
            720000000000000,
            exponent,
        )
        .unwrap();
        let panel = price.panel(&schedule).unwrap();
        assert_eq!(
            (
                schedule.rows(),
                schedule.score_bytes(),
                panel.comparison_bytes,
                panel.work,
                price.slots(panel).unwrap()
            ),
            (positions, scores, bytes, work, slots),
            "scale {scale}, level {level}, exponent {exponent}"
        );
    }
}

fn archived_delay_draw() -> (OutcomeDraw, Registry) {
    use nacre_codec::Decode;
    use nacre_order::{DelayProof, DrawInput, OrderParameters};
    use nacre_replay::{Stage, Traces, parse_hash};
    use nacre_rules::trials::{
        TrainingContext, TrialDraw, TrialError, TrialParameters, verify_trial_draw,
    };

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    // Check the committed trace against its own definitions and genesis.
    let genesis =
        parse_hash("f8807b0bdb9498ba60cbb21cddb7e8288a04bd9054b3b0f99fd62f434b8c4938").unwrap();
    let traces = Traces::load_archived(repo, genesis).unwrap();
    let stage = Stage::MainOne;
    let landing = traces.file(stage).blocks().last().unwrap();
    let summary = &landing.summary["improvement"];
    let claim_hash = |name| parse_hash(summary[name].as_str().unwrap()).unwrap();
    let parameters = OrderParameters::private_tiny();
    let delay_record = traces
        .get(stage, "DelayProof", &claim_hash("delay"))
        .unwrap();
    let proof = DelayProof::decode_with(delay_record.wire(), &parameters).unwrap();
    let input_id = parse_hash(delay_record.inputs()["initial"].as_str().unwrap()).unwrap();
    let input_record = traces.get(stage, "DrawInput", &input_id).unwrap();
    let input = DrawInput::decode_exact(input_record.wire()).unwrap();
    let heights = TrialParameters::default().opening(1).unwrap();
    let checked = traces.block(stage, heights.draw_input).unwrap().id;
    let context = TrainingContext {
        net: (input.network, input.fork),
        anchor: claim_hash("anchor"),
        start: heights.start,
        trial: 0,
    };
    let base = crate::DrawReceipt::decode_exact(
        traces
            .get(stage, "Draw", &claim_hash("draw"))
            .unwrap()
            .wire(),
    )
    .unwrap();
    assert_eq!(landing.height, heights.landing);
    assert_eq!(input.s, heights.draw_input);
    assert_eq!(input.block_id, checked);
    assert_eq!(claim_hash("draw_block"), checked);
    let claim = TrialDraw {
        context,
        input_height: heights.draw_input,
        input_block: checked,
        seed: claim_hash("seed"),
        view: claim_hash("view"),
        draw: claim_hash("draw"),
    };
    let verify = |claim, through, block| {
        verify_trial_draw(
            heights,
            context,
            through,
            block,
            claim,
            |(network, fork), s, block_id| {
                proof
                    .verify(
                        &DrawInput {
                            network,
                            fork,
                            s,
                            block_id,
                        },
                        &parameters,
                    )
                    .map(|seed| seed.hash())
                    .map_err(|_| TrialError::Delay)
            },
            |seed| {
                if seed == base.seed {
                    Ok((base.pool, base.hash()))
                } else {
                    Err(TrialError::Draw)
                }
            },
        )
    };
    assert_eq!(verify(claim, heights.buried, Some(checked)), Ok(()));
    assert_eq!(
        verify(claim, heights.buried - 1, Some(checked)),
        Err(TrialError::Pending)
    );
    assert_eq!(
        verify(claim, heights.buried, None),
        Err(TrialError::Pending)
    );
    assert_eq!(
        verify(claim, heights.buried, Some([17; 32])),
        Err(TrialError::Draw)
    );
    assert_eq!(
        verify(
            TrialDraw {
                seed: [18; 32],
                ..claim
            },
            heights.buried,
            Some(checked)
        ),
        Err(TrialError::Delay)
    );
    assert_eq!(
        verify(
            TrialDraw {
                draw: [19; 32],
                ..claim
            },
            heights.buried,
            Some(checked)
        ),
        Err(TrialError::Draw)
    );
    let registry = super::api::test_support::shadow_registry();
    let plan = Plan::new(&registry, 1, vec![0; 32]).unwrap();
    let draw = OutcomeDraw { base, plan };
    let source = RuleJobs::new(
        &registry,
        &draw,
        &draw.base,
        &draw.plan,
        &ParameterTable::active(),
        [u128::MAX; 2],
    )
    .unwrap();
    assert_eq!(
        Job::validate(&source, 1544, GENERATED_KIND, 0)
            .unwrap()
            .resolved()
            .seed,
        claim.seed
    );
    (draw, registry)
}

#[test]
fn archived_delay_binds_the_generated_draw() {
    let (draw, registry) = archived_delay_draw();
    assert_eq!(
        OutcomeDraw::decode_exact(&draw.encode_to_vec(), &registry).unwrap(),
        draw
    );
}

fn result_id(draw: Hash, item: &[u8]) -> Hash {
    let mut preimage = 3u16.encode_to_vec();
    draw.encode(&mut preimage);
    [21u8; 32].encode(&mut preimage);
    [22u8; 32].encode(&mut preimage);
    preimage.extend_from_slice(item);
    h(HashContext::ExamResult, &preimage)
}

fn score_row(value: u64, checks: u8, out: &mut Vec<u8>) {
    value.encode(out);
    checks.encode(out);
    for _ in 0..checks {
        0u64.encode(out);
    }
}

fn stored_panel(draw_id: Hash) -> (Vec<Hash>, Vec<u8>) {
    // All stored endpoints use identical, shape-correct wire fixtures.
    let mut position = 0u64;
    let mut ids = Vec::new();
    let mut scores = Vec::new();
    for (kind, quota) in crate::QUOTAS.into_iter().enumerate() {
        let checks = match kind {
            9 | 15 => 1,
            16 => 2,
            _ => 0,
        };
        for ordinal in 0..quota {
            score_row(0, checks, &mut scores);
            let mut item = 1u64.encode_to_vec();
            position.encode(&mut item);
            (kind as u8).encode(&mut item);
            ordinal.encode(&mut item);
            score_row(0, checks, &mut item);
            score_row(0, checks, &mut item);
            if kind >= 17 {
                for _ in 0..2 {
                    1u8.encode(&mut item);
                    nacre_text::END_OF_TEXT.encode(&mut item);
                }
            }
            ids.push(result_id(draw_id, &item));
            position += 1;
        }
    }
    (ids, scores)
}

fn panel_results(output: &mut impl Write, panel: &Panel) -> io::Result<()> {
    let schedule = panel.source.0.schedule();
    let stored = crate::DRAW_ROWS as u64;
    let complete = panel.results.len() as u64 + stored == schedule.rows()
        && panel.results.iter().zip(stored..).all(|(item, position)| {
            item.position == position && item.verdicts.iter().all(|&value| value <= 1)
        });
    if !complete {
        return write_packet(output, &[0]);
    }

    let (stored_ids, stored_scores) = stored_panel(panel.draw_id);
    let root = nacre_codec::merkle_root_iter(
        stored_ids
            .into_iter()
            .chain(panel.results.iter().map(|item| item.id)),
    );
    let mut wire = vec![1];
    root.encode(&mut wire);
    let mut counts = Vec::new();
    for band in schedule.bands() {
        let start = (band.first() - stored) as usize;
        let mut count = PairedBand::default();
        for item in &panel.results[start..start + band.quota() as usize] {
            match item.verdicts {
                [0, 1] => count.wins += 1,
                [1, 0] => count.losses += 1,
                [1, 1] => count.both_pass += 1,
                _ => {}
            }
        }
        counts.push(count);
    }
    let result = score_outcomes(schedule, [0; 2], 0, &counts).map_err(io::Error::other)?;
    for value in [result.before, result.after, result.gain()] {
        wire.extend_from_slice(&value.to_le_bytes());
    }
    result.standard_error.encode(&mut wire);
    u8::from(result.guards_pass).encode(&mut wire);
    for (endpoint, model) in [[21u8; 32], [22u8; 32]].into_iter().enumerate() {
        2u16.encode(&mut wire);
        panel.draw_id.encode(&mut wire);
        model.encode(&mut wire);
        VarU64(schedule.rows()).encode(&mut wire);
        wire.extend_from_slice(&stored_scores);
        for item in &panel.results {
            score_row(u64::from(item.verdicts[endpoint]) << 32, 0, &mut wire);
        }
    }
    write_packet(output, &wire)
}

fn indexed_word(input: &mut impl Read, output: &mut impl Write) -> io::Result<()> {
    let key = GenerationKey {
        generator: u16::from_le_bytes(read(input)?),
        seed: read(input)?,
        family: u64::from_le_bytes(read(input)?),
        level: read::<1>(input)?[0],
        ordinal: u32::from_le_bytes(read(input)?),
    };
    let stream = read::<1>(input)?[0];
    let index = u32::from_le_bytes(read(input)?);
    let population = u64::from_le_bytes(read(input)?);
    let mut reply = key
        .word(stream, index)
        .map_err(io::Error::other)?
        .encode_to_vec();
    key.pick(stream, index, population)
        .map_err(io::Error::other)?
        .encode(&mut reply);
    write_packet(output, &reply)
}

fn read_tape(input: &mut impl Read) -> io::Result<PickTape> {
    let count = u32::from_le_bytes(read(input)?);
    if !(1..=1 << 17).contains(&count) {
        return Err(io::Error::other("cross prescribed pick count"));
    }
    let mut tape = PickTape::new();
    for _ in 0..count {
        let stream = read::<1>(input)?[0];
        let index = u32::from_le_bytes(read(input)?);
        let population = u64::from_le_bytes(read(input)?);
        let pick = u32::from_le_bytes(read(input)?);
        if u64::from(pick) >= population
            || population > 1 << 32
            || tape.insert((stream, index), (population, pick)).is_some()
        {
            return Err(io::Error::other("cross prescribed pick"));
        }
    }
    Ok(tape)
}
