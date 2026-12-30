//! Node conformance for generated job families (03:713–785, 05:891–924,1303–1415,
//! 1648–1663, 15:367–412,531–583).
//!
//! Each test starts the independent Python reference and exchanges job
//! inputs and results with it over a pipe.
//! Prompts, picks, witnesses, replies and checker state are compared in
//! memory only and never written anywhere.
//!
//! Rust uses R-I through its public build, replay and Greedy APIs and the
//! node's own history verifier, row codec and column scan. Python uses P-I,
//! `node_rows` and `node_jobs`. Each side encodes rows with its own node
//! codec and reads the other's.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::OnceLock,
};

use nacre_codec::{
    Decode, Encode, Hash, HashContext, List, SortedSet,
    exam::{DrawReceipt, QUOTAS, Row},
    h, merkle_root_iter,
};
use nacre_exam::{
    Check, Guard,
    families::{
        self, BuildUsage, Counters, GENERATED_KIND, InputLimit, JobSource, Reservations,
        ResolvedJob, StageUsage, Verdict, WorkLimits,
    },
};
use nacre_rules::outcome::{
    FamilyClass, FamilyNotImplemented, GenerationKey, OutcomeDraw, Plan, Registry, Schedule,
};
use nacre_scorer::{
    F, Mode, Sequence,
    cost::{OUTCOME_BUILD, OUTCOME_CHECK},
};
use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, Tokenizer, VOCAB_SIZE};

use crate::node::{
    capacity::MemoryAllowance,
    policy1::{
        columns,
        history::HistoryVerifier,
        row::{ItemWriter, RowLayout},
    },
    scoring::Job,
};
use crate::{BlockVersion, ComparisonShape};

const STORED: u64 = nacre_exam::DRAW_ROWS as u64;
const FIRST_GUARD: u64 = STORED - 32;
const ORDINALS: [u32; STORED as usize] = [0; STORED as usize];
const ALL: u32 = u32::MAX;
const SEEDS: [Hash; 3] = [[0; 32], [0xff; 32], counting()];
const MODELS: [Hash; 3] = [[0x21; 32], [0x22; 32], [0x23; 32]];
const BANNER: &[u8] = b"\nNACRE-X1-JOBS-1\n";
const NONE_U32: u32 = u32::MAX;
/// The sweep histories: no thinking close, then the answer "0".
const SWEEP_A: [u32; 1] = [END_OF_TEXT];
const SWEEP_B: [u32; 3] = [THINK_CLOSE, 15, END_OF_TEXT];

// Result classes shared with the Python end, named by the deciding layer.
const FAIL: u8 = 0;
const PASS: u8 = 1;
const VERDICT: u8 = 2;
const SHAPE: u8 = 3;
const TRUNCATED: u8 = 4;
const EXTENDED: u8 = 5;
const RULES: u8 = 6;
const PENDING: u8 = 7;
const UNSUPPORTED: u8 = 8;
const OTHER: u8 = 9;

/// First and last seed byte: 00..00, ff..ff or 00..1f.
fn label(seed: &Hash) -> String {
    format!("{:02x}..{:02x}", seed[0], seed[31])
}

const fn counting() -> Hash {
    let mut seed = [0; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = i as u8;
        i += 1;
    }
    seed
}

fn tokenizer_dir() -> PathBuf {
    std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
        .map(PathBuf::from)
        .expect("set NACRE_TEXT_TOKENIZER_DIR")
}

fn tokenizer() -> &'static Tokenizer {
    static TOKENIZER: OnceLock<Tokenizer> = OnceLock::new();
    TOKENIZER.get_or_init(|| Tokenizer::load(tokenizer_dir()).expect("load pinned tokenizer"))
}

// ---------------------------------------------------------------------
// The pipe to the Python end.

struct Python {
    child: Child,
    input: BufWriter<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Python {
    fn start() -> Self {
        let reference = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../reference/py");
        let python = std::env::var_os("NACRE_TEST_PYTHON").unwrap_or_else(|| "python3".into());
        let mut child = Command::new(python)
            .arg("-B")
            .arg(reference.join("cross_node_jobs.py"))
            .arg("--tokenizer")
            .arg(tokenizer_dir().join("tokenizer.json"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("start the Python end (set NACRE_TEST_PYTHON)");
        let input = BufWriter::new(child.stdin.take().unwrap());
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut banner = Vec::new();
        while !banner.ends_with(BANNER) {
            let read = output.read_until(b'\n', &mut banner).unwrap();
            assert!(read != 0, "Python end exited before its banner");
        }
        Self {
            child,
            input,
            output,
        }
    }

    fn call(&mut self, request: &[u8]) -> Vec<u8> {
        self.input.write_all(request).unwrap();
        self.input.flush().unwrap();
        let mut length = [0; 4];
        self.output
            .read_exact(&mut length)
            .expect("Python end failed; see its stderr");
        let mut reply = vec![0; u32::from_le_bytes(length) as usize];
        self.output.read_exact(&mut reply).unwrap();
        reply
    }
}

impl Drop for Python {
    fn drop(&mut self) {
        let _ = self.input.write_all(b"Q");
        let _ = self.input.flush();
        let _ = self.child.wait();
    }
}

/// A bounded little-endian cursor over one reply.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self(raw)
    }

    fn take(&mut self, count: usize) -> &'a [u8] {
        assert!(count <= self.0.len(), "short Python reply");
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        head
    }

    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.take(2).try_into().unwrap())
    }

    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }

    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }

    fn u128(&mut self) -> u128 {
        u128::from_le_bytes(self.take(16).try_into().unwrap())
    }

    fn hash(&mut self) -> Hash {
        self.take(32).try_into().unwrap()
    }

    fn counted(&mut self) -> &'a [u8] {
        let length = self.u32() as usize;
        self.take(length)
    }

    fn ids(&mut self) -> Vec<u32> {
        let count = self.u32() as usize;
        self.take(4 * count)
            .as_chunks::<4>()
            .0
            .iter()
            .map(|id| u32::from_le_bytes(*id))
            .collect()
    }

    fn finish(self) {
        assert!(self.0.is_empty(), "{} trailing reply bytes", self.0.len());
    }
}

fn ids_bytes(ids: &[u32], out: &mut Vec<u8>) {
    (ids.len() as u32).encode(out);
    for id in ids {
        id.encode(out);
    }
}

/// The first offset where two sequences differ, including a length change.
fn first_difference<T: PartialEq>(left: &[T], right: &[T]) -> Option<usize> {
    left.iter()
        .zip(right)
        .position(|(a, b)| a != b)
        .or_else(|| (left.len() != right.len()).then(|| left.len().min(right.len())))
}

// ---------------------------------------------------------------------
// The registry, Plan, Draw 2 and recorded job source on the Rust side.

fn registry(enabled: u32) -> Registry {
    let mut families = Registry::launch().families().to_vec();
    for family in &mut families {
        family.enabled = enabled >> family.id & 1 == 1;
    }
    Registry::new(families).unwrap()
}

/// A shape-valid synthetic base receipt with distinct row hashes.
fn base_receipt(seed: Hash, pool: Hash) -> DrawReceipt {
    let mut rows = Vec::new();
    for (kind, quota) in QUOTAS.into_iter().enumerate() {
        for i in 0..quota {
            let mut family = [0; 32];
            family[..8].copy_from_slice(&(rows.len() as u64).to_le_bytes());
            family[8..16].copy_from_slice(&seed[..8]);
            let mut problem = family;
            problem[31] = 1;
            rows.push(Row {
                kind: kind as u8,
                i,
                family,
                problem,
                start: 0,
            });
        }
    }
    DrawReceipt {
        seed,
        pool,
        rows: List::new(rows).unwrap(),
    }
}

struct Setup {
    seed: Hash,
    enabled: u32,
    levels: [u8; 32],
    plan: Plan,
    schedule: Schedule,
    draw: OutcomeDraw,
    draw_id: Hash,
}

impl Setup {
    fn new(seed: Hash, scale: u32, enabled: u32, levels: [u8; 32]) -> Self {
        let registry = registry(enabled);
        let plan = Plan::new(&registry, scale, levels.to_vec()).unwrap();
        let schedule = plan.schedule(&registry).unwrap();
        let draw = OutcomeDraw {
            base: base_receipt(seed, [0x5a; 32]),
            plan: plan.clone(),
        };
        let draw_id = draw.hash();
        Self {
            seed,
            enabled,
            levels,
            plan,
            schedule,
            draw,
            draw_id,
        }
    }

    fn source(&self) -> NodeJobs<'_> {
        NodeJobs {
            seed: self.seed,
            schedule: &self.schedule,
        }
    }

    fn layout(&self) -> RowLayout<'_> {
        RowLayout::new(BlockVersion::Active, Some(&self.schedule), &ORDINALS).unwrap()
    }

    /// Send the panel to Python and require the same schedule, Plan and Draw.
    fn open(&self, python: &mut Python) {
        let mut request = vec![b'P'];
        request.extend(self.seed);
        self.plan.scale().encode(&mut request);
        self.enabled.encode(&mut request);
        request.extend(self.levels);
        let base = self.draw.base.encode_to_vec();
        (base.len() as u32).encode(&mut request);
        request.extend(base);
        for model in MODELS {
            request.extend(model);
        }
        let reply = python.call(&request);
        let mut wire = Wire::new(&reply);
        assert_eq!(wire.u64(), self.schedule.rows(), "schedule rows");
        assert_eq!(wire.u64(), self.schedule.score_bytes(), "Scores bytes");
        assert_eq!(
            wire.u32() as usize,
            self.schedule.bands().len(),
            "band count"
        );
        for band in self.schedule.bands() {
            let family = band.family();
            let observed = (
                wire.u64(),
                wire.u16(),
                wire.u8(),
                wire.u8(),
                wire.u16(),
                wire.u32(),
                wire.u64(),
                wire.u32() as usize,
                wire.u32() as usize,
                wire.u32() as usize,
            );
            let expected = (
                family.id,
                family.generator,
                u8::from(family.class == FamilyClass::Retrieval),
                band.level(),
                band.factor(),
                band.quota(),
                band.first(),
                band.input_ids(),
                band.output_ids(),
                band.decoded_bytes(),
            );
            assert_eq!(observed, expected, "band {}/{}", family.id, band.level());
        }
        assert_eq!(wire.counted(), self.plan.encode_to_vec(), "Plan bytes");
        assert_eq!(wire.hash(), self.draw_id, "Draw 2 ID");
        assert_eq!(wire.counted(), self.draw.encode_to_vec(), "Draw 2 bytes");
        wire.finish();
    }
}

thread_local! {
    static TAPE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
}

fn record(stream: u8, index: u32, range: u64, value: u32) {
    TAPE.with_borrow_mut(|tape| {
        if let Some(tape) = tape {
            stream.encode(tape);
            index.encode(tape);
            range.encode(tape);
            value.encode(tape);
        }
    });
}

/// The node's resolution of a frozen schedule position, as in the private
/// `D/history.rs` adapter, with every indexed word and pick recorded. Every
/// history this source checks is also checked by the node verifier itself.
struct NodeJobs<'a> {
    seed: Hash,
    schedule: &'a Schedule,
}

impl JobSource for NodeJobs<'_> {
    type Key = GenerationKey;
    type Refusal = FamilyNotImplemented;

    fn resolve(&self, position: u64) -> families::Result<ResolvedJob<GenerationKey>, Self> {
        let key = self
            .schedule
            .job(self.seed, position)
            .map_err(|_| families::Error::InvalidCommitment("generated position"))?;
        let bands = self.schedule.bands();
        let band = bands[bands.partition_point(|band| band.first() <= position) - 1];
        let input = match band.family().class {
            FamilyClass::Short => InputLimit::AtMost(band.input_ids()),
            FamilyClass::Retrieval => InputLimit::Exact(band.input_ids()),
        };
        let factor = band.factor();
        Ok(ResolvedJob {
            key,
            seed: key.seed,
            family: key.family,
            generator: key.generator,
            level: key.level,
            factor,
            ordinal: key.ordinal,
            reservations: Reservations {
                input,
                output_ids: band.output_ids(),
                decoded_bytes: band.decoded_bytes(),
                build_work: OUTCOME_BUILD * u128::from(factor),
                check_work: OUTCOME_CHECK * u128::from(factor),
            },
        })
    }

    fn family_not_implemented(id: u64, generator: u16) -> FamilyNotImplemented {
        FamilyNotImplemented { id, generator }
    }

    fn word(key: &GenerationKey, stream: u8, index: u32) -> Hash {
        record(stream, index, 0, 0);
        key.word(stream, index).expect("validated schedule level")
    }

    fn pick(
        key: &GenerationKey,
        stream: u8,
        index: u32,
        n: u64,
    ) -> std::result::Result<u32, nacre_codec::Error> {
        let pick = key.pick(stream, index, n)?;
        record(stream, index, n, pick);
        Ok(pick)
    }
}

type NodeJob<'a> = families::Job<NodeJobs<'a>>;

fn validate<'a>(setup: &'a Setup, source: &'a NodeJobs<'a>, position: u64) -> NodeJob<'a> {
    let ordinal = setup.schedule.job(setup.seed, position).unwrap().ordinal;
    families::Job::validate(source, position, GENERATED_KIND, ordinal).unwrap()
}

/// Build once with the tape recorder and return prompt, usage and tape.
fn recorded_build(job: &NodeJob<'_>) -> (Vec<u32>, BuildUsage, Vec<u8>) {
    let mut usage = BuildUsage::default();
    TAPE.with_borrow_mut(|tape| *tape = Some(Vec::new()));
    let built = families::build(job, &mut usage).map(|(prompt, _)| prompt);
    let tape = TAPE.with_borrow_mut(|tape| tape.take().unwrap());
    (built.expect("R-I build"), usage, tape)
}

fn class(result: &families::Result<Verdict, NodeJobs<'_>>) -> u8 {
    match result {
        Ok(Verdict::Fail) => FAIL,
        Ok(Verdict::Pass) => PASS,
        Err(families::Error::InvalidCommitment("generated verdict")) => VERDICT,
        Err(families::Error::InvalidCommitment("generated history shape")) => SHAPE,
        Err(families::Error::InvalidCommitment("truncated generated history")) => TRUNCATED,
        Err(families::Error::InvalidCommitment("extended generated history")) => EXTENDED,
        Err(families::Error::InvalidRules(_)) => RULES,
        Err(families::Error::PendingDependency(_)) => PENDING,
        Err(families::Error::FamilyNotImplemented(_)) => UNSUPPORTED,
        Err(families::Error::InvalidCommitment(_)) => OTHER,
    }
}

/// R-I replay of one claim, then the IDs it consumed after the prompt,
/// including scripted replies, by forcing the claim through Greedy.
fn rust_check(
    job: &NodeJob<'_>,
    prompt: Option<usize>,
    ids: &[u32],
    claimed: Verdict,
) -> (u8, Counters, Vec<u32>) {
    let mut counters = Counters::default();
    let result = families::history::replay(job, tokenizer(), ids, claimed, &mut counters);
    let outcome = class(&result);
    let mut consumed = Vec::new();
    if let Some(prompt) = prompt.filter(|_| outcome != SHAPE) {
        let mut index = 0;
        let _ = families::history::greedy(
            job,
            tokenizer(),
            |prefix| {
                let id = *ids
                    .get(index)
                    .ok_or(families::Error::InvalidCommitment("x1 forced history"))?;
                index += 1;
                consumed.clear();
                consumed.extend_from_slice(&prefix[prompt..]);
                consumed.push(id);
                Ok(id)
            },
            &mut Counters::default(),
        );
    }
    (outcome, counters, consumed)
}

/// P-I counters in the channel order: words, swap entries, arithmetic
/// cells, scalar visits, input, output, decoded bytes and turns.
fn python_counters(wire: &mut Wire<'_>) -> [u64; 8] {
    std::array::from_fn(|_| wire.u64())
}

fn stage_counters(draws: Option<(u32, usize)>, stage: StageUsage) -> [u64; 8] {
    let (words, swaps) = draws.unwrap_or_default();
    [
        u64::from(words),
        swaps as u64,
        stage.arithmetic_cells as u64,
        u64::from(stage.scalar_visits),
        stage.input_ids as u64,
        stage.output_ids as u64,
        stage.decoded_bytes as u64,
        stage.turns as u64,
    ]
}

/// 05's input bounds per family, including scripted replies.
fn input_bound(family: u64, level: u8, factor: u16) -> usize {
    let (f, p) = (usize::from(factor), 3 + usize::from(level));
    match family {
        0 => 7 + 80 * f,
        1 => 10 + (2 * p - 1) * (2 * p + 9),
        2 => 20 + 50 * p,
        3 => 8192 * f,
        _ => 128 + 4 * p * p,
    }
}

// ---------------------------------------------------------------------
// Per-job comparison of the tuple, reservations, picks and prompt.

struct Header {
    generator: u16,
    family: u64,
    level: u8,
    ordinal: u32,
    factor: u16,
    class: u8,
    limits: [u64; 3],
    work: [u128; 2],
    draws: [u32; 4],
    turns: u32,
}

fn read_header(wire: &mut Wire<'_>) -> Header {
    Header {
        generator: wire.u16(),
        family: wire.u64(),
        level: wire.u8(),
        ordinal: wire.u32(),
        factor: wire.u16(),
        class: wire.u8(),
        limits: [wire.u32(), wire.u32(), wire.u32()].map(u64::from),
        work: [wire.u128(), wire.u128()],
        draws: [wire.u32(), wire.u32(), wire.u32(), wire.u32()],
        turns: wire.u32(),
    }
}

fn check_header(job: &NodeJob<'_>, header: &Header, at: &str) {
    let meta = job.resolved();
    let limits = meta.reservations;
    let work = WorkLimits::for_family(meta.family);
    assert_eq!(
        (
            header.generator,
            header.family,
            header.level,
            header.ordinal,
            header.factor
        ),
        (
            meta.generator,
            meta.family,
            meta.level,
            meta.ordinal,
            meta.factor
        ),
        "{at}: job tuple"
    );
    assert_eq!(
        header.class,
        u8::from(matches!(limits.input, InputLimit::Exact(_))),
        "{at}: class"
    );
    assert_eq!(
        header.limits,
        [limits.input.ids(), limits.output_ids, limits.decoded_bytes].map(|value| value as u64),
        "{at}: ID and byte limits"
    );
    assert_eq!(
        header.work,
        [limits.build_work, limits.check_work],
        "{at}: work"
    );
    let cells = work.arithmetic_cells.map_or(NONE_U32, |cells| cells as u32);
    let visits = work.scalar_visits.unwrap_or(NONE_U32);
    assert_eq!(
        header.draws,
        [work.words, work.swap_entries as u32, cells, visits],
        "{at}: draw and scratch limits"
    );
    let turns = if meta.family == 2 {
        3 + u32::from(meta.level)
    } else {
        1
    };
    assert_eq!(header.turns, turns, "{at}: turns");
}

/// Compare the build on both sides. Return the Rust prompt and meters.
fn check_build(
    job: &NodeJob<'_>,
    wire: &mut Wire<'_>,
    at: &str,
    python_build: Option<[u64; 8]>,
) -> (Vec<u32>, [u64; 8]) {
    let (prompt, usage, tape) = recorded_build(job);
    let expected = stage_counters(
        Some((usage.draws.words, usage.draws.swap_entries)),
        usage.stage,
    );
    if let Some(observed) = python_build {
        // Indexed words are consensus draws and must agree, as must the
        // tape below. Swap entries, arithmetic cells and scalar visits use
        // the shared reference meter, so both engines report the same
        // value per job and each stays within the 05 reservation. P-I
        // observes the input length only during a history, so compare it
        // through the prompt instead.
        assert_eq!(observed[0], expected[0], "{at}: build words");
        within_scratch(job, &observed, &expected, &format!("{at}: build"));
        let count = wire.u32() as usize;
        let python_tape = wire.take(17 * count);
        if let Some(offset) = first_difference(python_tape, &tape) {
            panic!(
                "{at}: pick tape differs at record {} of {}/{}",
                offset / 17,
                count,
                tape.len() / 17
            );
        }
        assert_eq!(count as u64, u64::from(usage.draws.words), "{at}: words");
    }
    let python_prompt = wire.ids();
    if let Some(offset) = first_difference(&python_prompt, &prompt) {
        panic!(
            "{at}: prompt differs at ID {offset} of {}/{}",
            python_prompt.len(),
            prompt.len()
        );
    }
    let meta = job.resolved();
    let bound = input_bound(meta.family, meta.level, meta.factor);
    match meta.reservations.input {
        InputLimit::Exact(ids) => assert_eq!(prompt.len(), ids, "{at}: exact input"),
        InputLimit::AtMost(ids) => assert!(prompt.len() <= ids.min(bound), "{at}: input bound"),
    }
    (prompt, expected)
}

// ---------------------------------------------------------------------
// Stored rows, panels and both readers.

fn stored_kind(position: u64) -> u8 {
    let mut end = 0;
    QUOTAS
        .iter()
        .position(|&n| {
            end += u64::from(n);
            position < end
        })
        .unwrap() as u8
}

/// History-free stored jobs and exact-match closed-thinking guards.
fn stored_jobs() -> Vec<Job> {
    (0..STORED)
        .map(|position| {
            if position < FIRST_GUARD {
                Job::Loss(Sequence {
                    ids: vec![],
                    first: 0,
                })
            } else {
                Job::Generation(
                    Guard {
                        prompt: List::new(nacre_text::GUARD_SUFFIX.to_vec()).unwrap(),
                        minimum: 1,
                        check: Check::Exact(
                            SortedSet::new(vec![List::new(vec![0]).unwrap()]).unwrap(),
                        ),
                    },
                    Box::new([Mode::Greedy; 4]),
                )
            }
        })
        .collect()
}

fn stored_entries() -> Vec<columns::StoredEntry> {
    (0..STORED)
        .map(|position| columns::StoredEntry {
            kind: stored_kind(position),
            ordinal: 0,
        })
        .collect()
}

/// One generated position's endpoints by model index M0, M1, ...
type Endpoints = Vec<(u64, Vec<u32>)>;

/// Write the complete item list for `pairs` comparisons. Generated positions
/// without an entry use the failing sweep history A on every endpoint.
fn write_panel(
    setup: &Setup,
    pairs: u64,
    generated: &BTreeMap<u64, Endpoints>,
) -> (Vec<u8>, ComparisonShape) {
    let layout = setup.layout();
    let shape =
        ComparisonShape::regular(BlockVersion::Active, Some(&setup.schedule), pairs).unwrap();
    let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
    let default: Endpoints = vec![(0, SWEEP_A.to_vec()); pairs as usize + 1];
    for flat in 0..shape.item_count() {
        let (comparison, position) = shape.locate(flat).unwrap();
        let j = comparison as usize;
        if position < STORED {
            let kind = stored_kind(position);
            let checks: &[u64] = match kind {
                9 | 15 => &[0],
                16 => &[0, 0],
                _ => &[],
            };
            let (value, ids): (u64, &[u32]) = if kind >= 17 {
                (F, &[0, END_OF_TEXT])
            } else {
                (0, &[])
            };
            writer.push([(value, checks); 2], [ids; 2]).unwrap();
        } else {
            let endpoints = generated.get(&position).unwrap_or(&default);
            let [before, after] = [&endpoints[j - 1], &endpoints[j]];
            writer
                .push(
                    [(before.0, &[][..]), (after.0, &[][..])],
                    [&before.1, &after.1],
                )
                .unwrap();
        }
    }
    (writer.finish().unwrap(), shape)
}

fn result_ids(setup: &Setup, list: &[u8], shape: ComparisonShape) -> Vec<Hash> {
    let layout = setup.layout();
    let mut reader = nacre_codec::Reader::new(list);
    let count = nacre_codec::VarU64::decode(&mut reader).unwrap().0;
    assert_eq!(count, shape.item_count());
    let mut ids = Vec::new();
    for flat in 0..count {
        let (comparison, position) = shape.locate(flat).unwrap();
        let row = layout.read_row(&mut reader, comparison, position).unwrap();
        let mut preimage = 3u16.encode_to_vec();
        preimage.extend(setup.draw_id);
        preimage.extend(MODELS[comparison as usize - 1]);
        preimage.extend(MODELS[comparison as usize]);
        preimage.extend(row.raw);
        ids.push(h(HashContext::ExamResult, &preimage));
    }
    assert_eq!(reader.remaining(), 0);
    ids
}

/// The node verifier checks every endpoint of every row. Then the node scan,
/// a direct root over the raw IDs and the Python scan must all agree.
fn verify_panel(
    setup: &Setup,
    python: &mut Python,
    pairs: u64,
    generated: &BTreeMap<u64, Endpoints>,
) -> usize {
    let (list, shape) = write_panel(setup, pairs, generated);
    let verifier = HistoryVerifier::new(
        setup.layout(),
        setup.seed,
        Some(tokenizer()),
        MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap();
    let mut endpoints = 0;
    verifier
        .verify_panel(
            &list,
            shape.item_count(),
            shape,
            &stored_jobs(),
            |row, side, counters| {
                if row.kind == GENERATED_KIND {
                    let counters = counters.expect("generated counters");
                    assert!(counters.check.turns >= 1);
                    assert_eq!(
                        counters.check.output_ids,
                        row.histories[side].tokens().len()
                    );
                    endpoints += 1;
                }
            },
        )
        .unwrap();
    let generated_rows = (setup.schedule.rows() - STORED) as usize;
    assert_eq!(endpoints, generated_rows * (pairs as usize + 1));

    let root = merkle_root_iter(result_ids(setup, &list, shape));
    let layout =
        columns::RowLayout::regular(setup.draw_id, &stored_entries(), &setup.schedule).unwrap();
    let models = &MODELS[..=pairs as usize];
    let scanned = columns::scan(&list, &layout, 1, models, shape.item_count(), &root).unwrap();
    assert_eq!(scanned.root, root);

    let mut request = vec![b'S'];
    shape.item_count().encode(&mut request);
    (pairs as u8).encode(&mut request);
    request.extend(root);
    (list.len() as u64).encode(&mut request);
    request.extend(&list);
    let reply = python.call(&request);
    let mut wire = Wire::new(&reply);
    match wire.u8() {
        0 => {}
        _ => panic!(
            "Python scan of the Rust panel: {}",
            String::from_utf8_lossy(wire.take(wire.0.len()))
        ),
    }
    assert_eq!(wire.u8() as u64, pairs);
    for columns in &scanned.comparisons {
        let python = (wire.hash(), wire.hash(), wire.u64(), wire.u64());
        assert_eq!(
            python,
            (
                columns.before_scores,
                columns.after_scores,
                columns.start,
                columns.end
            ),
            "comparison {} Scores IDs and offsets",
            columns.comparison
        );
    }
    wire.finish();
    endpoints
}

// ---------------------------------------------------------------------
// The sweep: every generated position at r=1 level 0 and r=2 levels 1..7.

#[derive(Clone, Copy)]
enum Order {
    Forward,
    Reverse,
    Interleaved,
}

fn positions(schedule: &Schedule, order: Order) -> Vec<u64> {
    let mut positions: Vec<_> = (STORED..schedule.rows()).collect();
    match order {
        Order::Forward => {}
        Order::Reverse => positions.reverse(),
        Order::Interleaved => {
            let (odd, even): (Vec<_>, Vec<_>) = positions.iter().partition(|&&p| p % 2 == 1);
            positions = odd.into_iter().chain(even).collect();
        }
    }
    positions
}

/// Both engines' build meters: words, swaps, cells and visits.
type Meters = ([u64; 8], [u64; 8]);

/// Request one job and compare everything. Return the endpoints for the panel.
fn sweep_job(setup: &Setup, python: &mut Python, position: u64) -> (GenerationKey, Endpoints) {
    let (key, endpoints, _) = sweep_job_meters(setup, python, position);
    (key, endpoints)
}

fn sweep_job_meters(
    setup: &Setup,
    python: &mut Python,
    position: u64,
) -> (GenerationKey, Endpoints, Meters) {
    let source = setup.source();
    let job = validate(setup, &source, position);
    let key = job.resolved().key;
    let at = format!(
        "seed {} family {} level {} ordinal {} position {position}",
        label(&setup.seed),
        key.family,
        key.level,
        key.ordinal
    );
    let mut request = vec![b'J'];
    position.encode(&mut request);
    1u8.encode(&mut request);
    let reply = python.call(&request);
    let mut wire = Wire::new(&reply);
    assert_eq!(wire.u8(), 0, "{at}: Python job status");
    let header = read_header(&mut wire);
    check_header(&job, &header, &at);
    let build = python_counters(&mut wire);
    let (_, rust_build) = check_build(&job, &mut wire, &at, Some(build));

    // Python replayed B without a claim. The node verifier later requires
    // that verdict, so both checkers decide every job.
    let verdict = wire.u8();
    assert!(verdict == FAIL || verdict == PASS, "{at}: Python verdict");
    let python_check = python_counters(&mut wire);
    let value = if verdict == PASS { F } else { 0 };
    let (outcome, counters, _) = rust_check(
        &job,
        None,
        &SWEEP_B,
        if verdict == PASS {
            Verdict::Pass
        } else {
            Verdict::Fail
        },
    );
    assert_eq!(outcome, verdict, "{at}: sweep verdict");
    check_counters(&job, &counters, &python_check, &at);

    let python_row = wire.counted().to_vec();
    wire.finish();
    let mut row = Vec::new();
    setup
        .layout()
        .write_row(
            &mut row,
            1,
            position,
            [(0, &[]), (value, &[])],
            [&SWEEP_A, &SWEEP_B],
        )
        .unwrap();
    if let Some(offset) = first_difference(&python_row, &row) {
        panic!("{at}: row bytes differ at {offset}");
    }
    (
        key,
        vec![(0, SWEEP_A.to_vec()), (value, SWEEP_B.to_vec())],
        (rust_build, build),
    )
}

/// Check-stage input, output, decoded bytes and turns must agree. The reference
/// scratch meters agree per job and stay within the reservation.
fn check_counters(job: &NodeJob<'_>, counters: &Counters, python: &[u64; 8], at: &str) {
    let rust = stage_counters(None, counters.check);
    assert_eq!(rust[4..], python[4..], "{at}: check IDs, bytes and turns");
    assert_eq!(python[..2], [0, 0], "{at}: P-I check draws");
    within_scratch(job, python, &rust, &format!("{at}: check"));
}

/// Hold both engines' arithmetic cells and loop visits to 05's limits.
/// The reference meter counts swap entries, arithmetic cells and
/// scalar visits, so the engines agree per job before the 05 limits.
fn within_scratch(job: &NodeJob<'_>, python: &[u64; 8], rust: &[u64; 8], at: &str) {
    assert_eq!(
        python[1..4],
        rust[1..4],
        "{at}: swap entries, arithmetic cells and scalar visits"
    );
    let work = WorkLimits::for_family(job.resolved().family);
    for (index, limit) in [
        (1, Some(work.swap_entries as u64)),
        (2, work.arithmetic_cells.map(|cells| cells as u64)),
        (3, work.scalar_visits.map(u64::from)),
    ] {
        if let Some(limit) = limit {
            assert!(
                python[index] <= limit && rust[index] <= limit,
                "{at}: scratch meter {index} {}/{} over {limit}",
                python[index],
                rust[index]
            );
        }
    }
}

fn sweep(seed: Hash, order: Order) {
    let mut python = Python::start();
    let mut seen = BTreeSet::new();
    let mut jobs = 0;
    // Per family: the peak swaps, cells and visits of R-I then P-I.
    let mut peaks = [[0u64; 6]; 32];
    for level in 0..=7u8 {
        let started = std::time::Instant::now();
        let scale = if level == 0 { 1 } else { 2 };
        let setup = Setup::new(seed, scale, ALL, [level; 32]);
        setup.open(&mut python);
        let mut generated = BTreeMap::new();
        let mut passes = 0;
        for position in positions(&setup.schedule, order) {
            let (key, endpoints, (rust, python_meters)) =
                sweep_job_meters(&setup, &mut python, position);
            seen.insert((key.family, key.level));
            passes += usize::from(endpoints[1].0 == F);
            let peak = &mut peaks[key.family as usize];
            for (slot, value) in [
                rust[1],
                rust[2],
                rust[3],
                python_meters[1],
                python_meters[2],
                python_meters[3],
            ]
            .into_iter()
            .enumerate()
            {
                peak[slot] = peak[slot].max(value);
            }
            generated.insert(position, endpoints);
            jobs += 1;
        }
        assert_eq!(generated.len() as u64, if level == 0 { 560 } else { 1120 });
        let endpoints = verify_panel(&setup, &mut python, 1, &generated);
        eprintln!(
            "x1 sweep seed {} level {level}: {} jobs, {endpoints} node endpoints, \
             {passes} answers of 0 pass, {:.1} s",
            label(&seed),
            generated.len(),
            started.elapsed().as_secs_f64()
        );
    }
    assert_eq!((jobs, seen.len()), (8400, 256));
    for (family, peak) in peaks.iter().enumerate() {
        eprintln!(
            "x1 sweep seed {} family {family} peak swaps {}/{} cells {}/{} visits {}/{} (R-I/P-I)",
            label(&seed),
            peak[0],
            peak[3],
            peak[1],
            peak[4],
            peak[2],
            peak[5]
        );
    }
}

#[test]
fn sweep_zero_seed() {
    sweep(SEEDS[0], Order::Forward);
}

#[test]
fn sweep_ff_seed_in_reverse() {
    sweep(SEEDS[1], Order::Reverse);
}

#[test]
fn sweep_counting_seed_interleaved() {
    sweep(SEEDS[2], Order::Interleaved);
}

// ---------------------------------------------------------------------
// Worked positives and their negatives through both checkers.

const POSITIVE: u8 = 0;
const CLAIM_FLIP: u8 = 1;
const THINKING: u8 = 2;
const MULTIBYTE_THINKING: u8 = 3;
const BROKEN_UTF8: u8 = 4;
const ALT_STOP: u8 = 5;
const WRONG_STOP: u8 = 6;
const AT_ALLOWANCE: u8 = 7;
const OVER_ALLOWANCE: u8 = 8;
const EXHAUSTED: u8 = 9;
const REPEATED_CLOSE: u8 = 10;
const LAST_TURN_ERROR: u8 = 11;
const TRUNCATED_CASE: u8 = 12;
const EXTENDED_CASE: u8 = 13;
const UNSHOWN: u8 = 14;
const INVALID_ACTION: u8 = 15;
const INVALID_ACTION_CONTINUED: u8 = 16;
const EMPTY_ANSWER: u8 = 17;
const NO_CLOSE: u8 = 18;
const EXHAUSTED_CONTINUATION: u8 = 19;
const DECODED_AT_LIMIT: u8 = 20;
const DECODED_OVER: u8 = 21;
const BELOW_ALLOWANCE: u8 = 22;
const DECODED_BELOW: u8 = 23;

/// The verdict or first rejecting layer the spec prescribes for each case.
fn expected_class(code: u8) -> u8 {
    match code {
        POSITIVE | THINKING | MULTIBYTE_THINKING | ALT_STOP | AT_ALLOWANCE | DECODED_AT_LIMIT
        | BELOW_ALLOWANCE | DECODED_BELOW => PASS,
        CLAIM_FLIP => VERDICT,
        OVER_ALLOWANCE => SHAPE,
        TRUNCATED_CASE => TRUNCATED,
        EXTENDED_CASE | INVALID_ACTION_CONTINUED => EXTENDED,
        BROKEN_UTF8
        | WRONG_STOP
        | EXHAUSTED
        | REPEATED_CLOSE
        | LAST_TURN_ERROR
        | UNSHOWN
        | INVALID_ACTION
        | EMPTY_ANSWER
        | NO_CLOSE
        | EXHAUSTED_CONTINUATION
        | DECODED_OVER => FAIL,
        _ => panic!("unknown worked case {code}"),
    }
}

struct Case {
    code: u8,
    ids: Vec<u32>,
}

/// Request the P-I witness and its negatives for one job and check every
/// case on R-I, including consumed IDs, counters and both row encodings.
fn worked_job(
    setup: &Setup,
    python: &mut Python,
    position: u64,
    codes: &mut BTreeMap<u8, usize>,
) -> Vec<Case> {
    let source = setup.source();
    let job = validate(setup, &source, position);
    let key = job.resolved().key;
    let at = format!(
        "seed {} family {} level {} ordinal {} position {position}",
        label(&setup.seed),
        key.family,
        key.level,
        key.ordinal
    );
    let mut request = vec![b'W'];
    position.encode(&mut request);
    let reply = python.call(&request);
    let mut wire = Wire::new(&reply);
    assert_eq!(wire.u8(), 0, "{at}: Python worked status");
    check_header(&job, &read_header(&mut wire), &at);
    let (prompt, _) = check_build(&job, &mut wire, &at, None);
    let cap = job.resolved().reservations.output_ids;
    let count = wire.u8();
    let mut cases = Vec::new();
    let mut witness = Vec::new();
    for _ in 0..count {
        let code = wire.u8();
        let claim = if wire.u8() == 1 {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        let ids = wire.ids();
        let python_class = wire.u8();
        let python_check = python_counters(&mut wire);
        let python_consumed = wire.ids();
        let at = format!("{at} case {code}");
        let (rust_class, counters, consumed) = rust_check(&job, Some(prompt.len()), &ids, claim);
        assert_eq!(
            (python_class, rust_class),
            (expected_class(code), expected_class(code)),
            "{at}: P-I and R-I classes"
        );
        if matches!(rust_class, FAIL | PASS | VERDICT | EXTENDED) {
            check_counters(&job, &counters, &python_check, &at);
        }
        if rust_class != SHAPE
            && let Some(offset) = first_difference(&python_consumed, &consumed)
        {
            panic!(
                "{at}: consumed IDs differ at {offset} of {}/{}",
                python_consumed.len(),
                consumed.len()
            );
        }
        if code == POSITIVE {
            witness = ids.clone();
        }
        let length = wire.u32();
        let mut row = Vec::new();
        let value = if claim == Verdict::Pass { F } else { 0 };
        let written = setup.layout().write_row(
            &mut row,
            1,
            position,
            [(F, &[]), (value, &[])],
            [&witness, &ids],
        );
        if length == NONE_U32 {
            assert!(ids.is_empty() || ids.len() > cap, "{at}: unencoded row");
            assert!(written.is_err(), "{at}: Rust encoded an invalid row");
        } else {
            let python_row = wire.take(length as usize);
            written.unwrap();
            if let Some(offset) = first_difference(python_row, &row) {
                panic!("{at}: row bytes differ at {offset}");
            }
        }
        *codes.entry(code).or_default() += 1;
        cases.push(Case { code, ids });
    }
    wire.finish();
    assert_eq!(cases[0].code, POSITIVE, "{at}: positive first");
    cases
}

fn level_scale(level: u8) -> u32 {
    if level == 0 { 1 } else { 2 }
}

/// The same job at its band and ordinal in a single-family roster. The
/// generation key, factor and limits are unchanged, so the job is identical.
fn single_family(seed: Hash, family: u64, level: u8) -> Setup {
    let mut levels = [0; 32];
    levels[family as usize] = level;
    Setup::new(seed, level_scale(level), 1 << family, levels)
}

fn band_position(setup: &Setup, family: u64, level: u8, ordinal: u32) -> u64 {
    let band = setup
        .schedule
        .bands()
        .iter()
        .find(|band| band.family().id == family && band.level() == level)
        .unwrap();
    assert!(ordinal < band.quota());
    band.first() + u64::from(ordinal)
}

#[test]
fn worked_positives_and_negatives_on_both_checkers() {
    let mut python = Python::start();
    let mut codes = BTreeMap::new();
    let mut worked = BTreeSet::new();
    let mut panels = 0;
    for (s, &seed) in SEEDS.iter().enumerate() {
        for level in 0..=7u8 {
            let families: Vec<u64> = (0..32u64)
                .filter(|family| (family + 3 * s as u64) % 8 == u64::from(level))
                .collect();
            let setup = Setup::new(seed, level_scale(level), ALL, [level; 32]);
            setup.open(&mut python);
            let mut jobs = Vec::new();
            for &family in &families {
                let quota = setup
                    .schedule
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap()
                    .quota();
                // Last ordinals on the first seed, first on the second and
                // middle on the third.
                let ordinal = [quota - 1, 0, quota / 2][s];
                let position = band_position(&setup, family, level, ordinal);
                let cases = worked_job(&setup, &mut python, position, &mut codes);
                assert!(worked.insert((seed, family)));
                jobs.push((family, ordinal, cases));
            }
            // The node verifier on its own frozen schedule, with the worked
            // job in two adjacent comparisons. R-I above already checked
            // high-factor retrieval at full size, and the sweep checks it
            // through the node.
            for (family, ordinal, cases) in jobs {
                let factor = nacre_rules::outcome::FACTORS[usize::from(level)];
                if family == 3 && factor > 8 {
                    continue;
                }
                let find = |code| &cases.iter().find(|case| case.code == code).unwrap().ids;
                let single = single_family(seed, family, level);
                single.open(&mut python);
                let position = band_position(&single, family, level, ordinal);
                let generated = BTreeMap::from([(
                    position,
                    vec![
                        (0, find(LAST_TURN_ERROR).clone()),
                        (F, find(POSITIVE).clone()),
                        (F, find(THINKING).clone()),
                    ],
                )]);
                verify_panel(&single, &mut python, 2, &generated);
                panels += 1;
            }
        }
    }
    assert_eq!(worked.len(), 96);
    assert_eq!(codes[&POSITIVE], 96);
    for code in POSITIVE..=DECODED_BELOW {
        let expected = match code {
            UNSHOWN => 3,
            INVALID_ACTION | INVALID_ACTION_CONTINUED | EXHAUSTED_CONTINUATION => 3,
            ALT_STOP => 93,
            _ => 1,
        };
        assert!(
            codes.get(&code).copied().unwrap_or(0) >= expected,
            "case {code} covered {:?} times",
            codes.get(&code)
        );
    }
    eprintln!(
        "x1 worked: {} jobs, {panels} node panels, cases {codes:?}",
        worked.len()
    );
}

// ---------------------------------------------------------------------
// Causal choices on actual pinned models and every supported backend.

mod causal {
    use nacre_codec::Network;
    use nacre_model::{Config, Profile};
    use nacre_scorer::{Projector, Scorer};
    use nacre_store::{CHUNK_ELEMENTS, Manifest, PinnedVersion, Point, Release, Store, zero_hash};
    use nacre_text::{THINK_OPEN, is_stop};

    use super::super::super::Temp;
    use super::*;
    use crate::node::{policy1::causal::CausalReplay, scoring::Endpoint};

    const LOW: u32 = 32;
    const TIED: u32 = 33;
    const EMBED: &str = "embed_tokens.weight";
    const HEAD: &str = "lm_head.weight";
    const NORM: &str = "norm.weight";

    type Entry = (&'static str, usize, f32);

    /// A tiny manifest with exactly these nonzero coefficients, by flat
    /// row-major index in each named tensor.
    fn tiny_model(store: &Store, entries: &[Entry]) -> Manifest {
        Manifest::build(Config::nacre_tiny(), |spec, geometry, chunk| {
            let len = geometry.chunk_elements(chunk)?;
            let start = chunk * CHUNK_ELEMENTS;
            let mut bytes = vec![0; len * 4];
            let mut nonzero = false;
            for &(name, index, value) in entries {
                if name == spec.name && (start..start + len).contains(&index) {
                    let at = (index - start) * 4;
                    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
                    nonzero = true;
                }
            }
            if nonzero {
                store.put_field(&bytes)
            } else {
                zero_hash(len)
            }
        })
        .unwrap()
    }

    /// Context-independent transitions from distinct last IDs.
    fn transitions(edges: &[(u32, u32)]) -> Vec<Entry> {
        let width = Config::nacre_tiny().h;
        let mut inputs = Vec::new();
        for &(from, _) in edges {
            if !inputs.contains(&from) {
                inputs.push(from);
            }
        }
        assert!(inputs.len() <= width);
        let mut entries: Vec<Entry> = inputs
            .iter()
            .enumerate()
            .map(|(axis, &id)| (EMBED, id as usize * width + axis, 1.0))
            .collect();
        for &(from, to) in edges {
            let axis = inputs.iter().position(|&id| id == from).unwrap();
            entries.push((HEAD, to as usize * width + axis, 1.0));
        }
        entries.extend((0..inputs.len().max(2)).map(|axis| (NORM, axis, 1.0)));
        entries
    }

    /// The live KDA previous-token tap: forced IDs change later maxima.
    fn context() -> Vec<Entry> {
        let width = Config::nacre_tiny().h;
        let at = |id: u32, axis: usize| id as usize * width + axis;
        let mut entries = vec![
            (EMBED, at(LOW, 0), 1.0),
            (EMBED, at(TIED, 0), -0.5),
            (EMBED, at(THINK_OPEN, 0), 1.0),
            (EMBED, at(THINK_OPEN, 1), 1.0),
            (HEAD, at(3, 0), 1.0),
            (HEAD, at(4, 1), 1.0),
            (NORM, 0, 1.0),
            (NORM, 1, 1.0),
            ("layers.0.self_attn.q_conv1d.weight", 3, 1.0),
            ("layers.0.self_attn.k_conv1d.weight", 3, 1.0),
            ("layers.0.self_attn.v_conv1d.weight", 2, 1.0),
        ];
        for name in [
            "layers.0.input_layernorm.weight",
            "layers.0.self_attn.q_proj.weight",
            "layers.0.self_attn.k_proj.weight",
            "layers.0.self_attn.v_proj.weight",
            "layers.0.self_attn.o_proj.weight",
            "layers.0.self_attn.o_norm.weight",
        ] {
            entries.push((name, 0, 1.0));
        }
        entries
    }

    fn pin(store: &Store, manifest: &Manifest) -> PinnedVersion {
        let release = Release {
            network: Network::Testnet,
            fork: 0,
            block_id: [0x77; 32],
            point: Point {
                height: 1,
                model: store.put_manifest(manifest).unwrap(),
            },
        };
        store.pin(&release, |_| Ok(())).unwrap()
    }

    /// Send the nonzero fields and require Python's ID for the same model.
    fn load_python(python: &mut Python, pinned: &PinnedVersion) {
        let (store, manifest) = (pinned.store(), pinned.manifest());
        let mut fields = Vec::new();
        for tensor in manifest.tensors() {
            for (chunk, &digest) in tensor.chunks().iter().enumerate() {
                let elements = manifest.fields()[&digest];
                if digest != zero_hash(elements).unwrap() {
                    let raw = store.read_field(digest, elements).unwrap();
                    fields.push((tensor.name().to_owned(), chunk as u32, raw));
                }
            }
        }
        let mut request = vec![b'M'];
        (fields.len() as u32).encode(&mut request);
        for (name, chunk, raw) in fields {
            (name.len() as u32).encode(&mut request);
            request.extend(name.as_bytes());
            chunk.encode(&mut request);
            (raw.len() as u32).encode(&mut request);
            request.extend(raw);
        }
        let reply = python.call(&request);
        assert_eq!(
            reply.as_slice(),
            pinned.release().point.model.as_slice(),
            "same actual model on both ends"
        );
    }

    struct Backends {
        loaded: Endpoint,
        cpu: Endpoint,
        #[cfg(target_os = "macos")]
        metal: Endpoint<nacre_scorer_metal::MetalProjector>,
    }

    impl Backends {
        fn new(pinned: &PinnedVersion) -> Self {
            let scorer = Scorer::from_pinned(pinned).unwrap();
            Self {
                loaded: Endpoint::load_endpoint(pinned.store(), pinned.manifest(), false).unwrap(),
                // Tiny projections are below the device tiles and stay on the
                // CPU. The vocabulary head of every generated ID runs on the
                // device, so a strict projector would refuse the endpoint.
                #[cfg(target_os = "macos")]
                metal: {
                    let mut setup = nacre_scorer_metal::WarmStats::default();
                    let device = nacre_scorer_metal::MetalProjector::new_for_warm(
                        scorer.quantized_weights(),
                        false,
                        &mut setup,
                    )
                    .expect("native Metal device");
                    Endpoint::General(Box::new(scorer.with_projector(device)))
                },
                cpu: Endpoint::General(Box::new(scorer)),
            }
        }

        fn loaded_name(&self) -> &'static str {
            match self.loaded {
                Endpoint::Independent { .. } => "independent",
                Endpoint::General(_) => "loaded general",
            }
        }

        /// Generate on every backend in a fixed order.
        fn generate(
            &self,
            replay: &CausalReplay<'_>,
            position: u64,
            ordinal: u32,
        ) -> Vec<(&'static str, (u64, Vec<u32>))> {
            let mut outcomes = vec![(
                self.loaded_name(),
                generate(replay, position, ordinal, &self.loaded),
            )];
            outcomes.push(("cpu", generate(replay, position, ordinal, &self.cpu)));
            #[cfg(target_os = "macos")]
            {
                let outcome = generate(replay, position, ordinal, &self.metal);
                self.metal_ran(outcome.1.len());
                outcomes.push(("metal", outcome));
            }
            outcomes
        }

        /// Causally check one claimed endpoint on every backend.
        fn mismatch(
            &self,
            setup: &Setup,
            replay: &CausalReplay<'_>,
            position: u64,
            value: u64,
            ids: &[u32],
        ) -> Vec<(&'static str, bool)> {
            let mut outcomes = vec![(
                self.loaded_name(),
                mismatch(setup, replay, position, &self.loaded, value, ids),
            )];
            outcomes.push((
                "cpu",
                mismatch(setup, replay, position, &self.cpu, value, ids),
            ));
            #[cfg(target_os = "macos")]
            {
                outcomes.push((
                    "metal",
                    mismatch(setup, replay, position, &self.metal, value, ids),
                ));
                // Both sides of the row run on this endpoint.
                self.metal_ran(2 * ids.len());
            }
            outcomes
        }

        /// Metal must have computed the head of every chosen ID on the
        /// device, one submission each, with no failed device call.
        #[cfg(target_os = "macos")]
        fn metal_ran(&self, chosen: usize) {
            let Endpoint::General(scorer) = &self.metal else {
                unreachable!()
            };
            let stats = scorer.projector().take_warm_stats();
            assert_eq!(stats.submissions, chosen, "{stats:?}");
            assert_eq!(stats.failed_device_calls, 0, "{stats:?}");
        }
    }

    fn generate<P: Projector>(
        replay: &CausalReplay<'_>,
        position: u64,
        ordinal: u32,
        endpoint: &Endpoint<P>,
    ) -> (u64, Vec<u32>) {
        let outcome = replay
            .generate(position, ordinal, endpoint)
            .unwrap_or_else(|error| panic!("generate at {position}: {error:?}"));
        (outcome.value, outcome.ids)
    }

    fn mismatch<P: Projector>(
        setup: &Setup,
        replay: &CausalReplay<'_>,
        position: u64,
        endpoint: &Endpoint<P>,
        value: u64,
        ids: &[u32],
    ) -> bool {
        let layout = setup.layout();
        let mut raw = Vec::new();
        layout
            .write_row(&mut raw, 1, position, [(value, &[]); 2], [ids; 2])
            .unwrap();
        let row = layout.read_exact_row(&raw, 1, position).unwrap();
        replay.compare(&row, [endpoint; 2]).unwrap()
    }

    /// Every backend and Python's node_jobs make the same causal choices.
    fn everywhere(
        backends: &Backends,
        python: &mut Python,
        replay: &CausalReplay<'_>,
        position: u64,
        ordinal: u32,
        at: &str,
    ) -> (u64, Vec<u32>) {
        let outcomes = backends.generate(replay, position, ordinal);
        let (_, first) = &outcomes[0];
        for (name, outcome) in &outcomes {
            if let Some(offset) = first_difference(&outcome.1, &first.1) {
                panic!("{at}: {name} chose a different ID at {offset}");
            }
            assert_eq!(outcome.0, first.0, "{at}: {name} value");
        }
        let mut request = vec![b'G'];
        position.encode(&mut request);
        let reply = python.call(&request);
        let mut wire = Wire::new(&reply);
        let value = if wire.u8() == 1 { F } else { 0 };
        let ids = wire.ids();
        wire.finish();
        if let Some(offset) = first_difference(&ids, &first.1) {
            panic!("{at}: Python chose a different ID at {offset}");
        }
        assert_eq!(value, first.0, "{at}: Python value");
        first.clone()
    }

    /// The model replay accepts exactly the generated history, on every
    /// backend and in Python, and rejects the same-verdict alternative that
    /// both history checkers accept.
    #[allow(clippy::too_many_arguments)]
    fn exact_history(
        backends: &Backends,
        python: &mut Python,
        setup: &Setup,
        replay: &CausalReplay<'_>,
        position: u64,
        (value, ids): (u64, &[u32]),
        alternative: &[u32],
        at: &str,
    ) {
        let source = setup.source();
        let job = validate(setup, &source, position);
        let claim = if value == F {
            Verdict::Pass
        } else {
            Verdict::Fail
        };
        for history in [ids, alternative] {
            let (class, _, _) = rust_check(&job, None, history, claim);
            assert_eq!(class, u8::from(value == F), "{at}: parser verdict");
        }
        for (history, expected) in [(ids, false), (alternative, true)] {
            for (name, mismatch) in backends.mismatch(setup, replay, position, value, history) {
                assert_eq!(mismatch, expected, "{at}: {name} model replay");
            }
            let mut request = vec![b'C'];
            position.encode(&mut request);
            u8::from(value == F).encode(&mut request);
            ids_bytes(history, &mut request);
            assert_eq!(
                python.call(&request),
                [u8::from(!expected)],
                "{at}: Python model replay"
            );
        }
    }

    /// Change one non-stop ID to another ordinary ID that keeps the verdict.
    fn same_verdict(ids: &[u32]) -> Vec<u32> {
        let index = ids
            .iter()
            .rposition(|&id| !is_stop(id) && id < 154_820)
            .unwrap();
        let mut changed = ids.to_vec();
        changed[index] = if ids[index] == 1 { 2 } else { 1 };
        changed
    }

    fn functional(witness: &[u32]) -> Option<Vec<(u32, u32)>> {
        let mut edges: Vec<(u32, u32)> = Vec::new();
        let chain: Vec<u32> = std::iter::once(THINK_OPEN)
            .chain(witness.iter().copied())
            .collect();
        for pair in chain.windows(2) {
            match edges.iter().find(|(from, _)| *from == pair[0]) {
                Some(&(_, to)) if to != pair[1] => return None,
                Some(_) => {}
                None => edges.push((pair[0], pair[1])),
            }
        }
        (edges.len() <= Config::nacre_tiny().h).then_some(edges)
    }

    #[test]
    fn causal_choices_on_pinned_models_and_backends() {
        let dir = Temp::new();
        let store = Store::open(&dir.0).unwrap();
        let mut python = Python::start();
        let setup = Setup::new(SEEDS[2], 2, ALL, [1; 32]);
        setup.open(&mut python);
        let replay = CausalReplay::new(
            &setup.schedule,
            setup.seed,
            Some(tokenizer()),
            MemoryAllowance::new(Some(u128::MAX)),
        );
        let first = |family: u64, level: u8| band_of(&setup, family, level);
        let mut coverage = BTreeMap::<&str, usize>::new();

        // The pinned original zero model: every logit ties, so Greedy takes
        // ID 0 until the output allowance is exhausted.
        let pinned = pin(&store, &Manifest::genesis(Profile::NacreTiny).unwrap());
        load_python(&mut python, &pinned);
        let backends = Backends::new(&pinned);
        assert!(matches!(backends.loaded, Endpoint::Independent { .. }));
        for family in 0..32 {
            for level in [0, 1] {
                if family == 3 && level == 1 {
                    continue;
                }
                let band = first(family, level);
                let at = format!("zero model family {family} level {level}");
                let (value, ids) =
                    everywhere(&backends, &mut python, &replay, band.first(), 0, &at);
                assert_eq!(
                    (value, ids.clone()),
                    (0, vec![0; band.output_ids()]),
                    "{at}"
                );
                let alternative = same_verdict(&ids);
                exact_history(
                    &backends,
                    &mut python,
                    &setup,
                    &replay,
                    band.first(),
                    (value, &ids),
                    &alternative,
                    &at,
                );
                *coverage.entry("zero").or_default() += 1;
            }
        }

        // Genuine successes from context-independent transition models.
        // Only witnesses with at most 16 distinct last IDs fit the tiny width.
        let mut genuine = Vec::new();
        for family in 0..32 {
            let band = first(family, 0);
            for ordinal in 0..band.quota() {
                let position = band.first() + u64::from(ordinal);
                let mut request = vec![b'T'];
                position.encode(&mut request);
                let reply = python.call(&request);
                let mut wire = Wire::new(&reply);
                let witness = wire.ids();
                wire.finish();
                let Some(edges) = functional(&witness) else {
                    continue;
                };
                let at = format!("transition model family {family} ordinal {ordinal}");
                let pinned = pin(&store, &tiny_model(&store, &transitions(&edges)));
                load_python(&mut python, &pinned);
                let backends = Backends::new(&pinned);
                assert!(matches!(backends.loaded, Endpoint::Independent { .. }));
                let (value, ids) =
                    everywhere(&backends, &mut python, &replay, position, ordinal, &at);
                assert_eq!((value, &ids), (F, &witness), "{at}: genuine success");
                // Same verdict with a different thinking trace.
                let alternative: Vec<u32> =
                    [LOW].into_iter().chain(witness.iter().copied()).collect();
                exact_history(
                    &backends,
                    &mut python,
                    &setup,
                    &replay,
                    position,
                    (value, &ids),
                    &alternative,
                    &at,
                );
                genuine.push(family);
                break;
            }
        }
        assert_eq!(
            genuine,
            [10, 11, 17],
            "families with a tiny genuine success"
        );
        coverage.insert("genuine", genuine.len());

        // An unused last ID and a first-position stop on every backend,
        // with a different same-verdict history in each.
        let unused = VOCAB_SIZE - 1;
        for (name, edges, expected, alternative) in [
            (
                "unused ID",
                vec![(THINK_OPEN, unused), (unused, END_OF_TEXT)],
                vec![unused, END_OF_TEXT],
                vec![unused - 1, END_OF_TEXT],
            ),
            (
                "first stop",
                vec![(THINK_OPEN, END_OF_TEXT)],
                vec![END_OF_TEXT],
                vec![154_827],
            ),
        ] {
            let pinned = pin(&store, &tiny_model(&store, &transitions(&edges)));
            load_python(&mut python, &pinned);
            let backends = Backends::new(&pinned);
            for family in [0, 2, 3, 19] {
                let band = first(family, 0);
                let at = format!("{name} model family {family}");
                let (value, ids) =
                    everywhere(&backends, &mut python, &replay, band.first(), 0, &at);
                assert_eq!((value, &ids), (0, &expected), "{at}");
                exact_history(
                    &backends,
                    &mut python,
                    &setup,
                    &replay,
                    band.first(),
                    (value, &ids),
                    &alternative,
                    &at,
                );
                *coverage.entry(name).or_default() += 1;
            }
        }

        // A context-dependent general model through every backend.
        let pinned = pin(&store, &tiny_model(&store, &context()));
        load_python(&mut python, &pinned);
        let backends = Backends::new(&pinned);
        assert!(matches!(backends.loaded, Endpoint::General(_)));
        for (family, level) in [(0, 0), (1, 0), (2, 0), (4, 1), (10, 0), (17, 0), (30, 1)] {
            let band = first(family, level);
            let at = format!("context model family {family} level {level}");
            let (value, ids) = everywhere(&backends, &mut python, &replay, band.first(), 0, &at);
            let alternative = same_verdict(&ids);
            exact_history(
                &backends,
                &mut python,
                &setup,
                &replay,
                band.first(),
                (value, &ids),
                &alternative,
                &at,
            );
            *coverage.entry("context").or_default() += 1;
        }
        eprintln!(
            "x1 causal: {coverage:?}, backends {}",
            if cfg!(target_os = "macos") {
                "independent/loaded, cpu, metal"
            } else {
                "independent/loaded, cpu"
            }
        );
    }
}

// ---------------------------------------------------------------------
// Mixed levels, reversed and isolated last ordinals, other scales, a real
// mined delay input, and substitutions both readers must reject.

/// The archived main-one landing's delay seed, verified from its proof.
fn mined_delay_seed() -> Hash {
    use crate::{DelayProof, DrawInput, OrderParameters};
    use nacre_replay::{Stage, Traces, parse_hash};

    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let genesis =
        parse_hash("96784fe4936286469716116fed317b7a7cbe8b9c27df564c499570568ff19b4b").unwrap();
    let traces = Traces::load_archived(repo, genesis).unwrap();
    let stage = Stage::MainOne;
    let landing = traces.file(stage).blocks().last().unwrap();
    let claim =
        |name: &str| parse_hash(landing.summary["improvement"][name].as_str().unwrap()).unwrap();
    let parameters = OrderParameters::private_tiny();
    let delay = traces.get(stage, "DelayProof", &claim("delay")).unwrap();
    let proof = DelayProof::decode_with(delay.wire(), &parameters).unwrap();
    let input_id = parse_hash(delay.inputs()["initial"].as_str().unwrap()).unwrap();
    let input =
        DrawInput::decode_exact(traces.get(stage, "DrawInput", &input_id).unwrap().wire()).unwrap();
    assert_eq!(traces.block(stage, input.s).unwrap().id, input.block_id);
    let seed = proof.verify(&input, &parameters).unwrap().hash();
    assert_eq!(seed, claim("seed"), "the mined delay output");
    seed
}

fn band_of(setup: &Setup, family: u64, level: u8) -> nacre_rules::outcome::Band {
    *setup
        .schedule
        .bands()
        .iter()
        .find(|band| band.family().id == family && band.level() == level)
        .unwrap()
}

/// The Rust prompt and tape of a key, wherever its band sits.
fn rust_build(setup: &Setup, position: u64) -> (Vec<u32>, Vec<u8>) {
    let source = setup.source();
    let job = validate(setup, &source, position);
    let (prompt, _, tape) = recorded_build(&job);
    (prompt, tape)
}

fn python_read(
    python: &mut Python,
    comparison: u64,
    position: u64,
    raw: &[u8],
) -> Result<Vec<u8>, String> {
    let mut request = vec![b'X'];
    comparison.encode(&mut request);
    position.encode(&mut request);
    (raw.len() as u32).encode(&mut request);
    request.extend(raw);
    let reply = python.call(&request);
    let mut wire = Wire::new(&reply);
    match wire.u8() {
        0 => {
            let row = wire.counted().to_vec();
            wire.finish();
            Ok(row)
        }
        _ => Err(String::from_utf8_lossy(wire.take(wire.0.len())).into_owned()),
    }
}

#[test]
fn mixed_scales_last_ordinals_mined_delay_and_substitutions() {
    let mut python = Python::start();
    let seed = SEEDS[2];

    // Mixed levels at r=4. Only each band's last ordinal, last band first.
    let mut levels = [0; 32];
    for (family, level) in levels.iter_mut().enumerate() {
        *level = (family % 8) as u8;
    }
    let mixed = Setup::new(seed, 4, ALL, levels);
    mixed.open(&mut python);
    let mut last = 0;
    for band in mixed.schedule.bands().iter().rev() {
        let position = band.first() + u64::from(band.quota()) - 1;
        let (key, _) = sweep_job(&mixed, &mut python, position);
        assert_eq!(key.ordinal, band.quota() - 1);
        last += 1;
    }
    assert_eq!(last, 32 + 28);

    // The same low band at r=1, r=2 and r=4 is the same job at another
    // position: identical prompt and draws on both ends.
    let r1 = Setup::new(seed, 1, ALL, [0; 32]);
    let r2 = Setup::new(seed, 2, ALL, [3; 32]);
    for family in 0..32 {
        let mut builds = Vec::new();
        for setup in [&r1, &r2, &mixed] {
            setup.open(&mut python);
            let band = band_of(setup, family, 0);
            let position = band.first() + 1;
            let (key, _) = sweep_job(setup, &mut python, position);
            assert_eq!((key.family, key.level, key.ordinal), (family, 0, 1));
            builds.push((position, rust_build(setup, position)));
        }
        assert!(
            builds.windows(2).all(|pair| pair[0].1 == pair[1].1),
            "family {family}"
        );
        // Family 0's first band starts at 1544 on every scale.
        let moved = builds.windows(2).all(|pair| pair[0].0 != pair[1].0);
        assert_eq!(moved, family > 0, "family {family} positions");
    }

    // A changed View changes Draw 2 on both ends even though every
    // generated job is unchanged.
    let mut other_view = Setup::new(seed, 1, ALL, [0; 32]);
    other_view.draw.base.pool = [0x5b; 32];
    other_view.draw_id = other_view.draw.hash();
    assert_ne!(other_view.draw_id, r1.draw_id);
    other_view.open(&mut python);
    for family in [0, 3, 31] {
        let position = band_of(&other_view, family, 0).first();
        sweep_job(&other_view, &mut python, position);
        assert_eq!(rust_build(&other_view, position), rust_build(&r1, position));
    }

    // The real mined delay input: every generated position at r=1.
    let mined = Setup::new(mined_delay_seed(), 1, ALL, [0; 32]);
    mined.open(&mut python);
    let mut generated = BTreeMap::new();
    for position in STORED..mined.schedule.rows() {
        let (_, endpoints) = sweep_job(&mined, &mut python, position);
        generated.insert(position, endpoints);
    }
    assert_eq!(generated.len(), 560);
    verify_panel(&mined, &mut python, 1, &generated);

    // Substituted coordinates and keys. R-I refuses a claimed ordinal or
    // kind that differs from the schedule before any build.
    let source = mined.source();
    let position = band_of(&mined, 7, 0).first() + 3;
    for (kind, ordinal, stage) in [
        (GENERATED_KIND, 4, "generated ordinal"),
        (24, 3, "generated kind or position"),
    ] {
        assert!(matches!(
            families::Job::validate(&source, position, kind, ordinal),
            Err(families::Error::InvalidCommitment(field)) if field == stage
        ));
    }
    assert!(matches!(
        families::Job::validate(&source, mined.schedule.rows(), GENERATED_KIND, 0),
        Err(families::Error::InvalidCommitment("generated position"))
    ));

    // Both row readers accept the valid row and re-encode it exactly, and
    // reject a bad ID on either side alone, a shifted position and a
    // substituted ordinal with all framing intact.
    let layout = mined.layout();
    let mut row = Vec::new();
    layout
        .write_row(
            &mut row,
            1,
            position,
            [(0, &[]), (0, &[])],
            [&SWEEP_A, &SWEEP_B],
        )
        .unwrap();
    assert_eq!(python_read(&mut python, 1, position, &row).unwrap(), row);
    layout.read_exact_row(&row, 1, position).unwrap();
    let header = 8 + 8 + 1 + 4;
    let scores = 2 * 9;
    let first_id = header + scores + 1;
    let second_id = first_id + 4 * SWEEP_A.len() + 1;
    let mut cases: Vec<(&str, Vec<u8>, u64)> = Vec::new();
    for (name, offset) in [("first side", first_id), ("second side", second_id + 4)] {
        let mut bad = row.clone();
        bad[offset..offset + 4].copy_from_slice(&VOCAB_SIZE.to_le_bytes());
        cases.push((name, bad, position));
    }
    let mut ordinal = row.clone();
    ordinal[17..21].copy_from_slice(&4u32.to_le_bytes());
    cases.push(("substituted ordinal", ordinal, position));
    cases.push(("shifted position", row.clone(), position + 1));
    let mut stop = row.clone();
    stop[second_id + 8..second_id + 12].copy_from_slice(&OBSERVATION.to_le_bytes());
    for (name, raw, at) in cases {
        assert!(
            layout.read_exact_row(&raw, 1, at).is_err(),
            "Rust reader: {name}"
        );
        assert!(
            python_read(&mut python, 1, at, &raw).is_err(),
            "Python reader: {name}"
        );
    }
    // A legal but different stop is a well-formed row on both readers.
    layout.read_exact_row(&stop, 1, position).unwrap();
    assert_eq!(python_read(&mut python, 1, position, &stop).unwrap(), stop);

    // A duplicate replacing the next row at equal count fails both scans at
    // the row check. Rebind the root over the mutated rows first.
    let (list, shape) = write_panel(&mined, 1, &generated);
    let layout_columns =
        columns::RowLayout::regular(mined.draw_id, &stored_entries(), &mined.schedule).unwrap();
    let mut reader = nacre_codec::Reader::new(&list);
    nacre_codec::VarU64::decode(&mut reader).unwrap();
    let mut rows = Vec::new();
    for flat in 0..shape.item_count() {
        let (comparison, position) = shape.locate(flat).unwrap();
        let row = mined
            .layout()
            .read_row(&mut reader, comparison, position)
            .unwrap();
        rows.push(row.raw.to_vec());
    }
    let target = STORED as usize + 5;
    rows[target] = rows[target - 1].clone();
    let mut duplicated = nacre_codec::VarU64(shape.item_count()).encode_to_vec();
    rows.iter().for_each(|row| duplicated.extend(row));
    let mut prefix = 3u16.encode_to_vec();
    prefix.extend(mined.draw_id);
    prefix.extend(MODELS[0]);
    prefix.extend(MODELS[1]);
    let root = merkle_root_iter(rows.iter().map(|row| {
        let mut preimage = prefix.clone();
        preimage.extend(row);
        h(HashContext::ExamResult, &preimage)
    }));
    assert_eq!(
        columns::scan(
            &duplicated,
            &layout_columns,
            1,
            &MODELS[..2],
            shape.item_count(),
            &root
        ),
        Err(nacre_codec::Error::InvalidValue("item position"))
    );
    let mut request = vec![b'S'];
    shape.item_count().encode(&mut request);
    1u8.encode(&mut request);
    request.extend(root);
    (duplicated.len() as u64).encode(&mut request);
    request.extend(&duplicated);
    let reply = python.call(&request);
    assert_eq!(
        (reply[0], String::from_utf8_lossy(&reply[1..]).as_ref()),
        (1, "item position"),
        "Python scan of the duplicated row"
    );
}
