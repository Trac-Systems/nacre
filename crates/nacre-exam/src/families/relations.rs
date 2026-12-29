//! Generated digit constraints and relational queries.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const MAX_P: usize = 10;
const SCALAR_CELLS: usize = 16;
const CONSTRAINT_BUILD_CELLS: usize = 6 * MAX_P + SCALAR_CELLS;
const CONSTRAINT_CHECK_CELLS: usize = 4 * MAX_P + SCALAR_CELLS;
const QUERY_CELLS: usize = 8 * MAX_P + 1;
const QUERY_BUILD_CELLS: usize = QUERY_CELLS + SCALAR_CELLS;
const QUERY_CHECK_CELLS: usize = QUERY_CELLS + 4 * MAX_P + SCALAR_CELLS;

type Edges = [[i64; 3]; MAX_P];

struct Query {
    a: [[i64; 3]; 2 * MAX_P],
    b: [[i64; 2]; MAX_P],
    threshold: i64,
}

enum Problem {
    Constraints(Box<Edges>),
    Join(Box<Query>),
}

pub(super) struct State {
    p: usize,
    problem: Problem,
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn build_constraints<R: JobSource>(
    job: &Job<R>,
    p: usize,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<Problem, R> {
    let context = job.context();
    math::record_work(&context, usage, CONSTRAINT_BUILD_CELLS, (4 * p) as u32)?;
    let mut digits = [0; MAX_P];
    for digit in &mut digits[..p] {
        *digit = streams.u(0, 10)?;
    }
    let mut vertices = [0; MAX_P];
    streams.distinct(0, p as u64, &mut vertices[..p])?;
    let triangle = [(0, 1), (1, 2), (2, 0)];
    let links = triangle.into_iter().chain((3..p).map(|j| (j - 1, j)));
    let mut edges = Box::new([[0; 3]; MAX_P]);
    for (edge, (from, to)) in edges[..p].iter_mut().zip(links) {
        let a = vertices[from];
        let b = vertices[to];
        // The shuffles guarantee original indices below p.
        let sum = math::add(
            &context,
            signed(i64::from(digits[a as usize])),
            signed(i64::from(digits[b as usize])),
        )?;
        let label = i64::try_from(sum).map_err(|_| Error::InvalidRules("edge label range"))?;
        *edge = [i64::from(a.min(b)), i64::from(a.max(b)), label];
    }
    let mut order = [0; MAX_P];
    streams.distinct(0, p as u64, &mut order[..p])?;
    notation::prompt(
        job,
        order[..p].iter().flat_map(|&i| edges[i as usize]),
        input,
    )?;
    // Keep the triangle and the path in construction order for the witness.
    Ok(Problem::Constraints(edges))
}

fn build_query<R: JobSource>(
    job: &Job<R>,
    p: usize,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<Problem, R> {
    math::record_work(&job.context(), usage, QUERY_BUILD_CELLS, (8 * p + 1) as u32)?;
    let mut query = Box::new(Query {
        a: [[0; 3]; 2 * MAX_P],
        b: [[0; 2]; MAX_P],
        threshold: 0,
    });
    let n = p as u64;
    for row in &mut query.a[..2 * p] {
        *row = [
            i64::from(streams.u(0, n)?),
            i64::from(streams.u(0, n)?),
            streams.s(0, 99)?,
        ];
    }
    for row in &mut query.b[..p] {
        *row = [i64::from(streams.u(0, n)?), streams.s(0, 99)?];
    }
    query.threshold = streams.s(0, 50)?;
    notation::prompt(
        job,
        query.a[..2 * p]
            .iter()
            .flatten()
            .chain(query.b[..p].iter().flatten())
            .copied()
            .chain([query.threshold]),
        input,
    )?;
    Ok(Problem::Join(query))
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let p = 3 + usize::from(job.context().level());
    if p > MAX_P {
        return Err(Error::InvalidRules("relations level"));
    }
    if !input.is_empty() || streams.usage() != super::DrawUsage::default() {
        return Err(Error::InvalidRules("relations build already started"));
    }
    let problem = match job.context().family() {
        12 => build_constraints(job, p, streams, input, usage)?,
        13 => build_query(job, p, streams, input, usage)?,
        _ => return Err(job.refusal()),
    };
    Ok(State { p, problem })
}

fn constraints_match<R: JobSource>(
    job: &JobContext<'_, R>,
    edges: &Edges,
    p: usize,
    answer: &str,
    usage: &mut StageUsage,
) -> Result<bool, R> {
    math::record_work(job, usage, CONSTRAINT_CHECK_CELLS, 0)?;
    let mut fields = [0; MAX_P];
    let digits = &mut fields[..p];
    if !notation::integer_list(job, answer, digits)? {
        return Ok(false);
    }
    math::record_work(job, usage, CONSTRAINT_CHECK_CELLS, p as u32)?;
    if digits.iter().any(|value| !(0..=9).contains(value)) {
        return Ok(false);
    }
    math::record_work(job, usage, CONSTRAINT_CHECK_CELLS, p as u32)?;
    let mut matches = true;
    for &[a, b, label] in &edges[..p] {
        let sum = math::add(job, signed(digits[a as usize]), signed(digits[b as usize]))?;
        matches &= sum == signed(label);
    }
    Ok(matches)
}

fn query_matches<R: JobSource>(
    job: &JobContext<'_, R>,
    query: &Query,
    p: usize,
    answer: &str,
    usage: &mut StageUsage,
) -> Result<bool, R> {
    math::record_work(job, usage, QUERY_CHECK_CELLS, 0)?;
    let mut fields = [0; 2 * MAX_P];
    if !notation::integer_list(job, answer, &mut fields[..2 * p])? {
        return Ok(false);
    }
    // Visit every A row and candidate pair, then compare in group order.
    math::record_work(job, usage, QUERY_CHECK_CELLS, (2 * p * p + 3 * p) as u32)?;
    let mut totals = [[signed(0); 2]; MAX_P];
    for &[key, group, x] in &query.a[..2 * p] {
        let [count, sum] = &mut totals[group as usize];
        for &[other_key, y] in &query.b[..p] {
            if key != other_key {
                continue;
            }
            let combined = math::add(job, signed(x), signed(y))?;
            if answer_field::<R>(combined)? >= query.threshold {
                *count = math::add(job, *count, signed(1))?;
                *sum = math::add(job, *sum, math::multiply(job, signed(x), signed(y))?)?;
            }
        }
    }

    let mut matches = true;
    let (submitted, _) = fields[..2 * p].as_chunks::<2>();
    for (&[count, sum], &[submitted_count, submitted_sum]) in totals[..p].iter().zip(submitted) {
        matches &= answer_field::<R>(count)? == submitted_count;
        matches &= answer_field::<R>(sum)? == submitted_sum;
    }
    Ok(matches)
}

fn answer_field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("relations field range"))
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let family = match &state.problem {
        Problem::Constraints(_) => 12,
        Problem::Join(_) => 13,
    };
    if family != job.family() || state.p != 3 + usize::from(job.level()) {
        return Err(Error::InvalidRules("relations state context"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    let matches = match state.problem {
        Problem::Constraints(edges) => constraints_match(job, &edges, state.p, answer, usage)?,
        Problem::Join(query) => query_matches(job, &query, state.p, answer, usage)?,
    };
    Ok(if matches { Turn::Pass } else { Turn::Fail })
}

#[cfg(test)]
fn spell_witness<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    space: super::SpaceId,
    usage: &mut StageUsage,
) -> Result<Vec<u32>, R> {
    let p = state.p;
    let mut fields = [0; 2 * MAX_P];
    let len = match state.problem {
        Problem::Constraints(edges) => {
            math::record_work(job, usage, CONSTRAINT_BUILD_CELLS, p as u32)?;
            let [a, b, first] = edges[0];
            let [c, d, opposite] = edges[1];
            let root = if a == c || a == d { b } else { a };
            fields[root as usize] = (first + edges[2][2] - opposite) / 2;
            let mut placed = [false; MAX_P];
            placed[root as usize] = true;
            // Each edge other than the closing edge adds one new vertex.
            for &[a, b, label] in edges[..p].iter().take(2).chain(&edges[3..p]) {
                let (a, b) = (a as usize, b as usize);
                let (known, next) = if placed[a] { (a, b) } else { (b, a) };
                assert!(placed[known] && !placed[next]);
                fields[next] = label - fields[known];
                placed[next] = true;
            }
            p
        }
        Problem::Join(query) => {
            // Use B as the outer join table and isolate A.x in the threshold.
            math::record_work(
                job,
                usage,
                QUERY_BUILD_CELLS + 2 * MAX_P,
                (2 * p * p + p) as u32,
            )?;
            for &[key, y] in &query.b[..p] {
                for &[other_key, group, x] in &query.a[..2 * p] {
                    if other_key == key && x >= query.threshold - y {
                        fields[2 * group as usize] += 1;
                        fields[2 * group as usize + 1] += x * y;
                    }
                }
            }
            2 * p
        }
    };
    super::answer_witness(
        &format_fields(&fields[..len]),
        space,
        nacre_text::END_OF_TEXT,
    )
}

#[cfg(test)]
fn format_fields(fields: &[i64]) -> String {
    fields
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: super::SpaceId,
    usage: &mut super::BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut input = InputSink::new(job.context().reservations().input);
    let mut streams = Streams::new(job);
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();
    spell_witness(&job.context(), state, space, &mut usage.stage)
}

#[cfg(test)]
mod tests {
    use nacre_codec::Hash;
    use nacre_rules::{
        ParameterTable,
        outcome::{FamilyNotImplemented, GenerationKey, OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder,
        Verdict, WorkLimits, answer_witness,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn position(source: &RuleJobs, family: u64) -> u64 {
        source
            .schedule()
            .bands()
            .iter()
            .rfind(|band| band.family().id == family)
            .unwrap()
            .first()
    }

    fn job(source: &RuleJobs, family: u64) -> Job<RuleJobs> {
        Job::validate(source, position(source, family), GENERATED_KIND, 0).unwrap()
    }

    type Pick = (u64, u32);

    #[derive(Default)]
    struct Overrides<'a> {
        picks: Option<&'a [Pick]>,
        input_cap: Option<usize>,
        level: Option<u8>,
    }

    struct Fixture<'a> {
        source: &'a RuleJobs,
        overrides: Overrides<'a>,
    }

    impl<'a> JobSource for Fixture<'a> {
        type Key = (GenerationKey, Option<&'a [Pick]>);
        type Refusal = FamilyNotImplemented;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let original = self.source.resolve(position)?;
            let mut reservations = original.reservations;
            if let Some(cap) = self.overrides.input_cap {
                reservations.input = InputLimit::AtMost(cap);
            }
            Ok(ResolvedJob {
                key: (original.key, self.overrides.picks),
                seed: original.seed,
                family: original.family,
                generator: original.generator,
                level: self.overrides.level.unwrap_or(original.level),
                factor: original.factor,
                ordinal: original.ordinal,
                reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> FamilyNotImplemented {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(key: &Self::Key, stream: u8, index: u32) -> Hash {
            assert!(key.1.is_none());
            RuleJobs::word(&key.0, stream, index)
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            n: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            if let Some(picks) = key.1 {
                assert_eq!(stream, 0);
                let (range, value) = picks[index as usize];
                assert_eq!(range, n, "pick {index}");
                Ok(value)
            } else {
                RuleJobs::pick(&key.0, stream, index, n)
            }
        }
    }

    fn fixture_job<'a>(
        source: &'a RuleJobs,
        family: u64,
        overrides: Overrides<'a>,
    ) -> Job<Fixture<'a>> {
        let fixture = Fixture { source, overrides };
        Job::validate(&fixture, position(source, family), GENERATED_KIND, 0).unwrap()
    }

    fn push_shuffle(picks: &mut Vec<Pick>, order: &[usize]) {
        let mut suffix: Vec<_> = (0..order.len()).collect();
        for (i, &item) in order.iter().enumerate() {
            let offset = suffix[i..].iter().position(|&slot| slot == item).unwrap();
            picks.push(((order.len() - i) as u64, offset as u32));
            suffix.swap(i, i + offset);
        }
    }

    fn constraint_picks(digits: &[u32], vertices: &[usize], edges: &[usize]) -> Vec<Pick> {
        let mut picks: Vec<_> = digits.iter().map(|&digit| (10, digit)).collect();
        push_shuffle(&mut picks, vertices);
        push_shuffle(&mut picks, edges);
        picks
    }

    fn signed_pick(bound: i64, value: i64) -> Pick {
        assert!(value != 0 && value.abs() <= bound);
        (
            (2 * bound) as u64,
            (value + bound - i64::from(value > 0)) as u32,
        )
    }

    fn query_picks(a: &[[u32; 2]], x: &[i64], b: &[(u32, i64)], threshold: i64) -> Vec<Pick> {
        let p = b.len() as u64;
        assert_eq!(a.len(), 2 * b.len());
        assert_eq!(a.len(), x.len());
        let mut picks = Vec::new();
        for (&[key, group], &x) in a.iter().zip(x) {
            picks.extend([(p, key), (p, group), signed_pick(99, x)]);
        }
        for &(key, y) in b {
            picks.extend([(p, key), signed_pick(99, y)]);
        }
        picks.push(signed_pick(50, threshold));
        picks
    }

    struct Decoder {
        thought_bytes: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids == [100] {
                return if self.thought_bytes <= remaining {
                    Ok(" ".repeat(self.thought_bytes))
                } else {
                    Err(nacre_text::Error::Invalid("fixture byte budget"))
                };
            }
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("fixture byte budget"));
            }
            let bytes = ids
                .iter()
                .map(|&id| match id {
                    0..=93 => Ok(b'!' + id as u8),
                    101 => Ok(255),
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    const GRAPHIC: Decoder = Decoder { thought_bytes: 0 };

    fn exact_prompt(prompt: &str) -> Vec<u32> {
        [154822, 154824, 154827]
            .into_iter()
            .chain(prompt.bytes().map(|byte| u32::from(byte - 33)))
            .chain([154828, 154841])
            .collect()
    }

    fn history_for(answer: &str, stop: u32) -> Vec<u32> {
        answer_witness::<FamilyNotImplemented>(answer, fixture_space(), stop).unwrap()
    }

    fn replay<R: JobSource<Refusal = FamilyNotImplemented>>(
        job: &Job<R>,
        script: &[u32],
        verdict: Verdict,
    ) -> Counters {
        let mut usage = Counters::default();
        assert_eq!(
            history::replay(job, &GRAPHIC, script, verdict, &mut usage),
            Ok(verdict)
        );
        usage
    }

    fn assert_answer<R: JobSource<Refusal = FamilyNotImplemented>>(
        job: &Job<R>,
        answer: &str,
        verdict: Verdict,
    ) -> Counters {
        replay(job, &history_for(answer, END_OF_TEXT), verdict)
    }

    fn assert_example(
        source: &RuleJobs,
        family: u64,
        picks: &[Pick],
        prompt: &str,
        pass: &str,
        fail: &str,
    ) {
        let job = fixture_job(
            source,
            family,
            Overrides {
                picks: Some(picks),
                ..Overrides::default()
            },
        );
        let mut usage = BuildUsage::default();
        let (input, _) = families::build(&job, &mut usage).unwrap();
        assert_eq!(input, exact_prompt(prompt));
        assert_eq!(usage.draws.words as usize, picks.len());
        assert_eq!(
            families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap(),
            history_for(pass, END_OF_TEXT)
        );
        assert_answer(&job, pass, Verdict::Pass);
        assert_answer(&job, fail, Verdict::Fail);
        let mut answer: Vec<i64> = pass
            .split(',')
            .map(|value| value.parse().unwrap())
            .collect();
        for i in 0..answer.len() {
            answer[i] += 1;
            assert_answer(&job, &format_fields(&answer), Verdict::Fail);
            answer[i] -= 1;
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[12, 13]);
    }

    #[test]
    fn constraints_worked_examples_and_single_field_mutations() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for (digits, edges, prompt, pass, fail) in [
            (
                [1, 2, 3],
                [0, 1, 2],
                "164,0,1,3,1,2,5,0,2,4",
                "1,2,3",
                "1,3,2",
            ),
            (
                [9, 0, 9],
                [2, 0, 1],
                "164,0,2,18,0,1,9,1,2,9",
                "9,0,9",
                "9,1,9",
            ),
            (
                [0, 0, 0],
                [1, 2, 0],
                "164,1,2,0,0,2,0,0,1,0",
                "0,0,0",
                "0,0,1",
            ),
        ] {
            let picks = constraint_picks(&digits, &[0, 1, 2], &edges);
            assert_example(&source, 12, &picks, prompt, pass, fail);
        }
    }

    #[test]
    fn relational_worked_examples_and_single_field_mutations() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for (a, x, b, threshold, prompt, pass, fail) in [
            (
                [[0, 0], [0, 0], [1, 1], [1, 2], [2, 1], [2, 2]],
                [2, 2, -1, 5, -3, 1],
                [(0, 3), (0, 3), (1, 2)],
                1,
                "172,0,0,2,0,0,2,1,1,-1,1,2,5,2,1,-3,2,2,1,0,3,0,3,1,2,1",
                "4,24,1,-2,1,10",
                "1,6,1,-2,1,10",
            ),
            (
                [[1, 0], [1, 1], [1, 2], [1, 0], [1, 1], [1, 2]],
                [2, 3, 4, 5, 6, 7],
                [(2, 1), (2, 2), (2, 3)],
                1,
                "172,1,0,2,1,1,3,1,2,4,1,0,5,1,1,6,1,2,7,2,1,2,2,2,3,1",
                "0,0,0,0,0,0",
                "0,0,1,0,0,0",
            ),
            (
                [[0, 2], [1, 1], [2, 0], [1, 0], [0, 1], [2, 2]],
                [-2, 3, -1, 1, -4, -3],
                [(0, 1), (1, -2), (2, -1)],
                -2,
                "172,0,2,-2,1,1,3,2,0,-1,1,0,1,0,1,-4,2,2,-3,0,1,1,-2,2,-1,-2",
                "2,-1,1,-6,1,-2",
                "1,-2,1,-6,1,-2",
            ),
        ] {
            assert_example(
                &source,
                13,
                &query_picks(&a, &x, &b, threshold),
                prompt,
                pass,
                fail,
            );
        }
    }

    #[test]
    fn constraints_at_maximum_size_keep_original_indices_and_check_the_tail() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        let digits = [0, 0, 0, 9, 0, 9, 9, 0, 9, 9];
        let vertices = [9, 8, 7, 6, 5, 4, 3, 2, 1, 0];
        let order = [6, 0, 8, 7, 1, 3, 4, 5, 2, 9];
        let picks = constraint_picks(&digits, &vertices, &order);
        let job = fixture_job(
            &source,
            12,
            Overrides {
                picks: Some(&picks),
                ..Overrides::default()
            },
        );
        let mut usage = BuildUsage::default();
        let (input, _) = families::build(&job, &mut usage).unwrap();
        let prompt = "171,3,4,9,8,9,18,1,2,0,2,3,9,7,8,9,6,7,9,5,6,18,4,5,9,7,9,9,0,1,0";
        assert_eq!(input, exact_prompt(prompt));
        let pass = "0,0,0,9,0,9,9,0,9,9";
        let passed = assert_answer(&job, pass, Verdict::Pass);
        let failed = assert_answer(&job, "1,0,0,9,0,9,9,0,9,9", Verdict::Fail);
        for i in 1..digits.len() {
            let mut mutated = digits.map(i64::from);
            mutated[i] = 9 - mutated[i];
            let rejected = assert_answer(&job, &format_fields(&mutated), Verdict::Fail);
            assert_eq!(rejected.check.scalar_visits, passed.check.scalar_visits);
        }
        for bad in ["10,0,0,9,0,9,9,0,9,9", "-1,0,0,9,0,9,9,0,9,9"] {
            let rejected = assert_answer(&job, bad, Verdict::Fail);
            assert_eq!(rejected.check.scalar_visits, 10);
        }
        assert_eq!(passed.check.scalar_visits, 20);
        assert_eq!(failed.check.scalar_visits, passed.check.scalar_visits);
        assert_eq!(usage.draws.swap_entries, 10);
        let mut witness = BuildUsage::default();
        assert_eq!(
            families::witness(&job, fixture_space(), &mut witness).unwrap(),
            history_for(pass, END_OF_TEXT)
        );
        eprintln!("constraints extreme: {passed:?}, witness: {witness:?}");
    }

    #[test]
    fn relational_extremes_count_all_pairs_and_check_the_last_sum() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        for (x, y, threshold, count, sum) in [
            (99, 99, 50, 200, 1_960_200),
            (-99, 97, -2, 200, -1_920_600),
            (-99, 97, -1, 0, 0),
            (-99, 99, -1, 200, -1_960_200),
            (-99, -99, -50, 0, 0),
        ] {
            let picks = query_picks(&[[9, 9]; 20], &[x; 20], &[(9, y); 10], threshold);
            let job = fixture_job(
                &source,
                13,
                Overrides {
                    picks: Some(&picks),
                    ..Overrides::default()
                },
            );
            let mut expected = [0; 20];
            expected[18] = count;
            expected[19] = sum;
            let pass = format_fields(&expected);
            let passed = assert_answer(&job, &pass, Verdict::Pass);
            expected[19] += 1;
            let failed = assert_answer(&job, &format_fields(&expected), Verdict::Fail);
            expected[19] -= 1;
            if sum == 1_960_200 {
                for i in 0..19 {
                    expected[i] += 1;
                    let rejected = assert_answer(&job, &format_fields(&expected), Verdict::Fail);
                    assert_eq!(rejected.check.scalar_visits, passed.check.scalar_visits);
                    expected[i] -= 1;
                }
            }
            assert_eq!(passed.check.scalar_visits, 230);
            assert_eq!(failed.check.scalar_visits, passed.check.scalar_visits);
            let mut witness = BuildUsage::default();
            assert_eq!(
                families::witness(&job, fixture_space(), &mut witness).unwrap(),
                history_for(&pass, END_OF_TEXT)
            );
            eprintln!("relational extreme: {passed:?}, witness: {witness:?}");
        }
    }

    #[test]
    fn seeded_draw_recipes_and_witness_bounds_hold_at_every_band() {
        let registry = shadow_registry();
        for (level, factor) in FACTORS.into_iter().enumerate() {
            let source = shadow_jobs(&registry, 2, level as u8);
            let p = 3 + level;
            for family in [12, 13] {
                let job = job(&source, family);
                let limits = job.context().reservations();
                assert_eq!(job.context().factor() as usize, factor);
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);

                let mut draws = Vec::new();
                let mut input = InputSink::new(limits.input);
                let mut stage = StageUsage::default();
                let observed = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| draws.push(draw));
                    build(&job, &mut streams, &mut input, &mut stage).unwrap();
                    streams.usage()
                };
                let expected: Vec<_> = if family == 12 {
                    std::iter::repeat_n(10, p)
                        .chain((1..=p as u64).rev().cycle().take(2 * p))
                        .collect()
                } else {
                    [p as u64, p as u64, 198]
                        .into_iter()
                        .cycle()
                        .take(6 * p)
                        .chain([p as u64, 198].into_iter().cycle().take(2 * p))
                        .chain([100])
                        .collect()
                };
                let words = if family == 12 { 3 * p } else { 8 * p + 1 };
                assert_eq!(draws.len(), words);
                assert_eq!(observed.words as usize, words);
                for (index, (draw, range)) in draws.into_iter().zip(expected).enumerate() {
                    assert_eq!(
                        draw,
                        Draw {
                            stream: 0,
                            index: index as u32,
                            range: Some(range)
                        }
                    );
                }
                assert!(observed.swap_entries <= if family == 12 { p } else { 0 });
                let input_bound = if family == 12 { 8 + 7 * p } else { 12 + 22 * p };
                assert!(input.len() <= input_bound.min(128 + 4 * p * p).min(limits.input.ids()));
                let mut witness_usage = BuildUsage::default();
                let witness = families::witness(&job, fixture_space(), &mut witness_usage).unwrap();
                assert_eq!(witness_usage.draws, observed);
                assert_eq!(witness_usage.stage.input_ids, input.len());
                let common_output = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                let b10 = 12.max(13 * p + 2);
                let output_bound = if family == 12 { 2 * p + 1 } else { 13 * p + 2 };
                assert!(
                    witness.len()
                        <= output_bound
                            .min(b10)
                            .min(common_output)
                            .min(limits.output_ids)
                );

                let counters = replay(&job, &witness, Verdict::Pass);
                assert_eq!(counters.build.draws, observed);
                assert_eq!(counters.build.stage.input_ids, input.len());
                assert_eq!(counters.build.stage.scalar_visits, stage.scalar_visits);
                assert_eq!(counters.check.turns, 1);
                assert_eq!(counters.check.output_ids, witness.len());
                assert_eq!(counters.check.decoded_bytes, witness.len() - 2);
                for usage in [counters.build.stage, witness_usage.stage, counters.check] {
                    assert!(usage.arithmetic_cells <= (1 << 16));
                    assert!(usage.scalar_visits <= (1 << 20));
                    assert!(usage.decoded_bytes <= limits.decoded_bytes);
                }
                eprintln!(
                    "family {family} level {level}: {counters:?}, witness: {witness_usage:?}"
                );
            }
        }
    }

    #[test]
    fn endpoint_input_output_and_decoded_byte_neighbours_at_every_band() {
        let registry = shadow_registry();
        for level in 0..=7 {
            let source = shadow_jobs(&registry, 2, level);
            for family in [12, 13] {
                let job = job(&source, family);
                let limits = job.context().reservations();
                let (input, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                for cap in input.len() - 1..=input.len() + 1 {
                    let boundary = fixture_job(
                        &source,
                        family,
                        Overrides {
                            input_cap: Some(cap),
                            ..Overrides::default()
                        },
                    );
                    let generated =
                        families::build(&boundary, &mut BuildUsage::default()).map(|(ids, _)| ids);
                    if cap < input.len() {
                        assert_eq!(generated, Err(Error::InvalidRules("scripted input length")));
                    } else {
                        assert_eq!(generated, Ok(input.clone()));
                    }
                }

                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                for total in limits.output_ids - 1..=limits.output_ids + 1 {
                    let mut script = vec![0; total - witness.len()];
                    script.extend_from_slice(&witness);
                    let mut ids = script.iter().copied();
                    let fits = total <= limits.output_ids;
                    let counted = total.min(limits.output_ids);
                    let verdict = if fits { Verdict::Pass } else { Verdict::Fail };
                    let mut usage = Counters::default();
                    assert_eq!(
                        history::greedy(&job, &GRAPHIC, |_| Ok(ids.next().unwrap()), &mut usage),
                        Ok((script[..counted].to_vec(), verdict))
                    );
                    assert_eq!(usage.check.output_ids, counted);
                    assert_eq!(ids.next(), (!fits).then_some(END_OF_TEXT));
                    replay(&job, &script[..counted], verdict);
                    if !fits {
                        assert_eq!(
                            history::replay(
                                &job,
                                &GRAPHIC,
                                &script,
                                Verdict::Fail,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }
                }

                let mut script = vec![100];
                script.extend_from_slice(&witness);
                for total in limits.decoded_bytes - 1..=limits.decoded_bytes + 1 {
                    let thought_bytes = total - (witness.len() - 2);
                    let decoder = Decoder { thought_bytes };
                    let fits = total <= limits.decoded_bytes;
                    let verdict = if fits { Verdict::Pass } else { Verdict::Fail };
                    let mut usage = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &script, verdict, &mut usage),
                        Ok(verdict)
                    );
                    assert_eq!(usage.check.output_ids, script.len());
                    assert_eq!(
                        usage.check.decoded_bytes,
                        if fits { total } else { thought_bytes }
                    );
                    assert_eq!(usage.check.scalar_visits > 0, fits);
                }
            }
        }
    }

    #[test]
    fn work_reservation_neighbours_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        for (level, factor) in FACTORS.into_iter().enumerate() {
            let plan =
                Plan::new(&registry, 2, vec![level as u8; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let required = 134_217_728 * factor as u128;
            for available in required - 1..=required + 1 {
                for reserved in [[available, required], [required, available]] {
                    let source =
                        RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reserved)
                            .unwrap();
                    for family in [12, 13] {
                        let outcome =
                            Job::validate(&source, position(&source, family), GENERATED_KIND, 0)
                                .and_then(|job| {
                                    let limits = job.context().reservations();
                                    assert_eq!(limits.build_work, required);
                                    assert_eq!(limits.check_work, required);
                                    families::build(&job, &mut BuildUsage::default())
                                        .map(|(ids, _)| ids.len())
                                });
                        if available < required {
                            assert_eq!(
                                outcome,
                                Err(Error::InvalidRules("outcome work reservation"))
                            );
                        } else {
                            assert!(outcome.unwrap() > 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn maximum_order_and_prefilled_phase_counter_neighbours() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        for family in [12, 13] {
            for level in [6, 7, 8] {
                let boundary = fixture_job(
                    &source,
                    family,
                    Overrides {
                        level: Some(level),
                        ..Overrides::default()
                    },
                );
                let mut usage = BuildUsage::default();
                let result = families::build(&boundary, &mut usage);
                if level <= 7 {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("relations level"))
                    ));
                    assert_eq!(usage, BuildUsage::default());
                }
            }
            let job = job(&source, family);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = GRAPHIC
                .decode_span(&witness[1..witness.len() - 1], 8192)
                .unwrap();
            let observed = replay(&job, &witness, Verdict::Pass);
            let limits = WorkLimits::for_family(family);
            let visit_cap = limits.scalar_visits.unwrap();
            let cell_cap = limits.arithmetic_cells.unwrap();

            let run = |check: bool, stage: StageUsage| {
                let mut usage = BuildUsage::default();
                if check {
                    let (_, attempt) = families::build(&job, &mut usage).unwrap();
                    let mut stage = stage;
                    let outcome = attempt
                        .check_turn(TurnInput::Answer(&answer), &mut stage)
                        .map(|turn| {
                            assert!(matches!(turn, Turn::Pass));
                        });
                    (outcome, stage, usage.draws)
                } else {
                    usage.stage = stage;
                    let outcome = families::build(&job, &mut usage).map(|_| ());
                    (outcome, usage.stage, usage.draws)
                }
            };

            for (check, measured) in [(false, observed.build.stage), (true, observed.check)] {
                for visits in visit_cap - 1..=visit_cap + 1 {
                    let prefilled = StageUsage {
                        scalar_visits: visits - measured.scalar_visits,
                        ..StageUsage::default()
                    };
                    let (result, stage, _) = run(check, prefilled);
                    if visits <= visit_cap {
                        assert_eq!(result, Ok(()));
                        assert_eq!(stage.scalar_visits, visits);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scalar visit limit")));
                        assert!(stage.scalar_visits <= visit_cap);
                    }
                }
                let over_visit = StageUsage {
                    scalar_visits: visit_cap + 1,
                    ..StageUsage::default()
                };
                let (result, stage, draws) = run(check, over_visit);
                assert_eq!(result, Err(Error::InvalidRules("scalar visit limit")));
                assert_eq!(stage, over_visit);
                if !check {
                    assert_eq!(draws, families::DrawUsage::default());
                }
                for cells in cell_cap - 1..=cell_cap + 1 {
                    let prefilled = StageUsage {
                        arithmetic_cells: cells,
                        ..StageUsage::default()
                    };
                    let (result, stage, draws) = run(check, prefilled);
                    if cells <= cell_cap {
                        assert_eq!(result, Ok(()));
                        assert_eq!(stage.arithmetic_cells, cells);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("arithmetic scratch limit")));
                        assert_eq!(stage, prefilled);
                        if !check {
                            assert_eq!(draws, families::DrawUsage::default());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn shared_pick_and_sparse_entry_neighbours_for_rows_jobs() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        for family in [12, 13] {
            let job = job(&source, family);
            let mut streams = Streams::new(&job);
            for _ in 0..255 {
                streams.pick(0, 1).unwrap();
            }
            assert_eq!(streams.usage().words, 255);
            streams.pick(0, 1).unwrap();
            assert_eq!(streams.usage().words, 256);
            assert_eq!(
                streams.pick(0, 1),
                Err(Error::InvalidRules("generated word limit"))
            );
            assert_eq!(streams.usage().words, 256);

            for entries in [255u32, 256, 257] {
                // Touch both ends of each swap in a population wider than the
                // families' own permutations. Reuse one partner for odd totals.
                let count = entries.div_ceil(2);
                let shared = entries % 2;
                let picks: Vec<_> = (0..count)
                    .map(|j| {
                        (
                            0,
                            j,
                            u64::from(2 * count - j),
                            count + j.saturating_sub(shared) - j,
                        )
                    })
                    .collect();
                let mut streams = Streams::prescribed(&job, &picks).unwrap();
                let mut result = vec![u32::MAX; count as usize];
                let drawn = streams.distinct(0, u64::from(2 * count), &mut result);
                if entries <= 256 {
                    drawn.unwrap();
                    assert_eq!(streams.usage().swap_entries, entries as usize);
                } else {
                    assert_eq!(
                        drawn,
                        Err(Error::InvalidRules("generated swap entry limit"))
                    );
                    assert_eq!(streams.usage().swap_entries, 255);
                    assert_eq!(result.last(), Some(&u32::MAX));
                }
            }
        }
    }

    #[test]
    fn build_requires_fresh_streams_and_checker_rejects_mismatched_family() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        let constraints = job(&source, 12);
        let query = job(&source, 13);
        let mut streams = Streams::new(&constraints);
        let mut input = InputSink::new(constraints.context().reservations().input);
        let state = build(
            &constraints,
            &mut streams,
            &mut input,
            &mut StageUsage::default(),
        )
        .unwrap();
        let mut usage = StageUsage::default();
        assert!(matches!(
            check_turn(
                &query.context(),
                state,
                TurnInput::Answer("0,0,0"),
                &mut usage
            ),
            Err(Error::InvalidRules("relations state context"))
        ));
        assert_eq!(usage, StageUsage::default());
        let mut input = InputSink::new(constraints.context().reservations().input);
        assert!(matches!(
            build(&constraints, &mut streams, &mut input, &mut usage),
            Err(Error::InvalidRules("relations build already started"))
        ));
        assert!(input.is_empty());
        assert_eq!(usage, StageUsage::default());
        assert_eq!(streams.usage().words, 9);
    }

    #[test]
    fn canonical_fields_and_history_framing() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for family in [12, 13] {
            let job = job(&source, family);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = GRAPHIC
                .decode_span(&witness[1..witness.len() - 1], 8192)
                .unwrap();
            replay(&job, &history_for(&answer, END_OF_TEXT), Verdict::Pass);
            replay(&job, &history_for(&answer, USER), Verdict::Pass);
            let (_, rest) = answer.split_once(',').unwrap();
            for field in [
                "+1",
                "00",
                "-0",
                "9223372036854775808",
                "-9223372036854775809",
                " 1",
                "",
            ] {
                assert_answer(&job, &format!("{field},{rest}"), Verdict::Fail);
            }
            assert_answer(&job, &format!("{answer},"), Verdict::Fail);
            assert_answer(&job, rest, Verdict::Fail);
            for invalid in [
                vec![END_OF_TEXT],
                vec![THINK_CLOSE, OBSERVATION],
                witness[1..].to_vec(),
                [vec![THINK_CLOSE], witness.clone()].concat(),
                [vec![101], witness.clone()].concat(),
                [vec![154819], witness.clone()].concat(),
            ] {
                replay(&job, &invalid, Verdict::Fail);
            }
            let cut = &witness[..witness.len() - 1];
            assert_eq!(
                history::replay(&job, &GRAPHIC, cut, Verdict::Fail, &mut Counters::default()),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
            assert_eq!(
                history::replay(
                    &job,
                    &GRAPHIC,
                    &witness,
                    Verdict::Fail,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("generated verdict"))
            );
        }
    }
}
