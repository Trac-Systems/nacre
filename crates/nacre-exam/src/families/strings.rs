//! Synthetic sequence alignment, wildcard matching and scalar encoding.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const MAX_P: usize = 10;
const MAX_WORD: usize = 4 * MAX_P;
const MAX_FIELDS: usize = 2 + 6 * MAX_P;
const ALIGNMENT: u64 = 18;
const PATTERNS: u64 = 22;
const PROMPT_OVERHEAD: usize = 8;
const GAP: Signed = Signed::new(true, 2);

pub(super) struct State {
    family: u64,
    p: usize,
    operands: Vec<u32>,
}

fn order(level: u8) -> Option<usize> {
    let p = 3 + usize::from(level);
    (p <= MAX_P).then_some(p)
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let family = context.family();
    if job.resolved().generator != 1 {
        return Err(context.refusal());
    }
    let p = order(context.level()).ok_or(Error::InvalidRules("string level"))?;
    let (populations, operand_ids): (&[(usize, u64)], usize) = match family {
        ALIGNMENT => (&[(8 * p + 2, 4)], 2 * (8 * p + 2)),
        // The symbols take two IDs each and a scalar takes up to six.
        PATTERNS => (&[(4 * p, 4), (p, 5), (p, 55_296)], 16 * p),
        _ => return Err(context.refusal()),
    };
    if !input.is_empty() || streams.usage() != super::DrawUsage::default() {
        return Err(Error::InvalidRules("string build must start fresh"));
    }
    if context.reservations().input.ids() < PROMPT_OVERHEAD + operand_ids {
        return Err(Error::InvalidRules("scripted input length"));
    }
    let total = populations.iter().map(|&(count, _)| count).sum::<usize>();
    math::record_work(&context, usage, total + 2, total as u32)?;
    let mut operands = Vec::with_capacity(total);
    for &(count, population) in populations {
        for _ in 0..count {
            operands.push(streams.u(0, population)?);
        }
    }
    notation::prompt(job, operands.iter().copied().map(i64::from), input)?;
    Ok(State {
        family,
        p,
        operands,
    })
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    if job.family() != state.family || order(job.level()) != Some(state.p) {
        return Err(Error::InvalidRules("string state context"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    // The two fixed answer buffers and the live operands persist through solving.
    // Sixteen cells cover loop indices, candidate scores and encoder temporaries.
    let live_cells = state.operands.len() + 2 * MAX_FIELDS + 16;
    math::record_work(job, usage, live_cells, 0)?;
    let mut expected = [0; MAX_FIELDS];
    let (word, rest) = state.operands.split_at(4 * state.p);
    let arity = if state.family == ALIGNMENT {
        let (other, pattern) = rest.split_at(word.len());
        expected[..3].copy_from_slice(&alignment_answer(
            job, word, other, pattern, live_cells, usage,
        )?);
        3
    } else {
        let (pattern, scalars) = rest.split_at(state.p);
        pattern_answer(job, word, pattern, scalars, &mut expected, usage)?
    };
    let expected = &expected[..arity];
    let mut submitted = [0; MAX_FIELDS];
    let submitted = &mut submitted[..arity];
    if !notation::integer_list(job, answer, submitted)? {
        return Ok(Turn::Fail);
    }
    math::record_work(job, usage, live_cells, arity as u32)?;
    Ok(if submitted == expected {
        Turn::Pass
    } else {
        Turn::Fail
    })
}

fn score_key(score: Signed) -> (bool, u128) {
    if score.is_negative() {
        (false, u128::MAX - score.magnitude())
    } else {
        (true, score.magnitude())
    }
}

fn alignment_answer<R: JobSource>(
    job: &JobContext<'_, R>,
    first: &[u32],
    second: &[u32],
    pattern: &[u32],
    live_cells: usize,
    usage: &mut StageUsage,
) -> Result<[i64; 3], R> {
    let width = second.len() + 1;
    let cells = (first.len() + 1) * width;
    let starts = first.len() + second.len() - 2;
    math::record_work(
        job,
        usage,
        live_cells + 2 * (MAX_WORD + 1),
        (cells + starts) as u32,
    )?;
    let mut previous = [Signed::new(false, 0); MAX_WORD + 1];
    let mut current = previous;
    for col in 1..width {
        previous[col] = math::add(job, previous[col - 1], GAP)?;
    }
    for &left in first {
        current[0] = math::add(job, previous[0], GAP)?;
        for (col, &right) in second.iter().enumerate() {
            let substitution = if left == right {
                Signed::new(false, 2)
            } else {
                Signed::new(true, 1)
            };
            let candidates = [
                math::add(job, previous[col], substitution)?,
                math::add(job, previous[col + 1], GAP)?,
                math::add(job, current[col], GAP)?,
            ];
            current[col + 1] = candidates
                .into_iter()
                .max_by_key(|&score| score_key(score))
                .unwrap();
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let score = i64::try_from(previous[second.len()])
        .map_err(|_| Error::InvalidRules("alignment score range"))?;
    let count = |word: &[u32]| word.windows(2).filter(|&pair| pair == pattern).count() as i64;
    Ok([score, count(first), count(second)])
}

fn pattern_answer<R: JobSource>(
    job: &JobContext<'_, R>,
    word: &[u32],
    pattern: &[u32],
    scalars: &[u32],
    fields: &mut [i64; MAX_FIELDS],
    usage: &mut StageUsage,
) -> Result<usize, R> {
    let starts = word.len() - pattern.len() + 1;
    let scan_visits = starts * (1 + pattern.len()) + scalars.len();
    math::record_work(job, usage, 0, scan_visits as u32)?;
    let mut end = 1;
    for (start, candidate) in word.windows(pattern.len()).enumerate() {
        let mut matches = true;
        for (&symbol, &rule) in candidate.iter().zip(pattern) {
            matches &= rule == 4 || rule == symbol;
        }
        if matches {
            fields[end] = start as i64;
            end += 1;
        }
    }
    fields[0] = (end - 1) as i64;
    for &scalar in scalars.iter().rev() {
        let (bytes, len) = utf8(scalar);
        math::record_work(job, usage, 0, len as u32)?;
        for byte in &bytes[..len] {
            fields[end] = i64::from(*byte);
            end += 1;
        }
    }
    Ok(end)
}

// Drawn values end at U+D7FF, below the surrogate range.
fn utf8(scalar: u32) -> ([u8; 3], usize) {
    let low = (scalar & 0x3f) as u8 | 0x80;
    match scalar {
        0..=0x7f => ([scalar as u8, 0, 0], 1),
        0x80..=0x7ff => ([(scalar >> 6) as u8 | 0xc0, low, 0], 2),
        _ => (
            [
                (scalar >> 12) as u8 | 0xe0,
                ((scalar >> 6) & 0x3f) as u8 | 0x80,
                low,
            ],
            3,
        ),
    }
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: super::SpaceId,
    usage: &mut super::BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut streams = Streams::new(job);
    let mut input = InputSink::new(job.resolved().reservations.input);
    let built = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = built?;
    usage.stage.input_ids = input.len();
    let answer = witness_answer(&job.context(), &state, &mut usage.stage)?;
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
fn witness_answer<R: JobSource>(
    job: &JobContext<'_, R>,
    state: &State,
    usage: &mut StageUsage,
) -> Result<String, R> {
    use std::fmt::Write;

    let (word, rest) = state.operands.split_at(4 * state.p);
    if state.family == ALIGNMENT {
        let n = word.len();
        let (other, pattern) = rest.split_at(n);
        let width = n + 1;
        let cells = width * width;
        let visits = cells + 2 * (n - 1) + 3;
        math::record_work(job, usage, cells + state.operands.len() + 16, visits as u32)?;
        // Construct the witness with a full matrix and ordinary small integers.
        // Even a path using only gaps has magnitude at most 4n.
        let mut matrix = vec![0i64; cells];
        for k in 1..width {
            let border = -2 * k as i64;
            matrix[k] = border;
            matrix[k * width] = border;
        }
        for row in 1..width {
            for col in 1..width {
                let tile = row * width + col;
                let diagonal = matrix[tile - width - 1];
                let score = if word[row - 1] == other[col - 1] {
                    2
                } else {
                    -1
                };
                matrix[tile] =
                    (diagonal + score).max(matrix[tile - 1].max(matrix[tile - width]) - 2);
            }
        }
        let count = |symbols: &[u32]| {
            (1..n)
                .filter(|&i| symbols[i - 1] == pattern[0] && symbols[i] == pattern[1])
                .count()
        };
        Ok(format!(
            "{},{},{}",
            matrix[cells - 1],
            count(word),
            count(other)
        ))
    } else {
        let (pattern, scalars) = rest.split_at(state.p);
        let starts = word.len() - pattern.len() + 1;
        let visits = starts * (pattern.len() + 2) + 7 * scalars.len() + 1;
        math::record_work(
            job,
            usage,
            state.operands.len() + starts + 16,
            visits as u32,
        )?;
        let indices: Vec<_> = (0..starts)
            .filter(|&start| {
                !pattern
                    .iter()
                    .enumerate()
                    .any(|(offset, &rule)| rule != 4 && word[start + offset] != rule)
            })
            .collect();
        let mut answer = indices.len().to_string();
        for index in indices {
            write!(answer, ",{index}").unwrap();
        }
        for &scalar in scalars.iter().rev() {
            let character = char::from_u32(scalar).ok_or(Error::InvalidRules("string scalar"))?;
            for byte in character.encode_utf8(&mut [0; 4]).bytes() {
                write!(answer, ",{byte}").unwrap();
            }
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_rules::{
        ParameterTable,
        outcome::{OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder,
        Verdict, WorkLimits,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn band_job(family: u64, level: u8) -> Job<RuleJobs> {
        let registry = shadow_registry();
        let source = shadow_jobs(&registry, 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn ranges(family: u64, p: usize) -> impl Iterator<Item = u64> {
        let counts = if family == 18 {
            [8 * p + 2, 0, 0]
        } else {
            [4 * p, p, p]
        };
        [4, 5, 55_296]
            .into_iter()
            .zip(counts)
            .flat_map(|(range, count)| std::iter::repeat_n(range, count))
    }

    struct Scripted {
        template: Job<RuleJobs>,
        operands: Vec<u32>,
        input_limit: InputLimit,
    }

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.template.position());
            let job = self.template.resolved();
            let p = 3 + usize::from(job.level);
            let picks: Vec<_> = ranges(job.family, p)
                .zip(self.operands.iter().copied())
                .collect();
            assert_eq!(picks.len(), ranges(job.family, p).count());
            assert_eq!(picks.len(), self.operands.len());
            Ok(ResolvedJob {
                key: picks,
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: job.level,
                factor: job.factor,
                ordinal: job.ordinal,
                reservations: families::Reservations {
                    input: self.input_limit,
                    ..job.reservations
                },
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("string families use picks")
        }

        fn pick(
            picks: &Self::Key,
            stream: u8,
            index: u32,
            range: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            let (expected, offset) = picks[index as usize];
            assert_eq!((stream, range), (0, expected));
            Ok(offset)
        }
    }

    fn scripted(family: u64, level: u8, operands: Vec<u32>) -> Job<Scripted> {
        let template = band_job(family, level);
        let position = template.position();
        let input_limit = template.resolved().reservations.input;
        Job::validate(
            &Scripted {
                template,
                operands,
                input_limit,
            },
            position,
            GENERATED_KIND,
            0,
        )
        .unwrap()
    }

    #[derive(Default)]
    struct Decoder {
        thinking_bytes: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids == [94] {
                if self.thinking_bytes > remaining {
                    return Err(nacre_text::Error::Invalid("fixture byte limit"));
                }
                return Ok(" ".repeat(self.thinking_bytes));
            }
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("fixture byte limit"));
            }
            let bytes = ids
                .iter()
                .map(|&id| match id {
                    0..=93 => Ok(b'!' + id as u8),
                    95 => Ok(0xc3),
                    id if id == fixture_space().id() => Ok(b' '),
                    _ => Err(nacre_text::Error::Invalid("fixture ID")),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| error.utf8_error().into())
        }
    }

    fn spell(answer: &str, stop: u32) -> Vec<u32> {
        families::answer_witness::<()>(answer, fixture_space(), stop).unwrap()
    }

    fn replay<R: JobSource>(job: &Job<R>, ids: &[u32], verdict: Verdict) -> Counters
    where
        R::Refusal: std::fmt::Debug + PartialEq,
    {
        let mut counters = Counters::default();
        assert_eq!(
            history::replay(job, &Decoder::default(), ids, verdict, &mut counters),
            Ok(verdict)
        );
        counters
    }

    fn worked_examples(family: u64, examples: [(&str, &str, &str); 3]) {
        for (text, pass, fail) in examples {
            let operands = text
                .split(',')
                .skip(1)
                .map(|piece| piece.parse().unwrap())
                .collect();
            let job = scripted(family, 0, operands);
            let (input, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(text.bytes().map(|byte| u32::from(byte - b'!')))
                .chain([154828, 154841])
                .collect();
            assert_eq!(input, expected);
            assert_eq!(
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap(),
                spell(pass, END_OF_TEXT)
            );
            for stop in [END_OF_TEXT, USER] {
                replay(&job, &spell(pass, stop), Verdict::Pass);
                replay(&job, &spell(fail, stop), Verdict::Fail);
            }
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[18, 22]);
    }

    #[test]
    fn alignment_worked_examples() {
        worked_examples(
            18,
            [
                (
                    "212,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0",
                    "24,11,11",
                    "24,6,6",
                ),
                (
                    "212,1,1,1,1,1,1,1,1,1,1,1,1,2,2,2,2,2,2,2,2,2,2,2,2,1,2",
                    "-12,0,0",
                    "0,0,0",
                ),
                (
                    "212,0,1,0,1,0,1,0,1,0,1,0,1,1,0,1,0,1,0,1,0,1,0,1,0,0,1",
                    "18,6,5",
                    "20,6,5",
                ),
            ],
        );
    }

    #[test]
    fn patterns_worked_examples() {
        worked_examples(
            22,
            [
                (
                    "244,0,0,0,0,0,0,0,0,0,0,0,0,4,4,4,65,127,128",
                    "10,0,1,2,3,4,5,6,7,8,9,194,128,127,65",
                    "10,0,1,2,3,4,5,6,7,8,9,128,194,127,65",
                ),
                (
                    "244,0,1,0,1,0,1,0,1,0,1,0,1,0,4,0,2047,2048,55295",
                    "5,0,2,4,6,8,237,159,191,224,160,128,223,191",
                    "5,0,2,4,6,8,237,159,191,224,160,128,223,190",
                ),
                (
                    "244,3,3,3,3,3,3,3,3,3,3,3,3,1,4,3,0,1,2",
                    "0,2,1,0",
                    "0,0,1,2",
                ),
            ],
        );
    }

    fn join(fields: &[i64]) -> String {
        fields
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }

    fn assert_mutations(job: &Job<Scripted>, expected: &[i64]) -> Counters {
        let pass = spell(&join(expected), END_OF_TEXT);
        assert_eq!(
            families::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap(),
            pass
        );
        let peak = replay(job, &pass, Verdict::Pass);
        for index in 0..expected.len() {
            let mut mutated = expected.to_vec();
            mutated[index] += 1;
            let failed = replay(job, &spell(&join(&mutated), END_OF_TEXT), Verdict::Fail);
            assert_eq!(
                failed.check.scalar_visits, peak.check.scalar_visits,
                "field {index}"
            );
            assert_eq!(
                failed.check.arithmetic_cells, peak.check.arithmetic_cells,
                "field {index}"
            );
        }
        peak
    }

    #[test]
    fn extreme_alignments_include_overlaps_mismatches_and_tied_paths() {
        let peak = assert_mutations(&scripted(18, 7, vec![3; 82]), &[80, 39, 39]);
        assert_eq!(peak.build.stage.input_ids, 172);
        assert_eq!(peak.check.output_ids, 10);
        assert_eq!(peak.check.scalar_visits, 1_762);
        assert_eq!(peak.check.arithmetic_cells, 304);
        let different: Vec<_> = [0; 40].into_iter().chain([3; 40]).chain([0, 0]).collect();
        replay(
            &scripted(18, 7, different),
            &spell("-40,39,0", END_OF_TEXT),
            Verdict::Pass,
        );
        let shifted: Vec<_> = (0..40)
            .map(|i| i % 2)
            .chain((0..40).map(|i| (i + 1) % 2))
            .chain([0, 1])
            .collect();
        replay(
            &scripted(18, 7, shifted),
            &spell("74,20,19", END_OF_TEXT),
            Verdict::Pass,
        );
    }

    #[test]
    fn extreme_patterns_check_every_start_and_byte() {
        let all: Vec<_> = [3; 40]
            .into_iter()
            .chain([4; 10])
            .chain([55_295; 10])
            .collect();
        let expected: Vec<_> = [31]
            .into_iter()
            .chain(0..31)
            .chain([237, 159, 191].repeat(10))
            .collect();
        let peak = assert_mutations(&scripted(22, 7, all), &expected);
        assert_eq!(peak.build.stage.input_ids, 168);
        assert_eq!(peak.check.output_ids, 207);
        assert_eq!(peak.check.scalar_visits, 443);
        assert_eq!(peak.check.arithmetic_cells, 200);

        let last: Vec<_> = [0; 39]
            .into_iter()
            .chain([3])
            .chain([4; 9])
            .chain([3])
            .chain([0, 1, 126, 127, 128, 2_047, 2_048, 55_295, 64, 65])
            .collect();
        let expected = "1,30,65,64,237,159,191,224,160,128,223,191,194,128,127,126,1,0";
        replay(
            &scripted(22, 7, last),
            &spell(expected, END_OF_TEXT),
            Verdict::Pass,
        );
        let absent: Vec<_> = [0; 40].into_iter().chain([3; 10]).chain([0; 10]).collect();
        let job = scripted(22, 7, absent);
        replay(
            &job,
            &spell("0,0,0,0,0,0,0,0,0,0,0", END_OF_TEXT),
            Verdict::Pass,
        );
        replay(
            &job,
            &spell("0,0,0,0,0,0,0,0,0,0", END_OF_TEXT),
            Verdict::Fail,
        );
    }

    #[test]
    fn scalar_encoder_matches_rust_for_the_whole_draw_population() {
        for scalar in 0..55_296 {
            let (bytes, len) = utf8(scalar);
            let mut reference = [0; 4];
            let reference = char::from_u32(scalar).unwrap().encode_utf8(&mut reference);
            assert_eq!(&bytes[..len], reference.as_bytes(), "scalar {scalar}");
        }
    }

    #[test]
    fn every_level_matches_draw_recipe_and_witness_bounds() {
        for family in [18, 22] {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = 3 + usize::from(level);
                let job = band_job(family, level);
                let reservation = job.resolved().reservations;
                assert_eq!(job.resolved().factor as usize, factor);
                assert_eq!(reservation.input, InputLimit::AtMost(512 * factor));
                assert_eq!(reservation.output_ids, 128 * factor);
                assert_eq!(reservation.decoded_bytes, 8192 * factor);
                assert_eq!(reservation.build_work, 134_217_728 * factor as u128);
                assert_eq!(reservation.check_work, reservation.build_work);

                let draws = RefCell::new(Vec::new());
                let (input, measured) = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| draws.borrow_mut().push(draw));
                    let mut input = InputSink::new(reservation.input);
                    build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                    (input.into_ids::<()>().unwrap(), streams.usage())
                };
                let draws = draws.into_inner();
                assert!(
                    draws
                        .iter()
                        .copied()
                        .eq(ranges(family, p).enumerate().map(|(index, n)| Draw {
                            stream: 0,
                            index: index as u32,
                            range: Some(n),
                        })),
                    "ID {family}, band {level}"
                );
                let words = if family == 18 { 8 * p + 2 } else { 6 * p };
                assert_eq!(measured.words as usize, words);
                assert_eq!(measured.swap_entries, 0);

                let mut construction = BuildUsage::default();
                let answer = families::witness(&job, fixture_space(), &mut construction).unwrap();
                let counters = replay(&job, &answer, Verdict::Pass);
                assert_eq!(counters.build.draws, measured);
                assert_eq!(construction.draws, measured);
                assert_eq!(counters.build.stage.input_ids, input.len());
                assert_eq!(construction.stage.input_ids, input.len());
                assert_eq!(counters.check.input_ids, input.len());
                assert_eq!(counters.check.output_ids, answer.len());
                assert_eq!(counters.check.decoded_bytes, answer.len() - 2);
                assert_eq!(counters.check.turns, 1);
                assert!(counters.check.decoded_bytes <= reservation.decoded_bytes);

                let starts = 3 * p + 1;
                let cells = (4 * p + 1).pow(2);
                let (input_bound, output_bound, group_output, check_visits, witness_visits) =
                    if family == 18 {
                        let visits = cells + 2 * (4 * p - 1) + 3;
                        (8 + 2 * words, 11, 96.max(6 * p + 18), visits, visits)
                    } else {
                        (
                            8 + 16 * p,
                            7 + 21 * p,
                            36.max(9 * (p + 2) + 2).max(8 + 21 * p),
                            starts * (p + 1) + 4 * p + 2 + 6 * p,
                            starts * (p + 2) + 7 * p + 1,
                        )
                    };
                let common_output = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                assert!(
                    input.len()
                        <= input_bound
                            .min(128 + 4 * p * p)
                            .min(reservation.input.ids())
                );
                assert!(
                    answer.len()
                        <= output_bound
                            .min(group_output)
                            .min(common_output)
                            .min(reservation.output_ids)
                );
                assert_eq!(counters.build.stage.scalar_visits as usize, words);
                assert_eq!(counters.build.stage.arithmetic_cells, words + 2);
                assert!(counters.check.scalar_visits as usize <= check_visits);
                assert!(construction.stage.scalar_visits as usize <= words + witness_visits);
                let (check_cells, witness_cells) = if family == 18 {
                    (words + 124 + 16 + 82, words + 16 + cells)
                } else {
                    (words + 124 + 16, words + starts + 16)
                };
                assert_eq!(counters.check.arithmetic_cells, check_cells);
                assert_eq!(construction.stage.arithmetic_cells, witness_cells);
                eprintln!(
                    "ID {family}, e={level}: words {}, input {}, output {}, bytes {}, build visits/cells {}/{}, check visits/cells {}/{}, witness visits/cells {}/{}",
                    measured.words,
                    input.len(),
                    answer.len(),
                    counters.check.decoded_bytes,
                    counters.build.stage.scalar_visits,
                    counters.build.stage.arithmetic_cells,
                    counters.check.scalar_visits,
                    counters.check.arithmetic_cells,
                    construction.stage.scalar_visits,
                    construction.stage.arithmetic_cells,
                );
            }
        }
    }

    #[test]
    fn input_output_and_byte_limits_at_every_band() {
        for family in [18, 22] {
            for level in 0..=7 {
                let job = band_job(family, level);
                let reservation = job.resolved().reservations;
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                for delta in [-1, 0, 1] {
                    let input_len = reservation.input.ids().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(reservation.input);
                    sink.extend::<()>(&frame).unwrap();
                    let appended = sink.extend::<()>(&vec![0; input_len - frame.len()]);
                    if delta <= 0 {
                        assert_eq!(appended, Ok(()));
                        assert_eq!(sink.into_ids::<()>().unwrap().len(), input_len);
                    } else {
                        assert_eq!(appended, Err(Error::InvalidRules("scripted input length")));
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    }

                    let tight = frame.len().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(InputLimit::AtMost(tight));
                    let result = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut sink,
                        &mut StageUsage::default(),
                    );
                    if delta >= 0 {
                        assert!(result.is_ok());
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert!(sink.is_empty());
                    }

                    let output_cap = reservation.output_ids;
                    let output_len = output_cap.checked_add_signed(delta).unwrap();
                    let mut ids = vec![0; output_len - witness.len()];
                    ids.extend_from_slice(&witness);
                    let mut script = ids.iter().copied();
                    let mut counters = Counters::default();
                    let (generated, verdict) = history::greedy(
                        &job,
                        &Decoder::default(),
                        |_| Ok(script.next().expect("Greedy exceeded script")),
                        &mut counters,
                    )
                    .unwrap();
                    assert_eq!(generated, ids[..output_len.min(output_cap)]);
                    assert_eq!(counters.check.output_ids, generated.len());
                    assert_eq!(counters.check.turns, 1);
                    if delta <= 0 {
                        assert_eq!(verdict, Verdict::Pass);
                        assert_eq!(script.next(), None);
                        replay(&job, &ids, Verdict::Pass);
                    } else {
                        assert_eq!(verdict, Verdict::Fail);
                        assert_eq!(script.next(), Some(END_OF_TEXT));
                        assert_eq!(
                            history::replay(
                                &job,
                                &Decoder::default(),
                                &ids,
                                Verdict::Pass,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                        replay(&job, &generated, Verdict::Fail);
                    }

                    let bytes = reservation.decoded_bytes.checked_add_signed(delta).unwrap();
                    let decoder = Decoder {
                        thinking_bytes: bytes - (witness.len() - 2),
                    };
                    let ids: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                    let verdict = if delta <= 0 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &ids, verdict, &mut counters),
                        Ok(verdict)
                    );
                    assert_eq!(
                        counters.check.decoded_bytes,
                        if delta <= 0 {
                            bytes
                        } else {
                            decoder.thinking_bytes
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn both_raw_work_reservations_are_required_before_drawing_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let schedule = plan.schedule(&registry).unwrap();
            let required = 134_217_728 * factor as u128;
            for family in [18, 22] {
                let position = schedule
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap()
                    .first();
                for available in required - 1..=required + 1 {
                    for reservation in [[available, required], [required, available]] {
                        let source =
                            RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reservation)
                                .unwrap();
                        let resolved =
                            Job::validate(&source, position, GENERATED_KIND, 0).map(|job| {
                                let reservation = job.resolved().reservations;
                                [reservation.build_work, reservation.check_work]
                            });
                        let expected = if available < required {
                            Err(Error::InvalidRules("outcome work reservation"))
                        } else {
                            Ok([required; 2])
                        };
                        assert_eq!(
                            resolved, expected,
                            "ID {family}, band {level}, {reservation:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn prompt_preflight_and_fresh_streams_at_every_band() {
        for family in [18, 22] {
            for level in 0..=7 {
                let p = 3 + usize::from(level);
                let (bound, operands) = if family == 18 {
                    (12 + 16 * p, vec![3; 8 * p + 2])
                } else {
                    let operands = [3, 4, 55_295]
                        .into_iter()
                        .zip([4 * p, p, p])
                        .flat_map(|(value, count)| std::iter::repeat_n(value, count))
                        .collect();
                    (8 + 16 * p, operands)
                };
                for delta in [-1, 0, 1] {
                    let template = band_job(family, level);
                    let position = template.position();
                    let input_limit = InputLimit::AtMost(bound.checked_add_signed(delta).unwrap());
                    let source = Scripted {
                        template,
                        operands: operands.clone(),
                        input_limit,
                    };
                    let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
                    let mut streams = Streams::new(&job);
                    let mut sink = InputSink::new(input_limit);
                    let mut usage = StageUsage::default();
                    let result = build(&job, &mut streams, &mut sink, &mut usage);
                    if delta < 0 {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert_eq!(streams.usage(), families::DrawUsage::default());
                        assert_eq!(usage, StageUsage::default());
                        assert!(sink.is_empty());
                    } else {
                        assert!(result.is_ok());
                        assert_eq!(sink.len(), bound);
                        assert_eq!(streams.usage().words as usize, operands.len());
                        let mut empty = InputSink::new(input_limit);
                        let result =
                            build(&job, &mut streams, &mut empty, &mut StageUsage::default());
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("string build must start fresh"))
                        ));
                        assert_eq!(streams.usage().words as usize, operands.len());
                        assert!(empty.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn family_rejects_counter_excess_and_incompatible_state() {
        assert_eq!(order(6), Some(MAX_P - 1));
        assert_eq!(order(7), Some(MAX_P));
        assert_eq!(order(8), None);
        for family in [18, 22] {
            let job = band_job(family, 7);
            let answer =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let baseline = replay(&job, &answer, Verdict::Pass);
            let answer = Decoder::default()
                .decode_span(&answer[1..answer.len() - 1], 502)
                .unwrap();
            let limits = WorkLimits::for_family(family);
            let visit_cap = limits.scalar_visits.unwrap();
            let cell_cap = limits.arithmetic_cells.unwrap();
            for delta in [-1, 0, 1] {
                let word_total = limits.words.checked_add_signed(delta).unwrap();
                let visit_total = visit_cap.checked_add_signed(delta).unwrap();
                let cell_total = cell_cap.checked_add_signed(delta as isize).unwrap();

                let mut streams = Streams::new(&job);
                let result = (0..word_total).try_for_each(|_| streams.u(0, 4).map(|_| ()));
                assert_eq!(streams.usage().words, word_total.min(limits.words));
                if delta <= 0 {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("generated word limit"))
                    ));
                }

                let mut streams = Streams::new(&job);
                let mut sink = InputSink::new(job.resolved().reservations.input);
                let mut usage = StageUsage {
                    scalar_visits: visit_total - baseline.build.stage.scalar_visits,
                    ..StageUsage::default()
                };
                let result = build(&job, &mut streams, &mut sink, &mut usage);
                if delta <= 0 {
                    assert!(result.is_ok());
                    assert_eq!(usage.scalar_visits, visit_total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert_eq!(streams.usage().words, 0);
                    assert!(sink.is_empty());
                }

                let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut usage = StageUsage {
                    scalar_visits: visit_total - baseline.check.scalar_visits,
                    ..StageUsage::default()
                };
                let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                if delta <= 0 {
                    assert!(matches!(result, Ok(Turn::Pass)));
                    assert_eq!(usage.scalar_visits, visit_total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert!(usage.scalar_visits <= visit_cap);
                }

                let mut streams = Streams::new(&job);
                let mut sink = InputSink::new(job.resolved().reservations.input);
                let mut usage = StageUsage {
                    arithmetic_cells: cell_total,
                    ..StageUsage::default()
                };
                let state = build(&job, &mut streams, &mut sink, &mut usage);
                if delta <= 0 {
                    assert!(state.is_ok());
                    assert_eq!(usage.arithmetic_cells, cell_total);
                } else {
                    assert!(matches!(
                        state,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                    assert!(sink.is_empty());
                    assert_eq!(streams.usage().words, 0);
                }

                let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut usage = StageUsage {
                    arithmetic_cells: cell_total,
                    ..StageUsage::default()
                };
                let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                if delta <= 0 {
                    assert!(matches!(result, Ok(Turn::Pass)));
                    assert_eq!(usage.arithmetic_cells, cell_total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                }
            }

            let other = band_job(family, 6);
            let state = build(
                &job,
                &mut Streams::new(&job),
                &mut InputSink::new(job.resolved().reservations.input),
                &mut StageUsage::default(),
            )
            .unwrap();
            let mut usage = StageUsage::default();
            assert!(matches!(
                check_turn(
                    &other.context(),
                    state,
                    TurnInput::Answer(&answer),
                    &mut usage
                ),
                Err(Error::InvalidRules("string state context"))
            ));
            assert_eq!(usage, StageUsage::default());
        }
    }

    #[test]
    fn replay_rebuilds_operands_for_each_job_with_identical_metadata() {
        let first = scripted(18, 0, vec![0; 26]);
        let operands = [0; 12].into_iter().chain([1; 12]).chain([0, 0]).collect();
        let second = scripted(18, 0, operands);
        let answer =
            families::witness(&first, fixture_space(), &mut BuildUsage::default()).unwrap();
        replay(&first, &answer, Verdict::Pass);
        replay(&second, &answer, Verdict::Fail);
        replay(&second, &spell("-12,11,0", END_OF_TEXT), Verdict::Pass);
    }

    #[test]
    fn ordinary_history_checks_canonical_fields_and_complete_framing() {
        for (family, input, pass) in [
            (18, vec![0; 26], "24,11,11"),
            (22, vec![3; 18], "10,0,1,2,3,4,5,6,7,8,9,3,3,3"),
        ] {
            let job = scripted(family, 0, input);
            for bad in [
                format!("+{pass}"),
                format!("0{pass}"),
                format!("{pass},"),
                format!("{pass}!"),
                format!(" {pass}"),
                pass.replacen(',', ",-0,", 1),
                format!("9223372036854775808,{}", pass.split_once(',').unwrap().1),
                pass.rsplit_once(',').unwrap().0.to_owned(),
            ] {
                replay(&job, &spell(&bad, END_OF_TEXT), Verdict::Fail);
            }
            let witness = spell(pass, END_OF_TEXT);
            for bad in [
                vec![END_OF_TEXT],
                witness[1..].to_vec(),
                [THINK_CLOSE]
                    .into_iter()
                    .chain(witness.iter().copied())
                    .collect(),
                [95].into_iter().chain(witness.iter().copied()).collect(),
                [nacre_text::VOCAB_SIZE - 1]
                    .into_iter()
                    .chain(witness.iter().copied())
                    .collect(),
                spell(pass, END_OF_TEXT)
                    .into_iter()
                    .take(witness.len() - 1)
                    .chain([OBSERVATION])
                    .collect(),
            ] {
                replay(&job, &bad, Verdict::Fail);
            }
            let truncated = &witness[..witness.len() - 1];
            let extended: Vec<_> = witness.iter().copied().chain([0]).collect();
            for (ids, verdict, message) in [
                (truncated, Verdict::Pass, "truncated generated history"),
                (&extended, Verdict::Pass, "extended generated history"),
                (&witness, Verdict::Fail, "generated verdict"),
            ] {
                assert_eq!(
                    history::replay(
                        &job,
                        &Decoder::default(),
                        ids,
                        verdict,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment(message))
                );
            }
        }
    }
}
