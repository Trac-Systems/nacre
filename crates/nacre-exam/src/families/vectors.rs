//! Integer dot products and simultaneous two-coordinate updates.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn, TurnInput,
    math::{self, Signed},
    notation,
};

const DOT_OPERAND_BOUND: u64 = 99_999_999;
const MAX_DOT_TERMS: usize = 504;
const MAX_UPDATES: usize = 10;
const MAX_DYNAMICS_FIELDS: usize = 2 * MAX_UPDATES + 1;

type Pair = [i64; 2];

pub(super) enum State {
    Integer(Vec<Pair>),
    Dynamics {
        initial: Pair,
        matrix: [Pair; 2],
        inputs: Vec<Pair>,
    },
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    match context.family() {
        0 => {
            let terms = 4 * usize::from(context.factor());
            reserve_pairs(&context, usage, terms, MAX_DOT_TERMS, 2)?;
            let pairs = draw_pairs(streams, terms, DOT_OPERAND_BOUND)?;
            notation::prompt(job, pairs.iter().copied().flatten(), input)?;
            Ok(State::Integer(pairs))
        }
        30 => {
            let steps = 3 + usize::from(context.level());
            // The header, its rendering copy and the current pair can live
            // alongside the input buffer.
            reserve_pairs(&context, usage, steps, MAX_UPDATES, 14)?;
            let initial = draw_pair(streams, 9)?;
            let matrix = [draw_pair(streams, 2)?, draw_pair(streams, 2)?];
            let inputs = draw_pairs(streams, steps, 9)?;
            let pairs = [initial, matrix[0], matrix[1]];
            notation::prompt(
                job,
                pairs.into_iter().chain(inputs.iter().copied()).flatten(),
                input,
            )?;
            Ok(State::Dynamics {
                initial,
                matrix,
                inputs,
            })
        }
        _ => Err(context.refusal()),
    }
}

fn reserve_pairs<R: JobSource>(
    job: &JobContext<'_, R>,
    usage: &mut StageUsage,
    count: usize,
    limit: usize,
    other_cells: usize,
) -> Result<(), R> {
    if count > limit {
        return Err(Error::InvalidRules("vector pair count"));
    }
    math::record_work(job, usage, 2 * count + other_cells, count as u32)
}

fn draw_pair<R: JobSource>(streams: &mut Streams<'_, R>, bound: u64) -> Result<Pair, R> {
    Ok([streams.s(0, bound)?, streams.s(0, bound)?])
}

fn draw_pairs<R: JobSource>(
    streams: &mut Streams<'_, R>,
    count: usize,
    bound: u64,
) -> Result<Vec<Pair>, R> {
    let mut pairs = Vec::with_capacity(count);
    for _ in 0..count {
        pairs.push(draw_pair(streams, bound)?);
    }
    Ok(pairs)
}

fn dot_product<R: JobSource>(
    job: &JobContext<'_, R>,
    usage: &mut StageUsage,
    pairs: &[Pair],
) -> Result<i64, R> {
    reserve_pairs(job, usage, pairs.len(), MAX_DOT_TERMS, 5)?;
    let mut sum = 0i128;
    for &[x, y] in pairs {
        sum = sum
            .checked_add(i128::from(x) * i128::from(y))
            .ok_or(Error::InvalidRules("dot product sum"))?;
    }
    i64::try_from(sum).map_err(|_| Error::InvalidRules("dot product field"))
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn squared_distance<R: JobSource>(
    job: &JobContext<'_, R>,
    [x, y]: [Signed; 2],
) -> Result<Signed, R> {
    math::add(job, math::multiply(job, x, x)?, math::multiply(job, y, y)?)
}

fn dynamics_fields<R: JobSource>(
    job: &JobContext<'_, R>,
    usage: &mut StageUsage,
    initial: Pair,
    matrix: [Pair; 2],
    inputs: &[Pair],
) -> Result<([i64; MAX_DYNAMICS_FIELDS], usize), R> {
    // Includes both fixed answer buffers, the header and the temporary
    // coordinates, products, sum and squared distances.
    const OTHER_CELLS: usize = 2 * MAX_DYNAMICS_FIELDS + 32;
    reserve_pairs(job, usage, inputs.len(), MAX_UPDATES, OTHER_CELLS)?;
    let field_count = 2 * inputs.len() + 1;
    let mut output = [0; MAX_DYNAMICS_FIELDS];
    let (snapshots, maximum) = output[..field_count].split_at_mut(field_count - 1);
    let (snapshots, _) = snapshots.as_chunks_mut::<2>();
    let mut point = initial.map(signed);
    let matrix = matrix.map(|row| row.map(signed));
    let mut peak = squared_distance(job, point)?;

    let update = |[a, b]: [Signed; 2], [x, y]: [Signed; 2], offset| {
        let ax = math::multiply(job, a, x)?;
        let by = math::multiply(job, b, y)?;
        math::add(job, math::add(job, ax, by)?, signed(offset))
    };
    let field = |value| i64::try_from(value).map_err(|_| Error::InvalidRules("dynamics field"));

    for (&[dx, dy], snapshot) in inputs.iter().zip(snapshots) {
        point = [update(matrix[0], point, dx)?, update(matrix[1], point, dy)?];
        *snapshot = [field(point[0])?, field(point[1])?];
        let distance = squared_distance(job, point)?;
        if distance.magnitude() > peak.magnitude() {
            peak = distance;
        }
    }
    maximum[0] = field(peak)?;
    Ok((output, field_count))
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    let matches = match state {
        State::Integer(pairs) => {
            math::record_work(job, usage, 1, 1)?;
            let mut actual = [0];
            notation::integer_list(job, answer, &mut actual)?
                && actual[0] == dot_product(job, usage, &pairs)?
        }
        State::Dynamics {
            initial,
            matrix,
            inputs,
        } => {
            let (expected, field_count) = dynamics_fields(job, usage, initial, matrix, &inputs)?;
            math::record_work(job, usage, 0, field_count as u32)?;
            let mut actual = [0; MAX_DYNAMICS_FIELDS];
            notation::integer_list(job, answer, &mut actual[..field_count])?
                && actual[..field_count] == expected[..field_count]
        }
    };
    Ok(if matches { Turn::Pass } else { Turn::Fail })
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: super::SpaceId,
    usage: &mut super::BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut streams = Streams::new(job);
    let mut input = InputSink::new(job.resolved().reservations.input);
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();
    state_witness(&job.context(), state, space)
}

#[cfg(test)]
fn state_witness<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    space: super::SpaceId,
) -> Result<Vec<u32>, R> {
    let mut usage = StageUsage::default();
    let answer = match state {
        State::Integer(pairs) => dot_product(job, &mut usage, &pairs)?.to_string(),
        State::Dynamics {
            initial,
            matrix,
            inputs,
        } => {
            let (fields, count) = dynamics_fields(job, &mut usage, initial, matrix, &inputs)?;
            fields[..count]
                .iter()
                .map(i64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, DrawUsage, GENERATED_KIND, InputLimit, SpanDecoder,
        Verdict, WorkLimits,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history::{greedy, replay},
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn with_job(family: u64, level: u8, test: impl FnOnce(&Job<RuleJobs>)) {
        let registry = shadow_registry();
        let source = shadow_jobs(&registry, 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
        test(&job);
    }

    fn draw_bound(family: u64, index: usize) -> u64 {
        match (family, index) {
            (0, _) => 99_999_999,
            (30, 2..=5) => 2,
            (30, _) => 9,
            _ => unreachable!(),
        }
    }

    fn prescribed_build(job: &Job<RuleJobs>, values: &[i64]) -> (Vec<u32>, State, StageUsage) {
        let picks: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(index, &value)| {
                let bound = draw_bound(job.context().family(), index);
                let pick = value + bound as i64 - i64::from(value > 0);
                (0, index as u32, 2 * bound, u32::try_from(pick).unwrap())
            })
            .collect();
        let mut streams = Streams::prescribed(job, &picks).unwrap();
        let mut input = InputSink::new(job.context().reservations().input);
        let mut usage = StageUsage::default();
        let state = build(job, &mut streams, &mut input, &mut usage).unwrap();
        assert_eq!(streams.usage().words as usize, picks.len());
        assert_eq!(streams.usage().swap_entries, 0);
        (input.into_ids::<()>().unwrap(), state, usage)
    }

    fn assert_answer(job: &Job<RuleJobs>, state: State, answer: &str, pass: bool) {
        let result = check_turn(
            &job.context(),
            state,
            TurnInput::Answer(answer),
            &mut StageUsage::default(),
        )
        .unwrap();
        assert!(matches!(result, Turn::Pass) == pass);
    }

    fn spell(answer: &str, stop: u32) -> Vec<u32> {
        families::answer_witness::<()>(answer, fixture_space(), stop).unwrap()
    }

    fn worked_examples(family: u64, cases: &[(&str, &str, &str)]) {
        with_job(family, 0, |job| {
            for &(prompt, pass, fail) in cases {
                let (_, operands) = prompt.split_once(',').unwrap();
                let values: Vec<i64> = operands.split(',').map(|s| s.parse().unwrap()).collect();
                let (ids, state, _) = prescribed_build(job, &values);
                let frame: Vec<_> = [154822, 154824, 154827]
                    .into_iter()
                    .chain(prompt.bytes().map(|byte| u32::from(byte - b'!')))
                    .chain([154828, 154841])
                    .collect();
                assert_eq!(ids, frame);
                assert_eq!(
                    state_witness(&job.context(), state, fixture_space()).unwrap(),
                    spell(pass, END_OF_TEXT)
                );
                let (_, state, _) = prescribed_build(job, &values);
                assert_answer(job, state, pass, true);
                let (_, state, _) = prescribed_build(job, &values);
                assert_answer(job, state, fail, false);
            }
        });
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[0, 30]);
    }

    #[test]
    fn integer_worked_examples() {
        worked_examples(
            0,
            &[
                ("25,1,2,-3,4,5,-6,-7,-8", "16", "15"),
                (
                    "25,99999999,99999999,-99999999,99999999,1,-1,1,1",
                    "0",
                    "-0",
                ),
                ("25,-1,9,2,-5,-3,-4,4,-6", "-31", "31"),
            ],
        );
    }

    #[test]
    fn dynamics_worked_examples() {
        worked_examples(
            30,
            &[
                (
                    "308,1,2,1,1,1,-1,1,-1,-1,1,1,1",
                    "4,-2,1,7,9,-5,106",
                    "4,-2,1,7,9,-5,81",
                ),
                (
                    "308,3,-2,1,1,-1,-1,-1,1,1,-1,-1,1",
                    "0,0,1,-1,-1,1,13",
                    "0,0,1,-1,-1,1,2",
                ),
                (
                    "308,-1,-1,2,2,2,2,-1,-1,-1,-1,-1,-1",
                    "-5,-5,-21,-21,-85,-85,14450",
                    "-5,-5,-21,-21,-85,-85,7225",
                ),
            ],
        );
    }

    #[test]
    fn trailing_separator_records_parser_scratch() {
        with_job(0, 7, |job| {
            let mut witness =
                families::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            witness.insert(witness.len() - 1, u32::from(b',' - b'!'));
            let decoder = Decoder {
                padding_bytes_per_id: 1,
            };
            let mut counters = Counters::default();
            assert_eq!(
                replay(job, &decoder, &witness, Verdict::Fail, &mut counters),
                Ok(Verdict::Fail)
            );
            assert_eq!(counters.check.arithmetic_cells, 1);
            assert_eq!(counters.check.scalar_visits, 1);
        });
    }

    #[test]
    fn integer_extreme_inputs_and_canonical_answers() {
        with_job(0, 7, |job| {
            let mut values = vec![-99_999_999; 1008];
            const VALUE: i64 = 5_039_999_899_200_000_504;
            let (ids, state, usage) = prescribed_build(job, &values);
            assert_eq!(ids.len(), 10_087);
            assert_eq!(usage.scalar_visits, 504);
            assert_answer(job, state, &VALUE.to_string(), true);
            for odd in values.iter_mut().skip(1).step_by(2) {
                *odd = 99_999_999;
            }
            let (_, state, _) = prescribed_build(job, &values);
            let witness = state_witness(&job.context(), state, fixture_space()).unwrap();
            assert_eq!(witness.len(), 22);
            let (_, state, _) = prescribed_build(job, &values);
            assert_answer(job, state, &(-VALUE).to_string(), true);
            for bad in [
                VALUE.to_string(),
                (-VALUE + 1).to_string(),
                "9223372036854775807".into(),
                "-9223372036854775808".into(),
                "9223372036854775808".into(),
                "-9223372036854775809".into(),
                format!("0{}", -VALUE),
                format!("{} ", -VALUE),
                format!("{},0", -VALUE),
                "+0".into(),
                "−1".into(),
                "".into(),
            ] {
                let (_, state, _) = prescribed_build(job, &values);
                assert_answer(job, state, &bad, false);
            }
        });
    }

    #[test]
    fn dynamics_extreme_inputs_and_single_field_mutations() {
        with_job(30, 7, |job| {
            for sign in [-1, 1] {
                let mut values = [sign * 9; 26];
                values[2..6].fill(2);
                // With equal coordinates the scalar recurrence is 4x + sign * 9.
                let mut expected = Vec::new();
                for step in 1..=10 {
                    let coordinate = sign * 3 * (4_i64.pow(step + 1) - 1);
                    expected.extend([coordinate, coordinate]);
                }
                let last = 12_582_909;
                expected.push(2 * last * last);
                let mut fields: Vec<_> = expected.iter().map(i64::to_string).collect();
                let (ids, state, _) = prescribed_build(job, &values);
                let answer = fields.join(",");
                assert!(ids.len() <= 128 + 4 * 10 * 10);
                assert!(answer.len() + 2 <= 218);
                eprintln!(
                    "dynamics extreme sign={sign}: input={} output={}",
                    ids.len(),
                    answer.len() + 2
                );
                assert_answer(job, state, &answer, true);

                for (index, &value) in expected.iter().enumerate() {
                    fields[index] = (value + 1).to_string();
                    let (_, state, _) = prescribed_build(job, &values);
                    assert_answer(job, state, &fields.join(","), false);
                    fields[index] = value.to_string();
                }
                for bad in [
                    format!("{answer},"),
                    fields[..fields.len() - 1].join(","),
                    format!("{answer},0"),
                    format!(" {answer}"),
                ] {
                    let (_, state, _) = prescribed_build(job, &values);
                    assert_answer(job, state, &bad, false);
                }
            }

            // Negative coefficients at their digit and sign extremes.
            let mut values = [-9; 26];
            values[2..6].fill(-2);
            let (ids, _, _) = prescribed_build(job, &values);
            assert_eq!(ids.len(), 86);
        });
    }

    struct Decoder {
        padding_bytes_per_id: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids.first() == Some(&94) {
                assert!(ids.iter().all(|&id| id == 94));
                let bytes = ids.len() * self.padding_bytes_per_id;
                if bytes > remaining {
                    return Err(nacre_text::Error::Invalid("byte limit"));
                }
                return Ok(" ".repeat(bytes));
            }
            if ids.len() > remaining || ids.iter().any(|&id| id > 93) {
                return Err(nacre_text::Error::Invalid("graphic span"));
            }
            Ok(ids.iter().map(|&id| char::from(b'!' + id as u8)).collect())
        }
    }

    #[test]
    fn every_level_matches_draw_audit_and_accepts_a_bounded_witness() {
        let decoder = Decoder {
            padding_bytes_per_id: 1,
        };
        for family in [0, 30] {
            for (level, factor) in (0..=7).zip(FACTORS) {
                with_job(family, level, |job| {
                    let p = 3 + usize::from(level);
                    let reservations = job.context().reservations();
                    assert_eq!(reservations.input, InputLimit::AtMost(512 * factor));
                    assert_eq!(reservations.output_ids, 128 * factor);
                    assert_eq!(reservations.decoded_bytes, 8192 * factor);
                    assert_eq!(reservations.build_work, 134_217_728 * factor as u128);
                    assert_eq!(reservations.check_work, reservations.build_work);

                    let draws = RefCell::new(Vec::new());
                    let mut streams = Streams::new(job);
                    streams.observe_draws(|draw| draws.borrow_mut().push(draw));
                    let mut input = InputSink::new(reservations.input);
                    let mut build_usage = StageUsage::default();
                    build(job, &mut streams, &mut input, &mut build_usage).unwrap();
                    let (
                        words,
                        input_bound,
                        output_bound,
                        build_visits,
                        check_visits,
                        build_cells,
                        check_cells,
                    ) = if family == 0 {
                        (
                            8 * factor,
                            7 + 80 * factor,
                            22,
                            4 * factor,
                            4 * factor + 1,
                            8 * factor + 2,
                            8 * factor + 5,
                        )
                    } else {
                        (
                            2 * p + 6,
                            128 + 4 * p * p,
                            44.max(20 * p + 18),
                            p,
                            3 * p + 1,
                            2 * p + 14,
                            2 * p + 74,
                        )
                    };
                    assert_eq!(
                        streams.usage(),
                        DrawUsage {
                            words: words as u32,
                            swap_entries: 0
                        }
                    );
                    let expected: Vec<_> = (0..words)
                        .map(|index| Draw {
                            stream: 0,
                            index: index as u32,
                            range: Some(2 * draw_bound(family, index)),
                        })
                        .collect();
                    assert_eq!(*draws.borrow(), expected);
                    assert_eq!(build_usage.scalar_visits as usize, build_visits);
                    assert_eq!(build_usage.arithmetic_cells, build_cells);

                    let mut witness_usage = BuildUsage::default();
                    let history =
                        families::witness(job, fixture_space(), &mut witness_usage).unwrap();
                    let mut counters = Counters::default();
                    assert_eq!(
                        replay(job, &decoder, &history, Verdict::Pass, &mut counters),
                        Ok(Verdict::Pass)
                    );
                    assert_eq!(counters.build, witness_usage);
                    assert_eq!(counters.build.draws, streams.usage());
                    assert_eq!(counters.build.stage.input_ids, input.len());
                    assert_eq!(counters.check.input_ids, input.len());
                    assert_eq!(counters.check.output_ids, history.len());
                    assert_eq!(counters.check.turns, 1);
                    assert_eq!(counters.check.decoded_bytes, history.len() - 2);
                    assert_eq!(counters.check.scalar_visits as usize, check_visits);
                    assert_eq!(counters.check.arithmetic_cells, check_cells);
                    assert!(input.len() <= input_bound.min(reservations.input.ids()));
                    assert!(history.len() <= output_bound.min(reservations.output_ids));
                    if family == 30 {
                        let common = (30 * p + 20)
                            .max(5 * p * p + 2)
                            .max(7 * p * (p + 1) / 2 + 5);
                        assert!(history.len() <= common);
                    }
                    eprintln!(
                        "family={family} level={level} words={} swaps={} input={} output={} bytes={} build_cells={} check_cells={} build_visits={} check_visits={}",
                        counters.build.draws.words,
                        counters.build.draws.swap_entries,
                        input.len(),
                        history.len(),
                        counters.check.decoded_bytes,
                        build_usage.arithmetic_cells,
                        counters.check.arithmetic_cells,
                        build_usage.scalar_visits,
                        counters.check.scalar_visits,
                    );
                });
            }
        }
    }

    #[test]
    fn pair_loop_limits_are_inclusive() {
        with_job(0, 7, |job| {
            let context = job.context();
            for count in 503..=505 {
                let pairs = vec![[1, 1]; count];
                let mut usage = StageUsage::default();
                let sum = dot_product(&context, &mut usage, &pairs);
                if count <= 504 {
                    assert_eq!(sum, Ok(count as i64));
                    assert_eq!(usage.scalar_visits, count as u32);
                } else {
                    assert_eq!(sum, Err(Error::InvalidRules("vector pair count")));
                    assert_eq!(usage, StageUsage::default());
                }
            }
        });
        with_job(30, 7, |job| {
            let context = job.context();
            for count in 9..=11 {
                let inputs = vec![[1, 1]; count];
                let mut usage = StageUsage::default();
                let result =
                    dynamics_fields(&context, &mut usage, [1, 1], [[1, -1], [1, -1]], &inputs);
                if count <= 10 {
                    let (fields, field_count) = result.unwrap();
                    assert_eq!(field_count, 2 * count + 1);
                    assert_eq!(usage.scalar_visits, count as u32);
                    assert_eq!(fields[2 * count], 2);
                } else {
                    assert_eq!(result, Err(Error::InvalidRules("vector pair count")));
                    assert_eq!(usage, StageUsage::default());
                }
            }
        });
    }

    #[test]
    fn draw_word_limits_reject_the_first_excess_pick() {
        for family in [0, 30] {
            with_job(family, 7, |job| {
                let required = if family == 0 { 1008 } else { 26 };
                let limit = WorkLimits::for_family(family).words;
                for total in limit - 1..=limit + 1 {
                    let mut streams = Streams::new(job);
                    for _ in 0..total - required {
                        streams.word(1).unwrap();
                    }
                    let mut input = InputSink::new(job.context().reservations().input);
                    let result = build(job, &mut streams, &mut input, &mut StageUsage::default());
                    assert_eq!(streams.usage().words, total.min(limit));
                    assert_eq!(streams.usage().swap_entries, 0);
                    if total <= limit {
                        assert!(result.is_ok());
                        assert!(!input.is_empty());
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("generated word limit"))
                        ));
                        assert!(input.is_empty());
                    }
                }
            });
        }
    }

    #[test]
    fn dynamics_caps_build_and_check_work_independently() {
        with_job(30, 7, |job| {
            let reservations = job.context().reservations();
            let limits = WorkLimits::for_family(30);
            let visits = limits.scalar_visits.unwrap();
            let cells = limits.arithmetic_cells.unwrap();
            let answer = ["1"; 20].join(",") + ",2";
            for total in visits - 1..=visits + 1 {
                let mut streams = Streams::new(job);
                let mut input = InputSink::new(reservations.input);
                let mut build_usage = StageUsage {
                    scalar_visits: total - 10,
                    ..StageUsage::default()
                };
                let result = build(job, &mut streams, &mut input, &mut build_usage);
                if total <= visits {
                    assert!(result.is_ok());
                    assert_eq!(build_usage.scalar_visits, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert_eq!(build_usage.scalar_visits, total - 10);
                    assert_eq!(streams.usage().words, 0);
                    assert!(input.is_empty());
                }

                let mut check_usage = StageUsage {
                    scalar_visits: total - 31,
                    ..StageUsage::default()
                };
                let result = check_turn(
                    &job.context(),
                    State::Dynamics {
                        initial: [1, 1],
                        matrix: [[1, -1], [1, -1]],
                        inputs: vec![[1, 1]; 10],
                    },
                    TurnInput::Answer(&answer),
                    &mut check_usage,
                );
                if total <= visits {
                    assert!(matches!(result, Ok(Turn::Pass)));
                    assert_eq!(check_usage.scalar_visits, total);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scalar visit limit"))
                    ));
                    assert_eq!(check_usage.scalar_visits, total - 21);
                }
            }
            for peak in cells - 1..=cells + 1 {
                let mut streams = Streams::new(job);
                let mut input = InputSink::new(reservations.input);
                let mut build_usage = StageUsage {
                    arithmetic_cells: peak,
                    ..StageUsage::default()
                };
                let built = build(job, &mut streams, &mut input, &mut build_usage);
                let mut check_usage = StageUsage {
                    arithmetic_cells: peak,
                    ..StageUsage::default()
                };
                let checked = check_turn(
                    &job.context(),
                    State::Dynamics {
                        initial: [1, 1],
                        matrix: [[1, -1], [1, -1]],
                        inputs: vec![[1, 1]; 10],
                    },
                    TurnInput::Answer(&answer),
                    &mut check_usage,
                );
                assert_eq!(build_usage.arithmetic_cells, peak);
                assert_eq!(check_usage.arithmetic_cells, peak);
                if peak <= cells {
                    assert!(built.is_ok());
                    assert!(matches!(checked, Ok(Turn::Pass)));
                } else {
                    assert!(matches!(
                        built,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                    assert!(matches!(
                        checked,
                        Err(Error::InvalidRules("arithmetic scratch limit"))
                    ));
                    assert_eq!(streams.usage().words, 0);
                    assert!(input.is_empty());
                }
            }
        });
    }

    #[test]
    fn rendered_frame_is_atomic_at_the_input_sink_limit() {
        for family in [0, 30] {
            for level in 0..=7 {
                with_job(family, level, |job| {
                    let (ids, _) = families::build(job, &mut BuildUsage::default()).unwrap();
                    for limit in ids.len() - 1..=ids.len() + 1 {
                        let mut streams = Streams::new(job);
                        let mut input = InputSink::new(InputLimit::AtMost(limit));
                        let result =
                            build(job, &mut streams, &mut input, &mut StageUsage::default());
                        if limit >= ids.len() {
                            assert!(result.is_ok());
                            assert_eq!(input.into_ids::<()>().unwrap(), ids);
                        } else {
                            assert!(matches!(
                                result,
                                Err(Error::InvalidRules("scripted input length"))
                            ));
                            assert!(input.is_empty());
                        }
                    }
                });
            }
        }
    }

    #[test]
    fn history_output_and_decoded_byte_limits_at_every_level() {
        let decoder = Decoder {
            padding_bytes_per_id: 1,
        };
        for family in [0, 30] {
            for level in 0..=7 {
                with_job(family, level, |job| {
                    let limits = job.context().reservations();
                    let mut answer =
                        families::witness(job, fixture_space(), &mut BuildUsage::default())
                            .unwrap();
                    *answer.last_mut().unwrap() = USER;
                    for total in limits.output_ids - 1..=limits.output_ids + 1 {
                        let mut history = vec![94; total - answer.len()];
                        history.extend_from_slice(&answer);
                        let mut counters = Counters::default();
                        let mut next = history.iter().copied();
                        let (output, verdict) =
                            greedy(job, &decoder, |_| Ok(next.next().unwrap()), &mut counters)
                                .unwrap();
                        let expected = if total <= limits.output_ids {
                            Verdict::Pass
                        } else {
                            Verdict::Fail
                        };
                        assert_eq!(verdict, expected);
                        assert_eq!(output, history[..total.min(limits.output_ids)]);
                        assert_eq!(counters.check.output_ids, total.min(limits.output_ids));
                        if total > limits.output_ids {
                            assert_eq!(next.next(), Some(USER));
                            assert_eq!(
                                replay(
                                    job,
                                    &decoder,
                                    &history,
                                    Verdict::Fail,
                                    &mut Counters::default()
                                ),
                                Err(Error::InvalidCommitment("generated history shape"))
                            );
                        }
                    }

                    let history: Vec<_> = [94].into_iter().chain(answer.iter().copied()).collect();
                    let answer_bytes = answer.len() - 2;
                    for total in limits.decoded_bytes - 1..=limits.decoded_bytes + 1 {
                        let decoder = Decoder {
                            padding_bytes_per_id: total - answer_bytes,
                        };
                        let expected = if total <= limits.decoded_bytes {
                            Verdict::Pass
                        } else {
                            Verdict::Fail
                        };
                        let mut counters = Counters::default();
                        assert_eq!(
                            replay(job, &decoder, &history, expected, &mut counters),
                            Ok(expected)
                        );
                        let charged = if expected == Verdict::Pass {
                            total
                        } else {
                            total - answer_bytes
                        };
                        assert_eq!(counters.check.decoded_bytes, charged);
                        assert_eq!(counters.check.output_ids, history.len());
                    }
                });
            }
        }
    }

    #[test]
    fn history_rejects_bad_turns_and_invalid_claims() {
        let decoder = Decoder {
            padding_bytes_per_id: 1,
        };
        for family in [0, 30] {
            with_job(family, 0, |job| {
                let good =
                    families::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let mut bad_stop = good.clone();
                *bad_stop.last_mut().unwrap() = OBSERVATION;
                let mut double_close = good.clone();
                double_close.insert(1, THINK_CLOSE);
                let mut undecodable = good.clone();
                undecodable.insert(1, 95);
                for bad in [
                    &good[1..],
                    &double_close,
                    &undecodable,
                    &bad_stop,
                    &[END_OF_TEXT],
                    &spell("0,", END_OF_TEXT),
                ] {
                    assert_eq!(
                        replay(job, &decoder, bad, Verdict::Fail, &mut Counters::default()),
                        Ok(Verdict::Fail)
                    );
                }
                let mut extended = good.clone();
                extended.push(END_OF_TEXT);
                for (history, claimed, error) in [
                    (
                        &good[..good.len() - 1],
                        Verdict::Pass,
                        "truncated generated history",
                    ),
                    (
                        extended.as_slice(),
                        Verdict::Pass,
                        "extended generated history",
                    ),
                    (good.as_slice(), Verdict::Fail, "generated verdict"),
                ] {
                    assert_eq!(
                        replay(job, &decoder, history, claimed, &mut Counters::default()),
                        Err(Error::InvalidCommitment(error))
                    );
                }
            });
        }
    }
}
