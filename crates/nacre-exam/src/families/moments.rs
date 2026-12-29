//! Weighted moments and classification measurements for generator 1.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const HIGHEST_SCORE: i64 = 100;
const THRESHOLD_COUNT: u32 = HIGHEST_SCORE as u32 + 1;
const ANSWER_FIELDS: usize = 7;
// Beyond the prompt fields, allow both answer buffers, five accumulators
// and five row or expression temporaries. Reduction reserves its own cells.
const CHECK_SCRATCH_CELLS: usize = 2 * ANSWER_FIELDS + 5 + 5;

enum Measurement {
    Moments(usize),
    Classification(i64),
}

pub(super) struct State {
    rows: Vec<[i64; 2]>,
    measurement: Measurement,
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let probability = match context.family() {
        6 => true,
        31 => false,
        _ => return Err(job.refusal()),
    };
    let level = context.level();
    if level > 7 {
        return Err(Error::InvalidRules("measurement level"));
    }
    let count = 2 * (3 + u32::from(level));
    // Reserve the rows and selector and charge the draw and rendering scans.
    math::record_work(&context, usage, 2 * count as usize + 1, 2 * count)?;
    let mut rows = Vec::with_capacity(count as usize);
    let (measurement, selector) = if probability {
        for _ in 0..count {
            let value = streams.s(0, 99)?;
            let weight = streams.p(0, 9)? as i64;
            rows.push([value, weight]);
        }
        let index = streams.u(0, u64::from(count))?;
        (Measurement::Moments(index as usize), i64::from(index))
    } else {
        for _ in 0..count {
            let score = i64::from(streams.u(0, HIGHEST_SCORE as u64)?);
            let label = i64::from(streams.u(0, 2)?);
            rows.push([score, label]);
        }
        let threshold = i64::from(streams.u(0, HIGHEST_SCORE as u64)?);
        (Measurement::Classification(threshold), threshold)
    };
    notation::prompt(job, rows.iter().flatten().copied().chain([selector]), input)?;
    Ok(State { rows, measurement })
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn answer_field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("measurement answer field"))
}

fn rational<R: JobSource>(
    job: &JobContext<'_, R>,
    numerator: Signed,
    denominator: u128,
    live_cells: usize,
    usage: &mut StageUsage,
) -> Result<[i64; 2], R> {
    let (numerator, denominator) = math::reduce(job, numerator, denominator, live_cells, usage)?;
    Ok([
        answer_field::<R>(numerator)?,
        answer_field::<R>(Signed::new(false, denominator))?,
    ])
}

impl State {
    fn live_cells(&self) -> usize {
        2 * self.rows.len() + 1 + CHECK_SCRATCH_CELLS
    }

    fn arity(&self) -> usize {
        match self.measurement {
            Measurement::Moments(_) => 6,
            Measurement::Classification(_) => 7,
        }
    }

    fn expected<R: JobSource>(
        &self,
        job: &JobContext<'_, R>,
        fields: &mut [i64; ANSWER_FIELDS],
        usage: &mut StageUsage,
    ) -> Result<(), R> {
        match self.measurement {
            Measurement::Moments(index) => self.moments(job, index, fields, usage),
            Measurement::Classification(threshold) => {
                self.classification(job, threshold, fields, usage)
            }
        }
    }

    fn moments<R: JobSource>(
        &self,
        job: &JobContext<'_, R>,
        index: usize,
        fields: &mut [i64; ANSWER_FIELDS],
        usage: &mut StageUsage,
    ) -> Result<(), R> {
        let &[cutoff, _] = self
            .rows
            .get(index)
            .ok_or(Error::InvalidRules("conditioning index"))?;
        let cells = self.live_cells();
        math::record_work(job, usage, cells, self.rows.len() as u32)?;
        let zero = signed(0);
        let mut total_weight = zero;
        let mut at_cutoff = zero;
        let mut at_or_above = zero;
        let mut first_moment = zero;
        let mut second_moment = zero;
        for &[value, weight] in &self.rows {
            let weight = signed(weight);
            total_weight = math::add(job, total_weight, weight)?;
            if value == cutoff {
                at_cutoff = math::add(job, at_cutoff, weight)?;
            }
            if value >= cutoff {
                at_or_above = math::add(job, at_or_above, weight)?;
            }
            let value = signed(value);
            let weighted_value = math::multiply(job, weight, value)?;
            let weighted_square = math::multiply(job, weighted_value, value)?;
            first_moment = math::add(job, first_moment, weighted_value)?;
            second_moment = math::add(job, second_moment, weighted_square)?;
        }
        let scaled_second = math::multiply(job, total_weight, second_moment)?;
        let squared_first = math::multiply(job, first_moment, first_moment)?;
        let variance = math::add(
            job,
            scaled_second,
            Signed::new(true, squared_first.magnitude()),
        )?;
        let squared_weight = math::multiply(job, total_weight, total_weight)?;
        [fields[0], fields[1]] = rational(job, at_cutoff, at_or_above.magnitude(), cells, usage)?;
        [fields[2], fields[3]] =
            rational(job, first_moment, total_weight.magnitude(), cells, usage)?;
        [fields[4], fields[5]] = rational(job, variance, squared_weight.magnitude(), cells, usage)?;
        Ok(())
    }

    fn classification<R: JobSource>(
        &self,
        job: &JobContext<'_, R>,
        threshold: i64,
        fields: &mut [i64; ANSWER_FIELDS],
        usage: &mut StageUsage,
    ) -> Result<(), R> {
        let cells = self.live_cells();
        let row_count = self.rows.len() as u32;
        // Count the measurement scan, both threshold loops and four count conversions.
        math::record_work(
            job,
            usage,
            cells,
            row_count + THRESHOLD_COUNT * (row_count + 1) + 4,
        )?;
        let mut counts = [signed(0); 4];
        let mut squared_error = signed(0);
        for &[score, label] in &self.rows {
            let bin = 2 * usize::from(label == 1) + usize::from(score >= threshold);
            counts[bin] = math::add(job, counts[bin], signed(1))?;
            let scaled_label = math::multiply(job, signed(label), signed(-HIGHEST_SCORE))?;
            let residual = math::add(job, signed(score), scaled_label)?;
            let square = math::multiply(job, residual, residual)?;
            squared_error = math::add(job, squared_error, square)?;
        }
        let mut fewest_errors = self.rows.len() + 1;
        let mut best = 0;
        for candidate in 0..=HIGHEST_SCORE {
            let errors = self
                .rows
                .iter()
                .filter(|&&[score, label]| (score >= candidate) != (label == 1))
                .count();
            if errors < fewest_errors {
                fewest_errors = errors;
                best = candidate;
            }
        }
        for (field, count) in fields.iter_mut().zip(counts) {
            *field = answer_field::<R>(count)?;
        }
        let scale = math::multiply(job, signed(HIGHEST_SCORE), signed(HIGHEST_SCORE))?;
        let denominator = math::multiply(job, scale, signed(i64::from(row_count)))?;
        [fields[4], fields[5]] =
            rational(job, squared_error, denominator.magnitude(), cells, usage)?;
        fields[6] = best;
        Ok(())
    }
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
    math::record_work(job, usage, state.live_cells(), 0)?;
    let mut fields = [0; ANSWER_FIELDS];
    if !notation::integer_list(job, answer, &mut fields[..state.arity()])? {
        return Ok(Turn::Fail);
    }
    let mut expected = [0; ANSWER_FIELDS];
    state.expected(job, &mut expected, usage)?;
    Ok(if fields == expected {
        Turn::Pass
    } else {
        Turn::Fail
    })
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
    math::record_work(&job.context(), &mut usage.stage, state.live_cells(), 0)?;
    let mut fields = [0; ANSWER_FIELDS];
    state.expected(&job.context(), &mut fields, &mut usage.stage)?;
    let answer = fields[..state.arity()]
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use nacre_codec::Hash;
    use nacre_rules::outcome::FamilyNotImplemented;
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER, VOCAB_SIZE};

    use super::*;
    use crate::families::{
        BuildUsage, Counters, Draw, DrawUsage, GENERATED_KIND, InputLimit, ResolvedJob,
        SpanDecoder, Verdict, WorkLimits, answer_witness,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn glyphs(text: &str) -> impl Iterator<Item = u32> + '_ {
        text.bytes().map(|byte| u32::from(byte - b'!'))
    }

    fn graphic(ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
        if ids.len() > remaining {
            return Err(nacre_text::Error::Invalid("fixture byte limit"));
        }
        let bytes = ids
            .iter()
            .map(|&id| match id {
                0..=93 => Ok(b'!' + id as u8),
                94 => Ok(0xc3),
                _ => Err(nacre_text::Error::UndecodableId(id)),
            })
            .collect::<nacre_text::Result<Vec<_>>>()?;
        String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
    }

    struct Decoder<F>(F);

    impl<F: Fn(&[u32], usize) -> nacre_text::Result<String>> SpanDecoder for Decoder<F> {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            (self.0)(ids, remaining)
        }
    }

    fn spell(text: &str, stop: u32) -> Vec<u32> {
        answer_witness::<FamilyNotImplemented>(text, fixture_space(), stop).unwrap()
    }

    fn assert_history<R: JobSource<Refusal = FamilyNotImplemented>>(
        job: &Job<R>,
        ids: &[u32],
        verdict: Verdict,
    ) {
        assert_eq!(
            history::replay(
                job,
                &Decoder(graphic),
                ids,
                verdict,
                &mut Counters::default()
            ),
            Ok(verdict),
            "family {} history {ids:?}",
            job.context().family()
        );
    }

    struct Picks<'a> {
        source: &'a RuleJobs,
        picks: &'a [(u64, u32)],
    }

    impl<'a> JobSource for Picks<'a> {
        type Key = &'a [(u64, u32)];
        type Refusal = FamilyNotImplemented;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let ResolvedJob {
                seed,
                family,
                generator,
                level,
                factor,
                ordinal,
                reservations,
                ..
            } = self.source.resolve(position)?;
            Ok(ResolvedJob {
                key: self.picks,
                seed,
                family,
                generator,
                level,
                factor,
                ordinal,
                reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> Hash {
            panic!("expected a bounded pick")
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            range: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            assert_eq!(stream, 0);
            let (expected, value) = key[index as usize];
            assert_eq!(range, expected);
            Ok(value)
        }
    }

    fn draw_ranges(family: u64, rows: usize) -> impl Iterator<Item = u64> {
        let (row, selector) = if family == 6 {
            ([198, 9], rows as u64)
        } else {
            ([100, 2], 100)
        };
        (0..rows).flat_map(move |_| row).chain([selector])
    }

    fn with_picks(
        family: u64,
        level: u8,
        rows: &[[i64; 2]],
        selector: i64,
        test: impl FnOnce(&Job<Picks<'_>>),
    ) {
        assert_eq!(rows.len(), 2 * (3 + usize::from(level)));
        let values = rows
            .iter()
            .flat_map(|&[x, y]| {
                if family == 6 {
                    [x + 99 - i64::from(x > 0), y - 1]
                } else {
                    [x, y]
                }
            })
            .chain([selector]);
        let picks: Vec<_> = draw_ranges(family, rows.len())
            .zip(values.map(|value| u32::try_from(value).unwrap()))
            .collect();
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        let fixture = Picks {
            source: &source,
            picks: &picks,
        };
        let job = Job::validate(&fixture, band.first(), GENERATED_KIND, 0).unwrap();
        test(&job);
    }

    fn examples(family: u64, cases: &[(&str, &str, &str)]) {
        for &(prompt, pass, fail) in cases {
            let data: Vec<_> = prompt
                .split(',')
                .skip(1)
                .map(|part| part.parse().unwrap())
                .collect();
            let (rows, []) = data[..12].as_chunks::<2>() else {
                unreachable!()
            };
            with_picks(family, 0, rows, data[12], |job| {
                let frame: Vec<_> = [154822, 154824, 154827]
                    .into_iter()
                    .chain(glyphs(prompt))
                    .chain([154828, 154841])
                    .collect();
                for stop in [END_OF_TEXT, USER] {
                    let answer = spell(pass, stop);
                    let mut consumed = 0;
                    let actual = history::greedy(
                        job,
                        &Decoder(graphic),
                        |prefix| {
                            assert_eq!(&prefix[..frame.len()], frame);
                            assert_eq!(&prefix[frame.len()..], &answer[..consumed]);
                            let id = answer[consumed];
                            consumed += 1;
                            Ok(id)
                        },
                        &mut Counters::default(),
                    );
                    assert_eq!(actual, Ok((answer.clone(), Verdict::Pass)));
                    assert_eq!(consumed, answer.len());
                    assert_history(job, &answer, Verdict::Pass);
                    assert_history(job, &spell(fail, stop), Verdict::Fail);
                }
                let values: Vec<i64> = pass
                    .split(',')
                    .map(|value| value.parse().unwrap())
                    .collect();
                for index in 0..values.len() {
                    let mut mutation = values.clone();
                    mutation[index] += 1;
                    let text = mutation
                        .iter()
                        .map(i64::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    assert_history(job, &spell(&text, END_OF_TEXT), Verdict::Fail);
                }
            });
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[6, 31]);
    }

    #[test]
    fn probability_worked_examples_and_single_field_mutations() {
        examples(
            6,
            &[
                (
                    "116,-1,1,1,1,-1,1,1,1,-1,1,1,1,0",
                    "1,2,0,1,1,1",
                    "1,2,0,1,6,5",
                ),
                (
                    "116,1,1,1,2,2,1,2,2,3,1,3,2,3",
                    "1,2,2,1,2,3",
                    "1,3,2,1,2,3",
                ),
                (
                    "116,-2,2,1,1,-2,2,1,1,-2,2,1,1,5",
                    "1,1,-1,1,2,1",
                    "1,1,-1,1,3,1",
                ),
            ],
        );
    }

    #[test]
    fn classification_worked_examples_and_single_field_mutations() {
        examples(
            31,
            &[
                (
                    "316,0,0,20,0,40,0,60,1,80,1,99,1,60",
                    "3,0,0,3,4001,60000,41",
                    "3,0,0,3,4001,60000,60",
                ),
                (
                    "316,99,0,99,0,99,0,99,0,99,0,99,0,99",
                    "0,6,0,0,9801,10000,100",
                    "0,6,0,0,9801,10000,99",
                ),
                (
                    "316,50,0,50,1,50,0,50,1,50,0,50,1,51",
                    "3,0,3,0,1,4,0",
                    "3,0,3,0,1,4,51",
                ),
            ],
        );
    }

    #[test]
    fn probability_extrema_at_maximum_weight_and_zero_variance() {
        let mut rows = [[-99, 9]; 20];
        rows[19] = [99, 9];
        for (index, pass) in [
            (0, "19,20,-891,10,186219,100"),
            (19, "1,1,-891,10,186219,100"),
        ] {
            with_picks(6, 7, &rows, index, |job| {
                assert_history(job, &spell(pass, END_OF_TEXT), Verdict::Pass);
            });
        }
        with_picks(6, 7, &[[99, 9]; 20], 19, |job| {
            assert_history(job, &spell("1,1,99,1,0,1", END_OF_TEXT), Verdict::Pass);
            assert_history(job, &spell("1,1,99,1,0,9", END_OF_TEXT), Verdict::Fail);
        });
    }

    #[test]
    fn classification_score_endpoints_and_maximum_squared_error() {
        let mut rows = [[0, 0]; 20];
        rows[10..].fill([99, 1]);
        with_picks(31, 7, &rows, 99, |job| {
            assert_history(
                job,
                &spell("10,0,0,10,1,20000,1", END_OF_TEXT),
                Verdict::Pass,
            );
        });
        with_picks(31, 7, &[[0, 1]; 20], 0, |job| {
            assert_history(job, &spell("0,0,0,20,1,1,0", END_OF_TEXT), Verdict::Pass);
            assert_history(job, &spell("0,0,0,20,1,1,100", END_OF_TEXT), Verdict::Fail);
        });
    }

    #[test]
    fn every_level_matches_the_draw_audit_and_witness_bounds() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            let p = 3 + usize::from(level);
            for family in [6, 31] {
                let band = source
                    .schedule()
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap();
                let mut peaks = [0; 8];
                for ordinal in 0..band.quota() {
                    let position = band.first() + u64::from(ordinal);
                    let job = Job::validate(&source, position, GENERATED_KIND, ordinal).unwrap();
                    let limits = job.context().reservations();
                    assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                    assert_eq!(limits.output_ids, 128 * factor);
                    assert_eq!(limits.decoded_bytes, 8192 * factor);
                    assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                    assert_eq!(limits.check_work, limits.build_work);

                    let observed: Vec<_> = draw_ranges(family, 2 * p)
                        .enumerate()
                        .map(|(index, range)| Draw {
                            stream: 0,
                            index: index as u32,
                            range: Some(range),
                        })
                        .collect();
                    let mut draws = Vec::new();
                    let mut stage = StageUsage::default();
                    let mut input = InputSink::new(limits.input);
                    {
                        let mut streams = Streams::new(&job);
                        streams.observe_draws(|draw| draws.push(draw));
                        build(&job, &mut streams, &mut input, &mut stage).unwrap();
                        assert_eq!(
                            streams.usage(),
                            DrawUsage {
                                words: (4 * p + 1) as u32,
                                swap_entries: 0
                            }
                        );
                    }
                    assert_eq!(draws, observed);
                    let input = input.into_ids::<FamilyNotImplemented>().unwrap();
                    let opcode = (100 + 8 * (family - 4) + u64::from(level)).to_string();
                    assert!(input[3..].starts_with(&glyphs(&opcode).collect::<Vec<_>>()));
                    assert!(input.len() <= limits.input.ids().min(128 + 4 * p * p));

                    let mut construction = BuildUsage::default();
                    let answer =
                        crate::families::witness(&job, fixture_space(), &mut construction).unwrap();
                    assert_eq!(construction.draws.words, (4 * p + 1) as u32);
                    assert_eq!(construction.draws.swap_entries, 0);
                    assert_eq!(construction.stage.input_ids, input.len());
                    let common_bound = (30 * p + 20)
                        .max(5 * p * p + 2)
                        .max(7 * p * (p + 1) / 2 + 5);
                    let group_bound = if family == 6 {
                        (6 * (2 * p + 1) + 2)
                            .max(20 * p + 2)
                            .max(48)
                            .max(16 * p + 9)
                    } else {
                        44.max(20 * p + 18)
                    };
                    assert!(answer.len() <= limits.output_ids.min(common_bound).min(group_bound));
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(
                            &job,
                            &Decoder(graphic),
                            &answer,
                            Verdict::Pass,
                            &mut counters
                        ),
                        Ok(Verdict::Pass)
                    );
                    assert_eq!(counters.build.draws, construction.draws);
                    assert_eq!(counters.build.stage.input_ids, input.len());
                    assert_eq!(counters.check.output_ids, answer.len());
                    assert_eq!(counters.check.decoded_bytes, answer.len() - 2);
                    assert_eq!(counters.check.turns, 1);
                    let mut near_miss = answer.clone();
                    let last = near_miss.len() - 2;
                    let nine = glyphs("9").next().unwrap();
                    if near_miss[last] == nine {
                        near_miss[last] -= 1;
                    } else {
                        near_miss[last] += 1;
                    }
                    let mut failed = Counters::default();
                    assert_eq!(
                        history::replay(
                            &job,
                            &Decoder(graphic),
                            &near_miss,
                            Verdict::Fail,
                            &mut failed
                        ),
                        Ok(Verdict::Fail)
                    );
                    assert_eq!(failed, counters);
                    let fields = 4 * p + 1;
                    let (input_bound, output_bound, visit_bound) = if family == 6 {
                        (11 + 12 * p, 36, 2 * p + 3 * 256)
                    } else {
                        (11 + 10 * p, 31, 2 * p + 101 * (2 * p + 1) + 4 + 256)
                    };
                    let cells =
                        fields + CHECK_SCRATCH_CELLS + super::super::REDUCTION_SCRATCH_CELLS;
                    assert!(input.len() <= input_bound);
                    assert!(answer.len() <= output_bound);
                    assert_eq!(stage.arithmetic_cells, fields);
                    assert_eq!(stage.scalar_visits as usize, 4 * p);
                    assert!(counters.check.arithmetic_cells <= cells);
                    assert!(counters.check.scalar_visits as usize <= visit_bound);
                    assert!(construction.stage.arithmetic_cells <= cells);
                    assert!(construction.stage.scalar_visits as usize <= visit_bound + 4 * p);
                    for (peak, actual) in peaks.iter_mut().zip([
                        input.len(),
                        answer.len(),
                        stage.arithmetic_cells,
                        stage.scalar_visits as usize,
                        counters.check.arithmetic_cells,
                        counters.check.scalar_visits as usize,
                        construction.stage.arithmetic_cells,
                        construction.stage.scalar_visits as usize,
                    ]) {
                        *peak = (*peak).max(actual);
                    }
                }
                println!(
                    "{family} e={level} words={} swaps=0 peaks={peaks:?}",
                    4 * p + 1
                );
            }
        }
    }

    fn with_seeded_bands(mut test: impl FnMut(&Job<RuleJobs>)) {
        for level in 0..=7 {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            for band in source.schedule().bands() {
                if [6, 31].contains(&band.family().id) && band.level() == level {
                    let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
                    test(&job);
                }
            }
        }
    }

    #[test]
    fn input_and_output_id_boundaries_at_every_level() {
        with_seeded_bands(|job| {
            let limits = job.context().reservations();
            let witness = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let (frame, _) = crate::families::build(job, &mut BuildUsage::default()).unwrap();
            for len in frame.len() - 1..=frame.len() + 1 {
                let mut sink = InputSink::new(InputLimit::AtMost(len));
                let built = build(
                    job,
                    &mut Streams::new(job),
                    &mut sink,
                    &mut StageUsage::default(),
                );
                if len < frame.len() {
                    assert!(matches!(
                        built,
                        Err(Error::InvalidRules("scripted input length"))
                    ));
                    assert!(sink.is_empty());
                } else {
                    assert!(built.is_ok());
                    assert_eq!(sink.into_ids::<FamilyNotImplemented>().unwrap(), frame);
                }
            }

            let cap = limits.output_ids;
            for len in cap - 1..=cap + 1 {
                let mut ids = vec![0; len - witness.len()];
                ids.extend_from_slice(&witness);
                let mut next = ids.iter().copied();
                let mut counters = Counters::default();
                let (output, verdict) = history::greedy(
                    job,
                    &Decoder(graphic),
                    |_| Ok(next.next().expect("Greedy exceeded script")),
                    &mut counters,
                )
                .unwrap();
                assert_eq!(output, ids[..cap.min(len)]);
                assert_eq!(counters.check.output_ids, output.len());
                if len <= cap {
                    assert_eq!(verdict, Verdict::Pass);
                    assert_eq!(next.next(), None);
                    assert_history(job, &ids, Verdict::Pass);
                } else {
                    assert_eq!(verdict, Verdict::Fail);
                    assert_eq!(next.next(), Some(END_OF_TEXT));
                    assert_history(job, &output, Verdict::Fail);
                    assert_eq!(
                        history::replay(
                            job,
                            &Decoder(graphic),
                            &ids,
                            Verdict::Fail,
                            &mut Counters::default()
                        ),
                        Err(Error::InvalidCommitment("generated history shape"))
                    );
                }
            }
        });
    }

    #[test]
    fn decoded_byte_boundary_counts_thinking_before_answer_at_every_level() {
        with_seeded_bands(|job| {
            let cap = job.context().reservations().decoded_bytes;
            let witness = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer_bytes = witness.len() - 2;
            let ids: Vec<_> = [0].into_iter().chain(witness).collect();
            for total in cap - 1..=cap + 1 {
                let thought_bytes = total - answer_bytes;
                let decoder = Decoder(|span: &[u32], remaining| match span {
                    [0] => {
                        assert_eq!(remaining, cap);
                        Ok(" ".repeat(thought_bytes))
                    }
                    _ => {
                        assert_eq!(remaining, cap - thought_bytes);
                        graphic(span, remaining)
                    }
                });
                let want = if total <= cap {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                };
                let mut counters = Counters::default();
                assert_eq!(
                    history::replay(job, &decoder, &ids, want, &mut counters),
                    Ok(want)
                );
                assert_eq!(
                    counters.check.decoded_bytes,
                    if want == Verdict::Pass {
                        total
                    } else {
                        thought_bytes
                    }
                );
            }
        });
    }

    #[test]
    fn loop_and_scratch_limits_reject_one_over_in_both_phases() {
        with_seeded_bands(|job| {
            let limits = WorkLimits::for_family(job.context().family());
            let input_cap = job.context().reservations().input;
            let word_count = 4 * (3 + u32::from(job.context().level())) + 1;
            for total in limits.words - 1..=limits.words + 1 {
                let mut streams = Streams::new(job);
                for _ in word_count..total {
                    streams.u(1, 1).unwrap();
                }
                let mut sink = InputSink::new(input_cap);
                let result = build(job, &mut streams, &mut sink, &mut StageUsage::default());
                assert_eq!(
                    result.map(|_| ()),
                    if total <= limits.words {
                        Ok(())
                    } else {
                        Err(Error::InvalidRules("generated word limit"))
                    }
                );
                assert_eq!(streams.usage().words, total.min(limits.words));
                assert_eq!(streams.usage().swap_entries, 0);
                assert_eq!(sink.is_empty(), total > limits.words);
            }

            let mut counters = Counters::default();
            let ids = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            assert_eq!(
                history::replay(job, &Decoder(graphic), &ids, Verdict::Pass, &mut counters),
                Ok(Verdict::Pass)
            );
            let answer = graphic(&ids[1..ids.len() - 1], ids.len()).unwrap();

            let run_build = |usage: &mut StageUsage| {
                build(
                    job,
                    &mut Streams::new(job),
                    &mut InputSink::new(input_cap),
                    usage,
                )
                .map(|_| ())
            };
            let run_check = |usage: &mut StageUsage| {
                let state = build(
                    job,
                    &mut Streams::new(job),
                    &mut InputSink::new(input_cap),
                    &mut StageUsage::default(),
                )
                .unwrap();
                check_turn(&job.context(), state, TurnInput::Answer(&answer), usage).map(|turn| {
                    assert!(matches!(turn, Turn::Pass));
                })
            };

            let visit_limit = limits.scalar_visits.unwrap();
            let cell_limit = limits.arithmetic_cells.unwrap();
            for (run, baseline) in [
                (
                    &run_build as &dyn Fn(&mut StageUsage) -> Result<(), RuleJobs>,
                    counters.build.stage,
                ),
                (&run_check, counters.check),
            ] {
                for total in visit_limit - 1..=visit_limit + 1 {
                    let mut usage = StageUsage {
                        scalar_visits: total - baseline.scalar_visits,
                        ..StageUsage::default()
                    };
                    assert_eq!(
                        run(&mut usage),
                        if total <= visit_limit {
                            Ok(())
                        } else {
                            Err(Error::InvalidRules("scalar visit limit"))
                        }
                    );
                    if total <= visit_limit {
                        assert_eq!(usage.scalar_visits, total);
                    }
                }
                let mut injected = StageUsage {
                    scalar_visits: visit_limit + 1,
                    ..StageUsage::default()
                };
                assert_eq!(
                    run(&mut injected),
                    Err(Error::InvalidRules("scalar visit limit"))
                );
                for arithmetic_cells in cell_limit - 1..=cell_limit + 1 {
                    let mut usage = StageUsage {
                        arithmetic_cells,
                        ..StageUsage::default()
                    };
                    assert_eq!(
                        run(&mut usage),
                        if arithmetic_cells <= cell_limit {
                            Ok(())
                        } else {
                            Err(Error::InvalidRules("arithmetic scratch limit"))
                        }
                    );
                    assert_eq!(usage.arithmetic_cells, arithmetic_cells);
                }
            }
        });
    }

    #[test]
    fn malformed_model_turns_and_invalid_claims_are_distinct() {
        for (family, rows, pass, equivalent) in [
            (6, [[-1, 1]; 6], "1,1,-1,1,0,1", "2,2,-1,1,0,1"),
            (31, [[0, 0]; 6], "0,6,0,0,0,1,1", "0,6,0,0,0,2,1"),
        ] {
            with_picks(family, 0, &rows, 0, |job| {
                let ids = spell(pass, END_OF_TEXT);
                assert_history(job, &ids, Verdict::Pass);
                for malformed in [
                    vec![END_OF_TEXT],
                    vec![THINK_CLOSE, END_OF_TEXT],
                    ids[1..].to_vec(),
                    [vec![THINK_CLOSE], ids.clone()].concat(),
                    [vec![VOCAB_SIZE - 1], ids.clone()].concat(),
                    [vec![94], ids.clone()].concat(),
                    [ids[..ids.len() - 1].to_vec(), vec![OBSERVATION]].concat(),
                ] {
                    let mut next = malformed.iter().copied();
                    assert_eq!(
                        history::greedy(
                            job,
                            &Decoder(graphic),
                            |_| Ok(next.next().unwrap()),
                            &mut Counters::default()
                        ),
                        Ok((malformed, Verdict::Fail))
                    );
                }
                for answer in [
                    format!("{pass},"),
                    format!("{pass},0"),
                    format!("{pass}0"),
                    format!("+{pass}"),
                    format!("0{pass}"),
                    format!("-0{}", &pass[1..]),
                    format!("9223372036854775808{}", &pass[1..]),
                    format!("{pass} "),
                    equivalent.to_owned(),
                ] {
                    let decoder = Decoder(|ids: &[u32], remaining| {
                        if ids.len() > remaining {
                            return Err(nacre_text::Error::Invalid("fixture byte limit"));
                        }
                        if let Some((&last, prefix)) = ids.split_last()
                            && last == fixture_space().id()
                        {
                            let mut result = graphic(prefix, remaining)?;
                            result.push(' ');
                            return Ok(result);
                        }
                        graphic(ids, remaining)
                    });
                    assert_eq!(
                        history::replay(
                            job,
                            &decoder,
                            &spell(&answer, END_OF_TEXT),
                            Verdict::Fail,
                            &mut Counters::default()
                        ),
                        Ok(Verdict::Fail)
                    );
                }

                for (claim, verdict, why) in [
                    (ids.clone(), Verdict::Fail, "generated verdict"),
                    (
                        ids[..ids.len() - 1].to_vec(),
                        Verdict::Fail,
                        "truncated generated history",
                    ),
                    (
                        [ids, vec![0]].concat(),
                        Verdict::Pass,
                        "extended generated history",
                    ),
                ] {
                    assert_eq!(
                        history::replay(
                            job,
                            &Decoder(graphic),
                            &claim,
                            verdict,
                            &mut Counters::default()
                        ),
                        Err(Error::InvalidCommitment(why))
                    );
                }
            });
        }
    }
}
