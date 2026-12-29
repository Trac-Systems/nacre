//! Gregorian date offsets and exact unit conversions for generator 1.

use super::{
    DrawUsage, Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams,
    Turn, TurnInput, math, notation,
};

const FAMILY: u64 = 23;
const MONTH_LENGTHS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
const SCALES: [u128; 4] = [1, 10, 1_000, 1_000_000];
const INPUT_FIELDS: usize = 7;
const ANSWER_FIELDS: usize = 5;
const STATE_CELLS: usize = INPUT_FIELDS + 1; // Drawn fields and level.
const BUILD_CELLS: usize = STATE_CELLS + 2; // Offset bound and month length.
const SCAN_CELLS: usize = STATE_CELLS + ANSWER_FIELDS;
// The date being stepped, the offset bound, step count and two unit scales.
const SOLVE_CELLS: usize = SCAN_CELLS + ANSWER_FIELDS + 7;

#[derive(Clone, Copy)]
struct Date {
    year: i64,
    month: i64,
    day: i64,
}

pub(super) struct State {
    level: u8,
    date: Date,
    offset: i64,
    quantity: i64,
    units: [u32; 2],
}

fn offset_bound(level: u8) -> Option<u32> {
    (level <= 7).then_some(100 * (3 + u32::from(level)))
}

fn month_length(year: i64, month: i64) -> i64 {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    MONTH_LENGTHS[(month - 1) as usize] + i64::from(month == 2 && leap)
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    if context.family() != FAMILY || job.resolved().generator != 1 {
        return Err(context.refusal());
    }
    let level = context.level();
    let bound = offset_bound(level).ok_or(Error::InvalidRules("calendar level"))?;
    if !input.is_empty() || streams.usage() != DrawUsage::default() {
        return Err(Error::InvalidRules("calendar build must start fresh"));
    }
    // Eight frame/opcode IDs, seven commas, and the maximum field widths.
    let offset_width = bound.ilog10() as usize + 2; // Digits and sign.
    let frame_bound = 8 + INPUT_FIELDS + 4 + 2 + 2 + offset_width + 6 + 1 + 1;
    if context.reservations().input.ids() < frame_bound {
        return Err(Error::InvalidRules("scripted input length"));
    }
    math::record_work(&context, usage, BUILD_CELLS, INPUT_FIELDS as u32)?;

    let year = 1800 + i64::from(streams.u(0, 400)?);
    let month = streams.p(0, 12)? as i64;
    let day = streams.p(0, month_length(year, month) as u64)? as i64;
    let offset = streams.s(0, u64::from(bound))?;
    let quantity = streams.s(0, 99_999)?;
    let mut units = [0; 2];
    streams.distinct(0, 4, &mut units)?;
    let [source, destination] = units.map(i64::from);
    notation::prompt(
        job,
        [year, month, day, offset, quantity, source, destination],
        input,
    )?;
    Ok(State {
        level,
        date: Date { year, month, day },
        offset,
        quantity,
        units,
    })
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    // The dispatcher borrows the originating Job for the lifetime of the state.
    if job.family() != FAMILY || job.level() != state.level {
        return Err(Error::InvalidRules("calendar state context"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    math::record_work(job, usage, SCAN_CELLS, ANSWER_FIELDS as u32)?;
    let mut submitted = [0; ANSWER_FIELDS];
    if !notation::integer_list(job, answer, &mut submitted)? {
        return Ok(Turn::Fail);
    }

    let expected = solve(job, state, usage)?;
    Ok(if submitted == expected {
        Turn::Pass
    } else {
        Turn::Fail
    })
}

fn solve<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    usage: &mut StageUsage,
) -> Result<[i64; ANSWER_FIELDS], R> {
    let bound = offset_bound(state.level).ok_or(Error::InvalidRules("calendar level"))?;
    let steps = state.offset.unsigned_abs();
    if steps > u64::from(bound) {
        return Err(Error::InvalidRules("calendar day step limit"));
    }
    math::record_work(job, usage, SOLVE_CELLS, steps as u32 + ANSWER_FIELDS as u32)?;
    let Date { year, month, day } = shift(state.date, state.offset > 0, steps as u32);
    let [source, destination] = state.units;
    let scale = |unit| {
        SCALES
            .get(unit as usize)
            .copied()
            .ok_or(Error::InvalidRules("calendar unit index"))
    };
    let numerator = math::multiply(
        job,
        Signed::new(
            state.quantity < 0,
            u128::from(state.quantity.unsigned_abs()),
        ),
        Signed::new(false, scale(source)?),
    )?;
    let (numerator, denominator) =
        math::reduce(job, numerator, scale(destination)?, SOLVE_CELLS, usage)?;
    let field =
        |value| i64::try_from(value).map_err(|_| Error::InvalidRules("calendar field range"));
    Ok([
        year,
        month,
        day,
        field(numerator)?,
        field(Signed::new(false, denominator))?,
    ])
}

fn shift(mut date: Date, forward: bool, steps: u32) -> Date {
    // At most 1000 steps keep the year within three years of its input.
    if forward {
        for _ in 0..steps {
            date.day += 1;
            if date.day > month_length(date.year, date.month) {
                date.day = 1;
                date.month += 1;
                if date.month == 13 {
                    date.month = 1;
                    date.year += 1;
                }
            }
        }
    } else {
        for _ in 0..steps {
            date.day -= 1;
            if date.day == 0 {
                date.month -= 1;
                if date.month == 0 {
                    date.month = 12;
                    date.year -= 1;
                }
                date.day = month_length(date.year, date.month);
            }
        }
    }
    date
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

    // At most seven candidate years, twelve months and six cancellations
    // of each prime factor of a decimal scale.
    math::record_work(&job.context(), &mut usage.stage, 32, 7 + 12 + 2 * 6)?;
    let [year, month, day, numerator, denominator] = witness_fields(&state);
    super::answer_witness(
        &format!("{year},{month},{day},{numerator},{denominator}"),
        space,
        nacre_text::END_OF_TEXT,
    )
}

#[cfg(test)]
fn witness_fields(state: &State) -> [i64; ANSWER_FIELDS] {
    // Count complete years and use cumulative month starts to invert the date.
    const STARTS: [i64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let year_start = |year: i64| {
        let y = year - 1;
        365 * y + y / 4 - y / 100 + y / 400
    };
    let month_start = |year, month| {
        let leap_days = year_start(year + 1) - year_start(year) - 365;
        STARTS[month] + if month >= 2 { leap_days } else { 0 }
    };
    let date = state.date;
    let ordinal =
        year_start(date.year) + month_start(date.year, (date.month - 1) as usize) + date.day - 1
            + state.offset;
    let year = (date.year - 3..=date.year + 3)
        .find(|&year| ordinal < year_start(year + 1))
        .unwrap();
    let within_year = ordinal - year_start(year);
    let month = (0..12)
        .rev()
        .find(|&month| month_start(year, month) <= within_year)
        .unwrap();
    let day = within_year - month_start(year, month) + 1;

    // Decimal scales differ by a power of ten. Cancel just its prime factors.
    let [from, to] = state.units.map(|unit| [0i32, 1, 3, 6][unit as usize]);
    let exponent = from - to;
    let mut numerator = state.quantity;
    let mut denominator = 1;
    if exponent >= 0 {
        numerator *= 10i64.pow(exponent as u32);
    } else {
        let exponent = exponent.unsigned_abs();
        denominator = 10i64.pow(exponent);
        for prime in [2, 5] {
            for _ in 0..exponent {
                if numerator % prime != 0 {
                    break;
                }
                numerator /= prime;
                denominator /= prime;
            }
        }
    }
    [year, month as i64 + 1, day, numerator, denominator]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder, Verdict,
        WorkLimits,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };
    use nacre_rules::{
        ParameterTable,
        outcome::{OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];
    const WORK: u128 = 134_217_728;

    fn band_job(level: u8) -> Job<RuleJobs> {
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == 23 && band.level() == level)
            .unwrap();
        Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap()
    }

    struct Scripted<'a> {
        template: &'a Job<RuleJobs>,
        picks: [(u64, u32); 7],
        input_limit: usize,
    }

    impl JobSource for Scripted<'_> {
        type Key = [(u64, u32); 7];
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.template.position());
            let job = self.template.resolved();
            Ok(ResolvedJob {
                key: self.picks,
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: job.level,
                factor: job.factor,
                ordinal: job.ordinal,
                reservations: families::Reservations {
                    input: InputLimit::AtMost(self.input_limit),
                    ..job.reservations
                },
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("calendar uses picks")
        }

        fn pick(
            picks: &Self::Key,
            stream: u8,
            index: u32,
            population: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            let (expected, offset) = picks[index as usize];
            assert_eq!((stream, population), (0, expected));
            Ok(offset)
        }
    }

    fn scripted(
        template: &Job<RuleJobs>,
        fields: [i64; 7],
        days_in_month: u64,
        input_limit: usize,
    ) -> Job<Scripted<'_>> {
        let [year, month, day, offset, quantity, source, destination] = fields;
        let offset_bound = 100 * (3 + i64::from(template.resolved().level));
        let signed_pick = |value, bound| (value + bound - i64::from(value > 0)) as u32;
        // The first swap leaves 0 at source; the second step indexes from 1.
        let second_slot = if destination == 0 {
            source
        } else {
            destination
        };
        let picks = [
            (400, (year - 1800) as u32),
            (12, (month - 1) as u32),
            (days_in_month, (day - 1) as u32),
            (2 * offset_bound as u64, signed_pick(offset, offset_bound)),
            (199_998, signed_pick(quantity, 99_999)),
            (4, source as u32),
            (3, (second_slot - 1) as u32),
        ];
        Job::validate(
            &Scripted {
                template,
                picks,
                input_limit,
            },
            template.position(),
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
                    95 => Ok(0xc3), // Incomplete UTF-8 by itself.
                    154_819 => Ok(b' '),
                    _ => Err(nacre_text::Error::Invalid("fixture ordinary ID")),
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

    fn frame_ids(input: &str) -> Vec<u32> {
        [154_822, 154_824, 154_827]
            .into_iter()
            .chain(input.bytes().map(|byte| u32::from(byte - 33)))
            .chain([154_828, 154_841])
            .collect()
    }

    fn fields_text(fields: [i64; 5]) -> String {
        let [a, b, c, d, e] = fields;
        format!("{a},{b},{c},{d},{e}")
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[23]);
    }

    #[test]
    fn worked_frames_witnesses_and_near_misses() {
        let template = band_job(0);
        for (fields, population, prompt, pass, fail) in [
            (
                [1900, 2, 28, 1, 15, 0, 1],
                28,
                "252,1900,2,28,1,15,0,1",
                "1900,3,1,3,2",
                "1900,2,29,3,2",
            ),
            (
                [2000, 3, 1, -1, -2, 2, 0],
                31,
                "252,2000,3,1,-1,-2,2,0",
                "2000,2,29,-2000,1",
                "2000,2,28,-2000,1",
            ),
            (
                [2199, 12, 31, 1, 3, 1, 3],
                31,
                "252,2199,12,31,1,3,1,3",
                "2200,1,1,3,100000",
                "2200,1,1,3,1000",
            ),
        ] {
            let job = scripted(&template, fields, population, 512);
            let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            assert_eq!(frame, frame_ids(prompt));
            let ids = families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            assert_eq!(ids, spell(pass, END_OF_TEXT));
            replay(&job, &ids, Verdict::Pass);
            replay(&job, &spell(pass, USER), Verdict::Pass);
            replay(&job, &spell(fail, END_OF_TEXT), Verdict::Fail);
        }
    }

    #[test]
    fn maximum_offsets_and_quantities_cover_all_ordered_unit_pairs() {
        let template = band_job(7);
        let scales = [1, 10, 1_000, 1_000_000];
        for source in 0..4 {
            for destination in 0..4 {
                if source == destination {
                    continue;
                }
                for (offset, quantity, year, month, day, expected_date) in [
                    (-1000, -99_999, 1800, 1, 1, [1797, 4, 6]),
                    (1000, 99_999, 2199, 12, 31, [2202, 9, 27]),
                ] {
                    let job = scripted(
                        &template,
                        [year, month, day, offset, quantity, source, destination],
                        31,
                        64_512,
                    );
                    let a = scales[source as usize];
                    let b = scales[destination as usize];
                    // The scales divide one another; 99,999 is coprime to ten.
                    let [year, month, day] = expected_date;
                    let result = [year, month, day, quantity * (a / a.min(b)), b / a.min(b)];
                    let pass = spell(&fields_text(result), END_OF_TEXT);
                    assert_eq!(
                        families::witness(&job, fixture_space(), &mut BuildUsage::default())
                            .unwrap(),
                        pass
                    );
                    let good = replay(&job, &pass, Verdict::Pass);

                    for index in 0..result.len() {
                        let mut changed = result;
                        changed[index] += 1;
                        let bad = replay(
                            &job,
                            &spell(&fields_text(changed), END_OF_TEXT),
                            Verdict::Fail,
                        );
                        assert_eq!(bad.check.scalar_visits, good.check.scalar_visits);
                        assert_eq!(bad.check.arithmetic_cells, good.check.arithmetic_cells);
                    }
                }
            }
        }
    }

    #[test]
    fn maximum_width_and_longest_reduction_reach_the_recorded_peaks() {
        let template = band_job(7);
        let wide = scripted(&template, [2199, 12, 31, -1000, -99_999, 3, 0], 31, 64_512);
        let (frame, _) = families::build(&wide, &mut BuildUsage::default()).unwrap();
        assert_eq!(frame.len(), 36);

        let long = scripted(&template, [1800, 1, 1, -1000, 34_943, 0, 3], 31, 64_512);
        let witness =
            families::witness(&long, fixture_space(), &mut BuildUsage::default()).unwrap();
        let counters = replay(&long, &witness, Verdict::Pass);
        assert_eq!(counters.check.scalar_visits, 1_030);
        assert_eq!(counters.check.arithmetic_cells, 30);

        let wide = scripted(&template, [2199, 12, 30, 1, -99_999, 3, 0], 31, 64_512);
        let witness =
            families::witness(&wide, fixture_space(), &mut BuildUsage::default()).unwrap();
        assert_eq!(witness.len(), 27);
        let counters = replay(&wide, &witness, Verdict::Pass);
        assert_eq!(counters.check.decoded_bytes, 25);
    }

    #[test]
    fn every_month_end_in_the_drawn_year_range_steps_both_ways() {
        // The exceptional Februaries and all ordinary month/year boundaries.
        let base_months = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        for year in 1800..2200 {
            let leap = (1804..2200).step_by(4).any(|leap_year| leap_year == year)
                && ![1900, 2100].contains(&year);
            for (index, base) in base_months.into_iter().enumerate() {
                let month = index as i64 + 1;
                let day = base + i64::from(month == 2 && leap);
                let next_year = year + i64::from(month == 12);
                let next_month = month % 12 + 1;
                let before = Date { year, month, day };
                let after = Date {
                    year: next_year,
                    month: next_month,
                    day: 1,
                };
                let forward = shift(before, true, 1);
                let backward = shift(after, false, 1);
                assert_eq!(
                    [forward.year, forward.month, forward.day],
                    [next_year, next_month, 1]
                );
                assert_eq!(
                    [backward.year, backward.month, backward.day],
                    [year, month, day]
                );
            }
        }

        let template = band_job(0);
        for (year, days) in [(1800, 28), (1900, 28), (2000, 29), (2100, 28)] {
            let job = scripted(&template, [year, 2, days, 1, 1, 1, 0], days as u64, 512);
            let ids = spell(&format!("{year},3,1,10,1"), END_OF_TEXT);
            replay(&job, &ids, Verdict::Pass);
        }
    }

    #[test]
    fn every_band_matches_draw_order_and_constructs_a_bounded_witness() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            let job = band_job(level);
            let reservation = job.resolved().reservations;
            assert_eq!(usize::from(job.resolved().factor), factor);
            assert_eq!(reservation.input, InputLimit::AtMost(512 * factor));
            assert_eq!(reservation.output_ids, 128 * factor);
            assert_eq!(reservation.decoded_bytes, 8192 * factor);
            assert_eq!(reservation.build_work, WORK * factor as u128);
            assert_eq!(reservation.check_work, WORK * factor as u128);

            let mut observed = Vec::new();
            let mut streams = Streams::new(&job);
            streams.observe_draws(|draw| observed.push((draw.stream, draw.index, draw.range)));
            let mut sink = InputSink::new(reservation.input);
            let mut build_usage = StageUsage::default();
            let state = build(&job, &mut streams, &mut sink, &mut build_usage).unwrap();
            let draw_usage = streams.usage();
            drop(streams);
            let days = match state.date.month {
                2 if (1804..2200).step_by(4).any(|year| year == state.date.year)
                    && ![1900, 2100].contains(&state.date.year) =>
                {
                    29
                }
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            let p = 3 + usize::from(level);
            let populations = [400, 12, days, 200 * p as u64, 199_998, 4, 3];
            let expected = populations
                .map(Some)
                .into_iter()
                .zip(0..)
                .map(|(n, i)| (0, i, n));
            assert_eq!(observed, expected.collect::<Vec<_>>(), "band {level}");
            assert_eq!(draw_usage.words, 7);
            assert!(draw_usage.swap_entries <= 4);

            let frame = sink.into_ids::<()>().unwrap();
            let text = Decoder::default()
                .decode_span(&frame[3..frame.len() - 2], 36)
                .unwrap();
            assert_eq!(
                text.split_once(',').unwrap().0,
                (252 + u16::from(level)).to_string()
            );
            assert!(frame.len() <= 36 && frame.len() <= 128 + 4 * p * p);
            assert!(frame.len() <= reservation.input.ids());

            let mut witness_usage = BuildUsage::default();
            let ids = families::witness(&job, fixture_space(), &mut witness_usage).unwrap();
            assert_eq!(witness_usage.draws, draw_usage);
            assert_eq!(witness_usage.stage.input_ids, frame.len());
            assert!(ids.len() <= 27 && ids.len() <= 36.max(9 * (p + 2) + 2).max(8 + 21 * p));
            assert!(
                ids.len()
                    <= (30 * p + 20)
                        .max(5 * p * p + 2)
                        .max(7 * p * (p + 1) / 2 + 5)
            );
            assert!(ids.len() <= reservation.output_ids);
            let counters = replay(&job, &ids, Verdict::Pass);
            assert!(counters.check.decoded_bytes <= reservation.decoded_bytes);
            assert_eq!(counters.build.draws, draw_usage);
            assert_eq!(counters.build.stage.input_ids, frame.len());
            assert_eq!(counters.build.stage.arithmetic_cells, BUILD_CELLS);
            assert_eq!(counters.build.stage.scalar_visits, 7);
            assert_eq!(
                counters.check.arithmetic_cells,
                SOLVE_CELLS + families::REDUCTION_SCRATCH_CELLS
            );
            assert!(counters.check.scalar_visits <= 100 * p as u32 + 10 + 256);
            eprintln!(
                "band {level}: words {} swaps {} input {} output {} bytes {} build {}/{} check {}/{} witness {}/{}",
                draw_usage.words,
                draw_usage.swap_entries,
                frame.len(),
                ids.len(),
                counters.check.decoded_bytes,
                build_usage.arithmetic_cells,
                build_usage.scalar_visits,
                counters.check.arithmetic_cells,
                counters.check.scalar_visits,
                witness_usage.stage.arithmetic_cells,
                witness_usage.stage.scalar_visits,
            );
        }
    }

    #[test]
    fn input_output_and_byte_neighbours_at_every_band() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            let template = band_job(level);
            let input_cap = 512 * factor;
            let output_cap = 128 * factor;
            let byte_cap = 8192 * factor;
            let offset = -100 * (3 + i64::from(level));
            let fields = [2199, 12, 31, offset, -99_999, 3, 0];
            let job = scripted(&template, fields, 31, input_cap);
            let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();

            for delta in [-1, 0, 1] {
                let input_len = input_cap.checked_add_signed(delta).unwrap();
                let mut sink = InputSink::new(job.resolved().reservations.input);
                sink.extend::<()>(&frame).unwrap();
                let appended = sink.extend::<()>(&vec![0; input_len - frame.len()]);
                if delta <= 0 {
                    assert_eq!(appended, Ok(()));
                    assert_eq!(sink.into_ids::<()>().unwrap().len(), input_len);
                } else {
                    assert_eq!(appended, Err(Error::InvalidRules("scripted input length")));
                    assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                }

                // Maximum-width fields make the preflight bound the real frame length.
                let tight = frame.len().checked_add_signed(delta).unwrap();
                let tight_job = scripted(&template, fields, 31, tight);
                let mut streams = Streams::new(&tight_job);
                let mut sink = InputSink::new(InputLimit::AtMost(tight));
                let mut usage = StageUsage::default();
                let result = build(&tight_job, &mut streams, &mut sink, &mut usage);
                if delta >= 0 {
                    assert!(result.is_ok());
                    assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("scripted input length"))
                    ));
                    assert_eq!(usage, StageUsage::default());
                    assert_eq!(streams.usage(), DrawUsage::default());
                    assert!(sink.is_empty());
                }

                let output_len = output_cap.checked_add_signed(delta).unwrap();
                let mut ids = vec![0; output_len - witness.len()];
                ids.extend_from_slice(&witness);
                let mut script = ids.iter().copied();
                let mut counters = Counters::default();
                let (generated, verdict) = history::greedy(
                    &job,
                    &Decoder::default(),
                    |prefix| {
                        assert!(prefix.starts_with(&frame));
                        Ok(script.next().expect("Greedy exceeded script"))
                    },
                    &mut counters,
                )
                .unwrap();
                assert_eq!(generated, ids[..output_cap.min(output_len)]);
                assert_eq!(counters.check.output_ids, generated.len());
                assert_eq!(counters.check.turns, 1);
                if delta <= 0 {
                    assert_eq!(verdict, Verdict::Pass);
                    assert_eq!(script.next(), None);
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
                }
                replay(&job, &generated, verdict);

                let byte_len = byte_cap.checked_add_signed(delta).unwrap();
                let decoder = Decoder {
                    thinking_bytes: byte_len,
                };
                assert_eq!(
                    notation::decode_span(&job.context(), &decoder, &[94], usize::MAX)
                        .unwrap()
                        .map(|text| text.len()),
                    (delta <= 0).then_some(byte_len)
                );
                let thinking_bytes = byte_len - (witness.len() - 2);
                let decoder = Decoder { thinking_bytes };
                let aggregate: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                let verdict = if delta <= 0 {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                };
                let mut counters = Counters::default();
                assert_eq!(
                    history::replay(&job, &decoder, &aggregate, verdict, &mut counters),
                    Ok(verdict)
                );
                assert_eq!(
                    counters.check.decoded_bytes,
                    if delta <= 0 { byte_len } else { thinking_bytes }
                );
            }
        }
    }

    #[test]
    fn raw_build_and_check_reservations_at_every_band() {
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
            let position = schedule
                .bands()
                .iter()
                .find(|band| band.family().id == 23 && band.level() == level)
                .unwrap()
                .first();
            let required = WORK * factor as u128;
            for available in required - 1..=required + 1 {
                for reserved in [[available, required], [required, available]] {
                    let source =
                        RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reserved)
                            .unwrap();
                    let actual = Job::validate(&source, position, GENERATED_KIND, 0).map(|job| {
                        let reservation = job.resolved().reservations;
                        [reservation.build_work, reservation.check_work]
                    });
                    let expected = if available < required {
                        Err(Error::InvalidRules("outcome work reservation"))
                    } else {
                        Ok([required; 2])
                    };
                    assert_eq!(actual, expected, "band {level}, work {reserved:?}");
                }
            }
        }
    }

    #[test]
    fn day_step_and_phase_counter_neighbours_at_every_band() {
        let limits = WorkLimits::for_family(23);
        assert_eq!((limits.words, limits.swap_entries), (256, 256));
        let visit_cap = limits.scalar_visits.unwrap();
        let cell_cap = limits.arithmetic_cells.unwrap();
        assert_eq!((visit_cap, cell_cap), (1_048_576, 65_536));
        for level in 0..=7 {
            let job = band_job(level);
            let bound = 100 * (3 + i64::from(level));
            let date = Date {
                year: 2000,
                month: 2,
                day: 29,
            };
            for delta in [-1, 0, 1] {
                for direction in [-1, 1] {
                    let state = State {
                        level,
                        date,
                        offset: direction * (bound + delta),
                        quantity: 99_999,
                        units: [0, 3],
                    };
                    let expected = witness_fields(&state);
                    let mut usage = StageUsage::default();
                    let result = solve(&job.context(), state, &mut usage);
                    if delta <= 0 {
                        assert_eq!(result, Ok(expected));
                        let steps = u32::try_from(bound + delta).unwrap();
                        assert!(usage.scalar_visits > steps + 5);
                        assert_eq!(usage.arithmetic_cells, 30);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("calendar day step limit")));
                        assert_eq!(usage, StageUsage::default());
                    }
                }
            }

            let ids = families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = Decoder::default()
                .decode_span(&ids[1..ids.len() - 1], 128)
                .unwrap();
            let baseline = replay(&job, &ids, Verdict::Pass);
            for delta in [-1, 0, 1] {
                let cells = cell_cap.checked_add_signed(delta).unwrap();
                let visits = visit_cap.checked_add_signed(delta as i32).unwrap();
                for (overage, cell_seed, visit_seed) in [
                    ("arithmetic scratch limit", cells, 0),
                    (
                        "scalar visit limit",
                        0,
                        visits - baseline.build.stage.scalar_visits,
                    ),
                ] {
                    let mut streams = Streams::new(&job);
                    let mut sink = InputSink::new(job.resolved().reservations.input);
                    let mut usage = StageUsage {
                        arithmetic_cells: cell_seed,
                        scalar_visits: visit_seed,
                        ..StageUsage::default()
                    };
                    let initial = usage;
                    let result = build(&job, &mut streams, &mut sink, &mut usage);
                    if delta <= 0 {
                        assert!(result.is_ok());
                        assert_eq!(usage.arithmetic_cells, cell_seed.max(BUILD_CELLS));
                        assert_eq!(
                            usage.scalar_visits,
                            visit_seed + baseline.build.stage.scalar_visits
                        );
                    } else {
                        assert!(
                            matches!(result, Err(Error::InvalidRules(reason)) if reason == overage)
                        );
                        assert_eq!(usage, initial);
                        assert_eq!(streams.usage(), DrawUsage::default());
                        assert!(sink.is_empty());
                    }
                }
                for (overage, cell_seed, visit_seed) in [
                    ("arithmetic scratch limit", cells, 0),
                    (
                        "scalar visit limit",
                        0,
                        visits - baseline.check.scalar_visits,
                    ),
                ] {
                    let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                    let mut usage = StageUsage {
                        arithmetic_cells: cell_seed,
                        scalar_visits: visit_seed,
                        ..StageUsage::default()
                    };
                    let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                    if delta <= 0 {
                        assert!(matches!(result, Ok(Turn::Pass)));
                        assert_eq!(
                            usage.arithmetic_cells,
                            cell_seed.max(baseline.check.arithmetic_cells)
                        );
                        assert_eq!(
                            usage.scalar_visits,
                            visit_seed + baseline.check.scalar_visits
                        );
                    } else {
                        assert!(
                            matches!(result, Err(Error::InvalidRules(reason)) if reason == overage)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn canonical_fields_and_trailing_separator_use_fixed_parser_scratch() {
        let job = band_job(7);
        let ids = families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
        let answer = Decoder::default()
            .decode_span(&ids[1..ids.len() - 1], 128)
            .unwrap();
        let (first, rest) = answer.split_once(',').unwrap();
        for bad in [
            format!("{answer},"),
            format!("{answer},1"),
            format!("+{answer}"),
            format!("0{answer}"),
            format!(" {answer}"),
            format!("{answer} "),
            format!("-0,{rest}"),
            format!("9223372036854775808,{rest}"),
            format!("-9223372036854775809,{rest}"),
            format!("{first},,{rest}"),
            answer.rsplit_once(',').unwrap().0.to_string(),
        ] {
            let failed = replay(&job, &spell(&bad, END_OF_TEXT), Verdict::Fail);
            assert_eq!(failed.check.arithmetic_cells, 13);
            assert_eq!(failed.check.scalar_visits, 5);
        }
        let trailing = format!("{answer},");
        for (mut usage, reason) in [
            (
                StageUsage {
                    arithmetic_cells: 65_537,
                    ..StageUsage::default()
                },
                "arithmetic scratch limit",
            ),
            (
                StageUsage {
                    scalar_visits: 1_048_572,
                    ..StageUsage::default()
                },
                "scalar visit limit",
            ),
        ] {
            let before = usage;
            let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
            assert!(matches!(
                attempt.check_turn(TurnInput::Answer(&trailing), &mut usage),
                Err(Error::InvalidRules(field)) if field == reason
            ));
            assert_eq!(usage, before);
        }
        let template = band_job(0);
        let job = scripted(&template, [1900, 2, 28, 1, 15, 0, 1], 28, 512);
        for answer in ["1900,3,1,6,4", "1900,3,1,-3,-2", "1900,3,1,3,0"] {
            replay(&job, &spell(answer, END_OF_TEXT), Verdict::Fail);
        }
    }

    #[test]
    fn ordinary_history_checks_framing_and_claims() {
        let job = band_job(0);
        let ids = families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
        let answer = &ids[1..ids.len() - 1];
        for bad in [
            vec![END_OF_TEXT],
            [answer, &[END_OF_TEXT]].concat(),
            [&[THINK_CLOSE, THINK_CLOSE], answer, &[END_OF_TEXT]].concat(),
            [&[THINK_CLOSE], answer, &[OBSERVATION]].concat(),
            vec![95, THINK_CLOSE, END_OF_TEXT],
            [&[95, THINK_CLOSE], answer, &[END_OF_TEXT]].concat(),
            vec![THINK_CLOSE, 95, END_OF_TEXT],
        ] {
            replay(&job, &bad, Verdict::Fail);
        }
        for (history, verdict, error) in [
            (
                ids[..ids.len() - 1].to_vec(),
                Verdict::Pass,
                "truncated generated history",
            ),
            (
                [ids.as_slice(), &[0]].concat(),
                Verdict::Pass,
                "extended generated history",
            ),
            (ids, Verdict::Fail, "generated verdict"),
        ] {
            assert_eq!(
                history::replay(
                    &job,
                    &Decoder::default(),
                    &history,
                    verdict,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment(error))
            );
        }
    }

    #[test]
    fn build_starts_fresh_and_attempts_keep_their_originating_job() {
        let template = band_job(0);
        let a = scripted(&template, [1900, 2, 28, 1, 15, 0, 1], 28, 512);
        let b = scripted(&template, [2000, 2, 28, 1, 15, 0, 1], 29, 512);
        let answer = "1900,3,1,3,2";
        let (_, first) = families::build(&a, &mut BuildUsage::default()).unwrap();
        let (_, second) = families::build(&b, &mut BuildUsage::default()).unwrap();
        assert!(matches!(
            first.check_turn(TurnInput::Answer(answer), &mut StageUsage::default()),
            Ok(Turn::Pass)
        ));
        assert!(matches!(
            second.check_turn(TurnInput::Answer(answer), &mut StageUsage::default()),
            Ok(Turn::Fail)
        ));

        let mut streams = Streams::new(&template);
        streams.pick(255, 1).unwrap();
        let mut sink = InputSink::new(InputLimit::AtMost(512));
        let mut usage = StageUsage::default();
        assert!(matches!(
            build(&template, &mut streams, &mut sink, &mut usage),
            Err(Error::InvalidRules("calendar build must start fresh"))
        ));
        assert!(sink.is_empty());
        assert_eq!(usage, StageUsage::default());
        let mut streams = Streams::new(&template);
        sink.extend::<()>(&[0]).unwrap();
        assert!(matches!(
            build(&template, &mut streams, &mut sink, &mut usage),
            Err(Error::InvalidRules("calendar build must start fresh"))
        ));
        assert_eq!(usage, StageUsage::default());
        assert_eq!(streams.usage(), DrawUsage::default());

        let state = build(
            &a,
            &mut Streams::new(&a),
            &mut InputSink::new(InputLimit::AtMost(512)),
            &mut StageUsage::default(),
        )
        .unwrap();
        let other_level = band_job(1);
        assert!(matches!(
            check_turn(
                &other_level.context(),
                state,
                TurnInput::Answer(answer),
                &mut usage
            ),
            Err(Error::InvalidRules("calendar state context"))
        ));
        assert_eq!(usage, StageUsage::default());
    }

    #[test]
    fn shared_draw_cap_neighbours_at_every_band() {
        for level in 0..=7 {
            let job = band_job(level);
            let mut streams = Streams::new(&job);
            for _ in 0..255 {
                assert_eq!(streams.pick(0, 1), Ok(0));
            }
            assert_eq!(streams.usage().words, 255);
            assert_eq!(streams.pick(0, 1), Ok(0));
            assert_eq!(streams.usage().words, 256);
            assert_eq!(
                streams.pick(0, 1),
                Err(Error::InvalidRules("generated word limit"))
            );

            for entries in 255u32..=257 {
                // Disjoint partners add two entries. Share the first
                // partner between the first two swaps for an odd total.
                let count = entries.div_ceil(2);
                let shared = entries % 2;
                let picks: Vec<_> = (0..count)
                    .map(|index| {
                        let partner = count + index.saturating_sub(shared);
                        (0, index, 512 - u64::from(index), partner - index)
                    })
                    .collect();
                let mut streams = Streams::prescribed(&job, &picks).unwrap();
                let result = streams.distinct(0, 512, &mut vec![0; count as usize]);
                if entries <= 256 {
                    assert_eq!(result, Ok(()));
                    assert_eq!(streams.usage().swap_entries, entries as usize);
                } else {
                    assert_eq!(
                        result,
                        Err(Error::InvalidRules("generated swap entry limit"))
                    );
                    assert_eq!(streams.usage().swap_entries, 255);
                }
            }
        }
    }
}
