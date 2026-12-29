//! Abstract inheritance counts and fixed symbol translation.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const MAX_LOCI: usize = 10;
const MAX_INHERITANCE_FIELDS: usize = 3 * MAX_LOCI + 2;
const SYMBOLS: &[u8; 64] = b"FFLLSSSSYY**CC*W\
                            LLLLPPPPHHQQRRRR\
                            IIIMTTTTNNKKSSRR\
                            VVVVAAAADDEEGGGG";

pub(super) struct State(Problem);

enum Problem {
    Inheritance(Vec<[u32; 2]>),
    Translation(Vec<[u32; 3]>),
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let p = 3 + usize::from(context.level());
    if p > MAX_LOCI {
        return Err(Error::InvalidRules("symbol level"));
    }
    match context.family() {
        16 => draw_rows(job, streams, input, usage, p, 3)
            .map(|pairs| State(Problem::Inheritance(pairs))),
        17 => draw_rows(job, streams, input, usage, 2 * p, 4)
            .map(|triples| State(Problem::Translation(triples))),
        _ => Err(context.refusal()),
    }
}

fn draw_rows<R: JobSource, const WIDTH: usize>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
    count: usize,
    population: u64,
) -> Result<Vec<[u32; WIDTH]>, R> {
    let context = job.context();
    // Five frame IDs, three opcode digits and two IDs per single-digit field.
    let fields = count * WIDTH;
    if !input.is_empty() {
        return Err(Error::InvalidRules("generated prompt"));
    }
    if 8 + 2 * fields > context.reservations().input.ids() {
        return Err(Error::InvalidRules("scripted input length"));
    }
    math::record_work(&context, usage, 0, fields as u32)?;
    let mut rows = vec![[0; WIDTH]; count];
    for field in rows.iter_mut().flatten() {
        *field = streams.u(0, population)?;
    }
    notation::prompt(job, rows.iter().flatten().copied().map(i64::from), input)?;
    Ok(rows)
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    // The dispatcher carries state and its originating context in one Attempt.
    let p = 3 + usize::from(job.level());
    match (&state.0, job.family()) {
        (Problem::Inheritance(pairs), 16) if pairs.len() == p => {}
        (Problem::Translation(triples), 17) if triples.len() == 2 * p => {}
        _ => return Err(Error::InvalidRules("symbol state context")),
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    let correct = match state.0 {
        Problem::Inheritance(pairs) => check_inheritance(job, &pairs, answer, usage)?,
        Problem::Translation(triples) => {
            check_translation(job, &triples, answer.as_bytes(), usage)?
        }
    };
    Ok(if correct { Turn::Pass } else { Turn::Fail })
}

fn check_inheritance<R: JobSource>(
    job: &JobContext<'_, R>,
    pairs: &[[u32; 2]],
    answer: &str,
    usage: &mut StageUsage,
) -> Result<bool, R> {
    let count_fields = 3 * pairs.len();
    // Reserve the parsed fields, both accumulators and the local count
    // calculation, including its operands and temporaries.
    math::record_work(job, usage, MAX_INHERITANCE_FIELDS + 12, pairs.len() as u32)?;
    let mut submitted = [0; MAX_INHERITANCE_FIELDS];
    if !notation::integer_list(job, answer, &mut submitted[..count_fields + 2])? {
        return Ok(false);
    }
    let (counts, rational) = submitted[..count_fields + 2].split_at(count_fields);
    let (counts, _) = counts.as_chunks::<3>();

    let mut product = 1u128;
    let mut denominator = 1u128;
    let mut correct = true;
    for (&[a, b], &submitted) in pairs.iter().zip(counts) {
        // Draws bound both operands by two and each count by four.
        let (a, b) = (u128::from(a), u128::from(b));
        let zero = (2 - a) * (2 - b);
        let one = a * (2 - b) + (2 - a) * b;
        let two = a * b;
        correct &= submitted == [zero as i64, one as i64, two as i64];
        product = product
            .checked_mul(one)
            .ok_or(Error::InvalidRules("inheritance product"))?;
        denominator = denominator
            .checked_mul(4)
            .ok_or(Error::InvalidRules("inheritance denominator"))?;
    }
    let (numerator, denominator) = math::reduce(
        job,
        Signed::new(false, product),
        denominator,
        MAX_INHERITANCE_FIELDS,
        usage,
    )?;
    let numerator =
        i64::try_from(numerator).map_err(|_| Error::InvalidRules("inheritance numerator"))?;
    let denominator = i64::try_from(Signed::new(false, denominator))
        .map_err(|_| Error::InvalidRules("inheritance denominator"))?;
    correct &= rational == [numerator, denominator];
    Ok(correct)
}

fn check_translation<R: JobSource>(
    job: &JobContext<'_, R>,
    triples: &[[u32; 3]],
    answer: &[u8],
    usage: &mut StageUsage,
) -> Result<bool, R> {
    if answer.len() != triples.len() || answer.len() > job.reservations().decoded_bytes {
        return Ok(false);
    }
    math::record_work(job, usage, 4, triples.len() as u32)?;
    let mut correct = true;
    for (&[a, b, c], &symbol) in triples.iter().zip(answer) {
        let index = (16 * a + 4 * b + c) as usize;
        let expected = *SYMBOLS
            .get(index)
            .ok_or(Error::InvalidRules("translation index"))?;
        correct &= symbol == expected;
    }
    Ok(correct)
}

#[cfg(test)]
fn witness_text<R: JobSource>(
    job: &JobContext<'_, R>,
    state: &State,
    usage: &mut StageUsage,
) -> Result<String, R> {
    match &state.0 {
        Problem::Inheritance(pairs) => {
            use std::fmt::Write as _;

            math::record_work(job, usage, 12, 5 * pairs.len() as u32)?;
            let mut answer = String::new();
            let mut product = 1u128;
            for &[a, b] in pairs {
                let mut counts = [0u128; 3];
                for first in 0..2 {
                    for second in 0..2 {
                        let marks = usize::from(first < a) + usize::from(second < b);
                        counts[marks] += 1;
                    }
                }
                let [zero, one, two] = counts;
                write!(answer, "{zero},{one},{two},").unwrap();
                product *= one;
            }
            // The unreduced denominator is a power of two.
            let denominator = 1u128 << (2 * pairs.len());
            let shift = product.trailing_zeros().min(denominator.trailing_zeros());
            write!(answer, "{},{}", product >> shift, denominator >> shift).unwrap();
            Ok(answer)
        }
        Problem::Translation(triples) => {
            math::record_work(job, usage, 4, triples.len() as u32)?;
            let (rows, _) = SYMBOLS.as_chunks::<16>();
            Ok(triples
                .iter()
                .map(|&[a, b, c]| {
                    let (groups, _) = rows[a as usize].as_chunks::<4>();
                    char::from(groups[b as usize][c as usize])
                })
                .collect())
        }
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
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();
    let answer = witness_text(&job.context(), &state, &mut usage.stage)?;
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_rules::{
        ParameterTable,
        outcome::{GenerationKey, OutcomeDraw, Plan},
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

    fn band_job(source: &RuleJobs, family: u64, level: u8) -> Job<RuleJobs> {
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(source, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn recipe(family: u64, p: usize) -> (usize, u64) {
        match family {
            16 => (2 * p, 3),
            17 => (6 * p, 4),
            _ => unreachable!(),
        }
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
                    96 => Ok(0xa9),
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    struct Fixture {
        position: u64,
        job: ResolvedJob<GenerationKey>,
        picks: Option<Vec<u32>>,
        input_cap: Option<usize>,
        level: Option<u8>,
    }

    impl JobSource for Fixture {
        type Key = (GenerationKey, Option<Vec<u32>>);
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.position);
            let job = &self.job;
            let mut reservations = job.reservations;
            if let Some(cap) = self.input_cap {
                reservations.input = InputLimit::AtMost(cap);
            }
            Ok(ResolvedJob {
                key: (job.key, self.picks.clone()),
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: self.level.unwrap_or(job.level),
                factor: job.factor,
                ordinal: job.ordinal,
                reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("symbol families only use picks");
        }

        fn pick(
            (key, picks): &Self::Key,
            stream: u8,
            index: u32,
            population: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            if let Some(picks) = picks {
                let (count, range) = recipe(key.family, 3 + usize::from(key.level));
                assert_eq!(picks.len(), count);
                assert_eq!((stream, population), (0, range));
                Ok(picks[index as usize])
            } else {
                RuleJobs::pick(key, stream, index, population)
            }
        }
    }

    fn scripted_job(family: u64, level: u8, picks: &[u32]) -> Job<Fixture> {
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let job = band_job(&source, family, level);
        Job::validate(
            &Fixture {
                position: job.position(),
                job: source.resolve(job.position()).unwrap(),
                picks: Some(picks.to_vec()),
                input_cap: None,
                level: None,
            },
            job.position(),
            GENERATED_KIND,
            0,
        )
        .unwrap()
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
        for (input, pass, fail) in examples {
            let fields: Vec<_> = input
                .split(',')
                .skip(1)
                .map(|value| value.parse().unwrap())
                .collect();
            let job = scripted_job(family, 0, &fields);
            let mut build_usage = BuildUsage::default();
            let (ids, _) = families::build(&job, &mut build_usage).unwrap();
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(input.bytes().map(|b| u32::from(b - b'!')))
                .chain([154828, 154841])
                .collect();
            assert_eq!(ids, expected);
            assert_eq!(build_usage.draws.words as usize, fields.len());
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
        super::super::integration_tests::assert_protocol_work_limits(&[16, 17]);
    }

    #[test]
    fn inheritance_worked_examples() {
        worked_examples(
            16,
            [
                (
                    "196,1,1,1,1,1,1",
                    "1,2,1,1,2,1,1,2,1,1,8",
                    "1,2,1,1,2,1,1,2,1,1,4",
                ),
                (
                    "196,0,2,2,0,1,2",
                    "0,4,0,0,4,0,0,2,2,1,2",
                    "0,4,0,0,4,0,2,2,0,1,2",
                ),
                (
                    "196,0,0,2,2,0,1",
                    "4,0,0,0,0,4,2,2,0,0,1",
                    "4,0,0,0,0,4,0,2,2,0,1",
                ),
            ],
        );
    }

    #[test]
    fn translation_worked_examples() {
        worked_examples(
            17,
            [
                ("204,0,0,0,0,2,2,0,3,3,1,2,3,2,0,3,3,3,3", "F*WQMG", "F*"),
                ("204,0,1,0,1,0,1,2,1,1,3,0,0,2,2,2,0,3,2", "SLTVK*", "SLTVK"),
                (
                    "204,0,2,3,0,2,2,0,3,2,1,2,0,2,3,1,3,2,2",
                    "***HSE",
                    "***HSQ",
                ),
            ],
        );
    }

    #[test]
    fn inheritance_checks_every_field_at_maximum_loci() {
        let fields = [1, 1].repeat(MAX_LOCI);
        let job = scripted_job(16, 7, &fields);
        let answer = format!("{}1,1024", "1,2,1,".repeat(MAX_LOCI));
        let passed = replay(&job, &spell(&answer, END_OF_TEXT), Verdict::Pass);
        assert_eq!(passed.check.scalar_visits, 12);
        let fields: Vec<_> = answer.split(',').map(str::to_owned).collect();
        for index in 0..fields.len() {
            let mut changed = fields.clone();
            changed[index] = (fields[index].parse::<i64>().unwrap() + 1).to_string();
            let failed = replay(&job, &spell(&changed.join(","), USER), Verdict::Fail);
            assert_eq!(failed.check.scalar_visits, passed.check.scalar_visits);
        }
        for tail in [
            "2,2048",
            "1,-1024",
            "1,0",
            "-0,1",
            "+1,1024",
            "01,1024",
            "1,1024,",
            "1",
            "9223372036854775808,1024",
        ] {
            let changed = format!("{}{tail}", "1,2,1,".repeat(MAX_LOCI));
            replay(&job, &spell(&changed, USER), Verdict::Fail);
        }
        eprintln!("inheritance extreme success {passed:?}");
    }

    #[test]
    fn inheritance_covers_all_pairs_and_checks_last_locus_after_zero() {
        let fields = [0, 0, 0, 1, 0, 2, 1, 0, 1, 1, 1, 2, 2, 0, 2, 1, 2, 2, 2, 1];
        let job = scripted_job(16, 7, &fields);
        let prefix = "4,0,0,2,2,0,0,4,0,2,2,0,1,2,1,0,2,2,0,4,0,0,2,2,0,0,4";
        let passed = replay(
            &job,
            &spell(&format!("{prefix},0,2,2,0,1"), USER),
            Verdict::Pass,
        );
        let failed = replay(
            &job,
            &spell(&format!("{prefix},2,2,0,0,1"), USER),
            Verdict::Fail,
        );
        assert_eq!(failed.check.scalar_visits, passed.check.scalar_visits);

        let job = scripted_job(16, 7, &[2, 0].repeat(MAX_LOCI));
        let certain = format!("{}1,1", "0,4,0,".repeat(MAX_LOCI));
        replay(&job, &spell(&certain, END_OF_TEXT), Verdict::Pass);
    }

    #[test]
    fn translation_checks_every_symbol_at_maximum_length() {
        let pattern = [0, 0, 0, 0, 2, 2, 0, 2, 3, 3, 3, 3, 0, 2, 2];
        let job = scripted_job(17, 7, &pattern.repeat(4));
        let answer = "F**G*".repeat(4);
        let passed = replay(&job, &spell(&answer, END_OF_TEXT), Verdict::Pass);
        for index in 0..answer.len() {
            let mut changed = answer.clone();
            changed.replace_range(index..=index, "W");
            let failed = replay(&job, &spell(&changed, USER), Verdict::Fail);
            assert_eq!(failed.check.scalar_visits, passed.check.scalar_visits);
        }
        for changed in [
            answer[..answer.len() - 1].to_owned(),
            format!("{answer}*"),
            answer.replace('*', ""),
            answer.to_ascii_lowercase(),
            format!("\"{answer}\""),
            format!("{},{}", &answer[..9], &answer[10..]),
            format!(" {}", &answer[1..]),
        ] {
            replay(&job, &spell(&changed, USER), Verdict::Fail);
        }
        eprintln!("translation extreme success {passed:?}");
    }

    #[test]
    fn translation_covers_all_table_offsets_in_axis_order() {
        let rows = [
            "FFLLSSSSYY**CC*W",
            "LLLLPPPPHHQQRRRR",
            "IIIMTTTTNNKKSSRR",
            "VVVVAAAADDEEGGGG",
        ];
        for (a, row) in rows.into_iter().enumerate() {
            // Eight loci give exactly sixteen triples for one full table row.
            let fields: Vec<_> = (0..4)
                .flat_map(|b| (0..4).flat_map(move |c| [a as u32, b, c]))
                .collect();
            let job = scripted_job(17, 5, &fields);
            replay(&job, &spell(row, END_OF_TEXT), Verdict::Pass);
        }
    }

    #[test]
    fn every_band_matches_draw_recipe_and_constructive_bounds() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            let p = 3 + usize::from(level);
            for family in [16, 17] {
                let job = band_job(&source, family, level);
                let limits = job.resolved().reservations;
                let (fields, population) = recipe(family, p);
                let trace = RefCell::new(Vec::new());
                let (frame, draws) = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| trace.borrow_mut().push(draw));
                    let mut input = InputSink::new(limits.input);
                    build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                    (input.into_ids::<()>().unwrap(), streams.usage())
                };
                let expected: Vec<_> = (0..fields as u32)
                    .map(|index| Draw {
                        stream: 0,
                        index,
                        range: Some(population),
                    })
                    .collect();
                assert_eq!(trace.into_inner(), expected);
                assert_eq!(draws.words as usize, fields);
                assert_eq!(draws.swap_entries, 0);
                assert_eq!(frame.len(), 8 + 2 * fields);

                let mut construction = BuildUsage::default();
                let witness = families::witness(&job, fixture_space(), &mut construction).unwrap();
                let measured = replay(&job, &witness, Verdict::Pass);
                assert_eq!(measured.build.draws, draws);
                assert_eq!(construction.draws, draws);
                assert_eq!(measured.build.stage.input_ids, frame.len());
                assert_eq!(construction.stage.input_ids, frame.len());
                assert_eq!(measured.build.stage.scalar_visits as usize, fields);
                assert_eq!(measured.build.stage.arithmetic_cells, 0);
                assert_eq!(measured.check.turns, 1);
                assert_eq!(measured.check.output_ids, witness.len());
                assert_eq!(measured.check.decoded_bytes, witness.len() - 2);

                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);
                let common_output = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                assert!(frame.len() <= (128 + 4 * p * p).min(limits.input.ids()));
                assert!(
                    witness.len() <= 96.max(6 * p + 18).min(common_output).min(limits.output_ids)
                );
                assert!(measured.check.decoded_bytes <= limits.decoded_bytes);
                if family == 16 {
                    assert!(witness.len() <= 6 * p + 8);
                    assert!(measured.check.scalar_visits as usize <= p + 2);
                    assert_eq!(measured.check.arithmetic_cells, 44);
                    assert_eq!(construction.stage.scalar_visits as usize, fields + 5 * p);
                    assert_eq!(construction.stage.arithmetic_cells, 12);
                } else {
                    assert_eq!(witness.len(), 2 * p + 2);
                    assert_eq!(measured.check.scalar_visits as usize, 2 * p);
                    assert_eq!(measured.check.arithmetic_cells, 4);
                    assert_eq!(construction.stage.scalar_visits as usize, fields + 2 * p);
                    assert_eq!(construction.stage.arithmetic_cells, 4);
                }
                eprintln!("family {family} level {level} {measured:?} witness {construction:?}");
            }
        }
    }

    #[test]
    fn replay_checks_exact_framing_and_complete_utf8_spans() {
        let source = shadow_jobs(&shadow_registry(), 2, 0);
        for family in [16, 17] {
            let job = band_job(&source, family, 0);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();

            let thinking: Vec<_> = [95, 96]
                .into_iter()
                .chain(witness.iter().copied())
                .collect();
            let counters = replay(&job, &thinking, Verdict::Pass);
            assert_eq!(counters.check.decoded_bytes, witness.len());

            let mut answer = witness.clone();
            answer.splice(1..3, [95, 96]);
            replay(&job, &answer, Verdict::Fail);

            for id in [95, 97, THINK_CLOSE] {
                let invalid: Vec<_> = [id].into_iter().chain(witness.iter().copied()).collect();
                replay(&job, &invalid, Verdict::Fail);
            }
            replay(&job, &witness[1..], Verdict::Fail);
            replay(&job, &[END_OF_TEXT], Verdict::Fail);
            let mut wrong_stop = witness.clone();
            *wrong_stop.last_mut().unwrap() = OBSERVATION;
            replay(&job, &wrong_stop, Verdict::Fail);

            assert_eq!(
                history::replay(
                    &job,
                    &Decoder::default(),
                    &witness[..witness.len() - 1],
                    Verdict::Pass,
                    &mut Counters::default(),
                ),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
        }
    }

    #[test]
    fn history_enforces_input_output_and_decoded_byte_bounds_at_every_band() {
        for level in 0..=7 {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            for family in [16, 17] {
                let job = band_job(&source, family, level);
                let limits = job.resolved().reservations;
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();

                for delta in [-1, 0, 1] {
                    let len = limits.input.ids().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(limits.input);
                    let result = sink.extend::<()>(&vec![0; len]);
                    if delta <= 0 {
                        assert_eq!(result, Ok(()));
                        assert_eq!(sink.into_ids::<()>().unwrap().len(), len);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scripted input length")));
                        assert!(sink.is_empty());
                    }

                    let cap = frame.len().checked_add_signed(delta).unwrap();
                    let fixture = Fixture {
                        position: job.position(),
                        job: source.resolve(job.position()).unwrap(),
                        picks: None,
                        input_cap: Some(cap),
                        level: None,
                    };
                    let overridden =
                        Job::validate(&fixture, job.position(), GENERATED_KIND, 0).unwrap();
                    let mut usage = BuildUsage::default();
                    let built = families::build(&overridden, &mut usage).map(|(ids, _)| ids);
                    if delta < 0 {
                        assert_eq!(built, Err(Error::InvalidRules("scripted input length")));
                        assert_eq!(usage, BuildUsage::default());
                    } else {
                        assert_eq!(built, Ok(frame.clone()));
                    }

                    let len = limits.output_ids.checked_add_signed(delta).unwrap();
                    let mut script = vec![0; len - witness.len()];
                    script.extend_from_slice(&witness);
                    let mut ids = script.iter().copied();
                    let expected_len = len.min(limits.output_ids);
                    let verdict = if delta <= 0 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::greedy(
                            &job,
                            &Decoder::default(),
                            |_| Ok(ids.next().unwrap()),
                            &mut counters,
                        ),
                        Ok((script[..expected_len].to_vec(), verdict))
                    );
                    assert_eq!(counters.check.output_ids, expected_len);
                    assert_eq!(ids.next(), (delta > 0).then_some(END_OF_TEXT));
                    if delta > 0 {
                        assert_eq!(
                            history::replay(
                                &job,
                                &Decoder::default(),
                                &script,
                                verdict,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }

                    let len = limits.decoded_bytes.checked_add_signed(delta).unwrap();
                    let decoder = Decoder {
                        thinking_bytes: len - (witness.len() - 2),
                    };
                    let script: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &script, verdict, &mut counters),
                        Ok(verdict)
                    );
                    assert_eq!(counters.check.output_ids, script.len());
                    let decoded = if delta <= 0 {
                        len
                    } else {
                        decoder.thinking_bytes
                    };
                    assert_eq!(counters.check.decoded_bytes, decoded);
                }
            }
        }
    }

    #[test]
    fn full_build_and_check_work_is_required_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        let unit = 134_217_728;
        assert_eq!(parameters.value(5, "OutcomeBuild"), Some(unit));
        assert_eq!(parameters.value(5, "OutcomeCheck"), Some(unit));

        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let required = unit * factor as u128;
            for available in required - 1..=required + 1 {
                for reserved in [[available, required], [required, available]] {
                    let source =
                        RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reserved)
                            .unwrap();
                    for family in [16, 17] {
                        let band = source
                            .schedule()
                            .bands()
                            .iter()
                            .find(|band| band.family().id == family && band.level() == level)
                            .unwrap();
                        let result =
                            Job::validate(&source, band.first(), GENERATED_KIND, 0).map(|job| {
                                let reservations = job.resolved().reservations;
                                [reservations.build_work, reservations.check_work]
                            });
                        let expected = if available < required {
                            Err(Error::InvalidRules("outcome work reservation"))
                        } else {
                            Ok([required; 2])
                        };
                        assert_eq!(
                            result, expected,
                            "family {family} level {level} work {reserved:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn word_swap_cell_and_visit_limits_at_every_band() {
        for level in 0..=7 {
            let source = shadow_jobs(&shadow_registry(), 2, level);
            for family in [16, 17] {
                let job = band_job(&source, family, level);
                let limits = WorkLimits::for_family(family);
                let input_limit = job.resolved().reservations.input;
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let measured = replay(&job, &witness, Verdict::Pass);
                let answer = Decoder::default()
                    .decode_span(&witness[1..witness.len() - 1], witness.len())
                    .unwrap();

                for total in limits.words - 1..=limits.words + 1 {
                    let mut streams = Streams::new(&job);
                    for _ in 0..total - measured.build.draws.words {
                        assert_eq!(streams.pick(2, 1), Ok(0));
                    }
                    let mut input = InputSink::new(input_limit);
                    let result = build(&job, &mut streams, &mut input, &mut StageUsage::default());
                    if total <= limits.words {
                        assert!(result.is_ok());
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("generated word limit"))
                        ));
                        assert!(input.is_empty());
                    }
                    assert_eq!(streams.usage().words, total.min(limits.words));
                }

                // Only the stream helper can allocate swap entries. Force
                // its adjacent limits with distinct draws outside the recipe.
                let cap = limits.swap_entries;
                for entries in cap - 1..=cap + 1 {
                    let count = entries.div_ceil(2);
                    let shared = usize::from(entries % 2 == 1);
                    let population = 512;
                    let picks: Vec<_> = (0..count)
                        .map(|i| {
                            let partner = count + i.saturating_sub(shared);
                            (0, i as u32, population - i as u64, (partner - i) as u32)
                        })
                        .collect();
                    let mut streams = Streams::prescribed(&job, &picks).unwrap();
                    let result = streams.distinct(0, population, &mut vec![0; count]);
                    if entries <= cap {
                        assert_eq!(result, Ok(()));
                        assert_eq!(streams.usage().swap_entries, entries);
                    } else {
                        assert_eq!(
                            result,
                            Err(Error::InvalidRules("generated swap entry limit"))
                        );
                    }
                }

                let run = |check: bool, seed: StageUsage| {
                    let mut build_usage = BuildUsage::default();
                    if !check {
                        build_usage.stage = seed;
                    }
                    let built = families::build(&job, &mut build_usage);
                    if !check {
                        return (built.map(|_| ()), build_usage.stage);
                    }
                    let mut usage = seed;
                    let (_, attempt) = built.unwrap();
                    let result = attempt
                        .check_turn(TurnInput::Answer(&answer), &mut usage)
                        .map(|turn| assert!(matches!(turn, Turn::Pass)));
                    (result, usage)
                };
                for (check, baseline) in [(false, measured.build.stage), (true, measured.check)] {
                    let cap = limits.scalar_visits.unwrap();
                    for total in cap - 1..=cap + 1 {
                        let seed = StageUsage {
                            scalar_visits: total - baseline.scalar_visits,
                            ..StageUsage::default()
                        };
                        let (result, stage) = run(check, seed);
                        if total <= cap {
                            assert_eq!(result, Ok(()));
                            assert_eq!(stage.scalar_visits, total);
                        } else {
                            assert_eq!(result, Err(Error::InvalidRules("scalar visit limit")));
                        }
                    }

                    let cap = limits.arithmetic_cells.unwrap();
                    for total in cap - 1..=cap + 1 {
                        let seed = StageUsage {
                            arithmetic_cells: total,
                            ..StageUsage::default()
                        };
                        let (result, stage) = run(check, seed);
                        if total <= cap {
                            assert_eq!(result, Ok(()));
                            assert_eq!(stage.arithmetic_cells, total);
                        } else {
                            assert_eq!(
                                result,
                                Err(Error::InvalidRules("arithmetic scratch limit"))
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn shape_limits_and_distinct_attempts() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        for family in [16, 17] {
            for level in [6, 7, 8] {
                let job = band_job(&source, family, 7);
                let fixture = Fixture {
                    position: job.position(),
                    job: source.resolve(job.position()).unwrap(),
                    picks: None,
                    input_cap: None,
                    level: Some(level),
                };
                let edge = Job::validate(&fixture, job.position(), GENERATED_KIND, 0).unwrap();
                let mut usage = BuildUsage::default();
                let result = families::build(&edge, &mut usage);
                if level <= 7 {
                    assert!(result.is_ok());
                    assert_eq!(
                        usage.draws.words as usize,
                        recipe(family, 3 + usize::from(level)).0
                    );
                } else {
                    assert!(matches!(result, Err(Error::InvalidRules("symbol level"))));
                    assert_eq!(usage, BuildUsage::default());
                }
            }

            let (count, _) = recipe(family, 10);
            let a = scripted_job(family, 7, &vec![0; count]);
            let b = scripted_job(family, 7, &vec![2; count]);
            let answer =
                families::witness(&a, fixture_space(), &mut BuildUsage::default()).unwrap();
            replay(&a, &answer, Verdict::Pass);
            replay(&b, &answer, Verdict::Fail);

            let answer = Decoder::default()
                .decode_span(&answer[1..answer.len() - 1], answer.len())
                .unwrap();
            let size = if family == 16 { MAX_LOCI } else { 2 * MAX_LOCI };
            for len in size - 1..=size + 1 {
                let state = State(if family == 16 {
                    Problem::Inheritance(vec![[0; 2]; len])
                } else {
                    Problem::Translation(vec![[0; 3]; len])
                });
                let mut usage = StageUsage::default();
                let result =
                    check_turn(&a.context(), state, TurnInput::Answer(&answer), &mut usage);
                if len == size {
                    assert!(matches!(result, Ok(Turn::Pass)));
                } else {
                    assert!(matches!(
                        result,
                        Err(Error::InvalidRules("symbol state context"))
                    ));
                    assert_eq!(usage, StageUsage::default());
                }
            }
        }
    }
}
