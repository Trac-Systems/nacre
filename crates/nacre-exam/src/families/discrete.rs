//! Subset counts, market clearing and ranked ballots.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const MAX_P: usize = 10;
const MAX_WEIGHTS: usize = 2 * MAX_P;
const MAX_LIMIT: usize = 4 * MAX_P * MAX_P;
const MAX_FIELDS: usize = MAX_WEIGHTS + 1;
const FRAME_OVERHEAD: usize = 8; // Five structural IDs and a three-digit opcode.

pub(super) struct State(Problem);

enum Problem {
    Subsets {
        weights: Vec<u32>,
        limit: usize,
    },
    Market {
        bids: Vec<u32>,
        asks: Vec<u32>,
        ballots: Vec<u32>,
    },
}

fn size<R: JobSource>(job: &JobContext<'_, R>) -> Result<usize, R> {
    let p = 3 + usize::from(job.level());
    if p > MAX_P {
        return Err(Error::InvalidRules("discrete level"));
    }
    Ok(p)
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let p = size(&context)?;
    let (fields, field_ids) = match context.family() {
        25 => (2 * p + 1, 6 * p + 4), // Two digits per weight, three for the limit.
        29 => (2 * p + p * p, 6 * p + 2 * p * p), // Two per price, one per rank entry.
        _ => return Err(context.refusal()),
    };
    if job.resolved().generator != 1 {
        return Err(context.refusal());
    }
    if !input.is_empty() || streams.usage() != super::DrawUsage::default() {
        return Err(Error::InvalidRules("discrete build must start fresh"));
    }
    if context.reservations().input.ids() < FRAME_OVERHEAD + field_ids {
        return Err(Error::InvalidRules("scripted input length"));
    }
    math::record_work(&context, usage, fields, fields as u32)?;

    let problem = if context.family() == 25 {
        let weights = positive_draws(streams, 2 * p, (4 * p) as u64)?;
        let limit = streams.p(0, (4 * p * p) as u64)? as usize;
        notation::prompt(
            job,
            weights.iter().copied().map(i64::from).chain([limit as i64]),
            input,
        )?;
        Problem::Subsets { weights, limit }
    } else {
        let bids = positive_draws(streams, p, 99)?;
        let asks = positive_draws(streams, p, 99)?;
        let mut ballots = vec![0; p * p];
        for ballot in ballots.chunks_exact_mut(p) {
            streams.distinct(0, p as u64, ballot)?;
        }
        notation::prompt(
            job,
            bids.iter()
                .chain(&asks)
                .chain(&ballots)
                .copied()
                .map(i64::from),
            input,
        )?;
        Problem::Market {
            bids,
            asks,
            ballots,
        }
    };
    Ok(State(problem))
}

fn positive_draws<R: JobSource>(
    streams: &mut Streams<'_, R>,
    count: usize,
    bound: u64,
) -> Result<Vec<u32>, R> {
    // All bounds here are at most 99.
    (0..count)
        .map(|_| Ok(streams.p(0, bound)? as u32))
        .collect()
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    State(problem): State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let p = size(job)?;
    let (arity, problem_cells) = match (&problem, job.family()) {
        (Problem::Subsets { weights, .. }, 25) if weights.len() == 2 * p => (2 * p + 1, 2 * p + 1),
        (
            Problem::Market {
                bids,
                asks,
                ballots,
            },
            29,
        ) if bids.len() == p && asks.len() == p && ballots.len() == p * p => (p + 2, 2 * p + p * p),
        _ => return Err(Error::InvalidRules("discrete state shape")),
    };
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };

    // The integer scanner reads into a fixed buffer. Charge the field
    // visits even when the answer is rejected during the scan.
    math::record_work(job, usage, problem_cells + MAX_FIELDS, arity as u32)?;
    let mut submitted = [0; MAX_FIELDS];
    if !notation::integer_list(job, answer, &mut submitted[..arity])? {
        return Ok(Turn::Fail);
    }

    let live_cells = problem_cells + 2 * MAX_FIELDS;
    math::record_work(job, usage, live_cells, arity as u32)?;
    let mut fields = [0; MAX_FIELDS];
    let expected = &mut fields[..arity];
    match problem {
        Problem::Subsets { weights, limit } => {
            subset_counts(job, &weights, limit, expected, live_cells, usage)?;
        }
        Problem::Market {
            mut bids,
            mut asks,
            ballots,
        } => {
            market_fields(
                job, &mut bids, &mut asks, &ballots, expected, live_cells, usage,
            )?;
        }
    }
    Ok(if submitted[..arity] == *expected {
        Turn::Pass
    } else {
        Turn::Fail
    })
}

fn subset_counts<R: JobSource>(
    job: &JobContext<'_, R>,
    weights: &[u32],
    limit: usize,
    fields: &mut [i64],
    live_cells: usize,
    usage: &mut StageUsage,
) -> Result<(), R> {
    let n = weights.len();
    if n > MAX_WEIGHTS || !(1..=MAX_LIMIT).contains(&limit) || fields.len() != n + 1 {
        return Err(Error::InvalidRules("subset count bounds"));
    }
    let width = limit + 1;
    let layer_cells = (n + 1) * width;
    // Visit each cell once per item and once more to sum by cardinality.
    math::record_work(
        job,
        usage,
        live_cells + 2 * layer_cells + 1,
        ((n + 1) * layer_cells) as u32,
    )?;
    let mut previous = vec![0u128; layer_cells];
    let mut next = vec![0; layer_cells];
    previous[0] = 1;
    for &weight in weights {
        let weight = weight as usize;
        for (items, row) in next.chunks_exact_mut(width).enumerate() {
            for (total, cell) in row.iter_mut().enumerate() {
                let excluded = previous[items * width + total];
                let included = if items > 0 && total >= weight {
                    previous[(items - 1) * width + total - weight]
                } else {
                    0
                };
                *cell = add_count::<R>(excluded, included)?;
            }
        }
        std::mem::swap(&mut previous, &mut next);
    }

    for (field, row) in fields.iter_mut().zip(previous.chunks_exact(width)) {
        let count = row
            .iter()
            .try_fold(0, |sum, &count| add_count::<R>(sum, count))?;
        *field = unsigned_field::<R>(count)?;
    }
    Ok(())
}

fn add_count<R: JobSource>(a: u128, b: u128) -> Result<u128, R> {
    a.checked_add(b)
        .ok_or(Error::InvalidRules("discrete count overflow"))
}

fn unsigned_field<R: JobSource>(value: u128) -> Result<i64, R> {
    i64::try_from(Signed::new(false, value))
        .map_err(|_| Error::InvalidRules("discrete answer field"))
}

fn market_fields<R: JobSource>(
    job: &JobContext<'_, R>,
    bids: &mut [u32],
    asks: &mut [u32],
    ballots: &[u32],
    fields: &mut [i64],
    live_cells: usize,
    usage: &mut StageUsage,
) -> Result<(), R> {
    let p = bids.len();
    if !(1..=MAX_P).contains(&p)
        || asks.len() != p
        || ballots.len() != p * p
        || fields.len() != p + 2
    {
        return Err(Error::InvalidRules("market count bounds"));
    }
    let sort_visits = p * (p - 1); // Two sorts, at most i comparisons at index i.
    math::record_work(
        job,
        usage,
        live_cells + 2,
        (sort_visits + p + 1 + p * p) as u32,
    )?;
    insertion_sort(bids, |a, b| a > b);
    insertion_sort(asks, |a, b| a < b);

    let mut surplus = Signed::new(false, 0);
    // The empty prefix has trade count and surplus zero.
    let [trades, best, totals @ ..] = fields else {
        unreachable!("market answer has a count, surplus and candidate totals");
    };
    for (i, (&bid, &ask)) in bids.iter().zip(asks.iter()).enumerate() {
        let marginal = Signed::new(bid < ask, u128::from(bid.abs_diff(ask)));
        surplus = math::add(job, surplus, marginal)?;
        if !surplus.is_negative() {
            let value = unsigned_field::<R>(surplus.magnitude())?;
            if value >= *best {
                *trades = (i + 1) as i64;
                *best = value;
            }
        }
    }

    for ballot in ballots.chunks_exact(p) {
        for (rank, &candidate) in ballot.iter().enumerate() {
            let total = totals
                .get_mut(candidate as usize)
                .ok_or(Error::InvalidRules("ballot candidate"))?;
            *total = unsigned_field::<R>(add_count::<R>(*total as u128, (p - 1 - rank) as u128)?)?;
        }
    }
    Ok(())
}

fn insertion_sort(values: &mut [u32], before: impl Fn(u32, u32) -> bool) {
    for i in 1..values.len() {
        let value = values[i];
        let mut j = i;
        while j > 0 && before(value, values[j - 1]) {
            values[j] = values[j - 1];
            j -= 1;
        }
        values[j] = value;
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
    let State(problem) = state?;
    usage.stage.input_ids = input.len();

    let fields = match problem {
        Problem::Subsets { weights, limit } => {
            // Count right-half subset masks by weight and size, then prefix-sum
            // each size. Each left-half mask can look up all its partners.
            fn subsets(weights: &[u32]) -> impl Iterator<Item = (usize, usize)> + '_ {
                (0usize..1 << weights.len()).map(|mask| {
                    let weight = weights
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| mask & (1 << index) != 0)
                        .map(|(_, weight)| *weight as usize)
                        .sum();
                    (mask.count_ones() as usize, weight)
                })
            }
            let p = weights.len() / 2;
            let (left, right) = weights.split_at(p);
            let mut right_counts = vec![vec![0; limit + 1]; p + 1];
            for (size, weight) in subsets(right).filter(|&(_, weight)| weight <= limit) {
                right_counts[size][weight] += 1;
            }
            for counts in &mut right_counts {
                for weight in 1..=limit {
                    counts[weight] += counts[weight - 1];
                }
            }
            let mut fields = vec![0; weights.len() + 1];
            for (size, weight) in subsets(left).filter(|&(_, weight)| weight <= limit) {
                for (other, counts) in right_counts.iter().enumerate() {
                    fields[size + other] += counts[limit - weight];
                }
            }
            fields
        }
        Problem::Market {
            mut bids,
            mut asks,
            ballots,
        } => {
            let p = bids.len();
            bids.sort_unstable_by(|a, b| b.cmp(a));
            asks.sort_unstable();
            let (surplus, trades) = (0..=p)
                .map(|k| {
                    let revenue: i64 = bids[..k].iter().copied().map(i64::from).sum();
                    let cost: i64 = asks[..k].iter().copied().map(i64::from).sum();
                    (revenue - cost, k)
                })
                .max()
                .unwrap();
            let mut fields = vec![trades as i64, surplus];
            for candidate in 0..p as u32 {
                let points = ballots
                    .chunks_exact(p)
                    .map(|ballot| {
                        p - 1 - ballot.iter().position(|&entry| entry == candidate).unwrap()
                    })
                    .sum::<usize>();
                fields.push(points as i64);
            }
            fields
        }
    };
    let answer = fields
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",");
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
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
        history::{greedy, replay},
        notation::fixture_space,
    };

    const FAMILIES: [u64; 2] = [25, 29];
    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn band_job(family: u64, level: u8) -> Job<RuleJobs> {
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn populations(family: u64, p: usize) -> Vec<u64> {
        if family == 25 {
            std::iter::repeat_n((4 * p) as u64, 2 * p)
                .chain([(4 * p * p) as u64])
                .collect()
        } else {
            std::iter::repeat_n(99, 2 * p)
                .chain((0..p).flat_map(|_| (1..=p as u64).rev()))
                .collect()
        }
    }

    struct Scripted(ResolvedJob<Vec<(u64, u32)>>, u64);

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.1);
            Ok(ResolvedJob {
                key: self.0.key.clone(),
                ..self.0
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("discrete families only use picks")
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

    fn scripted_job(family: u64, level: u8, fields: &[i64]) -> Job<Scripted> {
        let job = band_job(family, level);
        let metadata = job.resolved();
        let p = 3 + usize::from(level);
        let offsets = if family == 25 {
            fields
                .iter()
                .map(|&field| (field - 1) as u32)
                .collect::<Vec<_>>()
        } else {
            let mut offsets: Vec<_> = fields[..2 * p]
                .iter()
                .map(|&field| (field - 1) as u32)
                .collect();
            for ballot in fields[2 * p..].chunks_exact(p) {
                let mut suffix: Vec<_> = (0..p as i64).collect();
                for (i, &candidate) in ballot.iter().enumerate() {
                    let offset = suffix[i..]
                        .iter()
                        .position(|&entry| entry == candidate)
                        .unwrap();
                    offsets.push(offset as u32);
                    suffix.swap(i, i + offset);
                }
            }
            offsets
        };
        let ranges = populations(family, p);
        assert_eq!(fields.len(), ranges.len());
        let source = Scripted(
            ResolvedJob {
                key: ranges.into_iter().zip(offsets).collect(),
                seed: metadata.seed,
                family,
                generator: metadata.generator,
                level,
                factor: metadata.factor,
                ordinal: metadata.ordinal,
                reservations: metadata.reservations,
            },
            job.position(),
        );
        Job::validate(&source, job.position(), GENERATED_KIND, 0).unwrap()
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
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    fn spell(answer: &str, stop: u32) -> Vec<u32> {
        families::answer_witness::<()>(answer, fixture_space(), stop).unwrap()
    }

    fn csv(fields: &[i64]) -> String {
        fields
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }

    fn run<R: JobSource>(job: &Job<R>, ids: &[u32], verdict: Verdict) -> Counters
    where
        R::Refusal: std::fmt::Debug + PartialEq,
    {
        let mut counters = Counters::default();
        assert_eq!(
            replay(job, &Decoder::default(), ids, verdict, &mut counters),
            Ok(verdict)
        );
        counters
    }

    fn check_examples(family: u64, examples: [(&str, &str, &str); 3]) {
        for (input, pass, fail) in examples {
            let data: Vec<_> = input
                .split(',')
                .skip(1)
                .map(|field| field.parse().unwrap())
                .collect();
            let job = scripted_job(family, 0, &data);
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(input.bytes().map(|byte| u32::from(byte - b'!')))
                .chain([154828, 154841])
                .collect();
            let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            assert_eq!(frame, expected);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            assert_eq!(witness, spell(pass, END_OF_TEXT));
            for stop in [END_OF_TEXT, USER] {
                run(&job, &spell(pass, stop), Verdict::Pass);
                run(&job, &spell(fail, stop), Verdict::Fail);
            }
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[25, 29]);
    }

    #[test]
    fn subset_count_worked_examples() {
        check_examples(
            25,
            [
                ("268,1,1,1,1,1,1,3", "1,6,15,20,0,0,0", "1,1,1,1,0,0,0"),
                ("268,1,2,3,4,5,6,5", "1,5,4,0,0,0,0", "1,5,3,0,0,0,0"),
                ("268,6,6,6,6,6,6,36", "1,6,15,20,15,6,1", "1,6,15,20,15,6,0"),
            ],
        );
    }

    #[test]
    fn market_and_voting_worked_examples() {
        check_examples(
            29,
            [
                (
                    "300,5,9,7,4,6,8,0,1,2,1,2,0,2,0,1",
                    "2,6,3,3,3",
                    "3,3,3,3,3",
                ),
                (
                    "300,5,5,5,5,5,5,0,1,2,0,1,2,0,1,2",
                    "3,0,6,3,0",
                    "0,0,6,3,0",
                ),
                (
                    "300,1,3,2,5,6,4,2,1,0,2,0,1,1,0,2",
                    "0,0,2,3,4",
                    "0,0,4,3,2",
                ),
            ],
        );
    }

    fn check_extreme(family: u64, input: &[i64], fields: &[i64]) {
        let job = scripted_job(family, 7, input);
        let pass = spell(&csv(fields), END_OF_TEXT);
        let accepted = run(&job, &pass, Verdict::Pass);
        assert_eq!(
            families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap(),
            pass
        );
        for index in 0..fields.len() {
            let mut mutated = fields.to_vec();
            mutated[index] += 1;
            let failed = run(&job, &spell(&csv(&mutated), END_OF_TEXT), Verdict::Fail);
            assert_eq!(
                failed.check.scalar_visits, accepted.check.scalar_visits,
                "field {index}"
            );
            assert_eq!(
                failed.check.arithmetic_cells,
                accepted.check.arithmetic_cells
            );
        }
        let trailing = run(
            &job,
            &spell(&(csv(fields) + ","), END_OF_TEXT),
            Verdict::Fail,
        );
        assert_eq!(trailing.check.scalar_visits as usize, fields.len());
        assert_eq!(trailing.check.arithmetic_cells, input.len() + MAX_FIELDS);
        eprintln!(
            "family={family} extreme input={} output={} bytes={} swap={} build_cells={} check_cells={} build_visits={} check_visits={} trailing_cells={} trailing_visits={}",
            accepted.build.stage.input_ids,
            pass.len(),
            pass.len() - 2,
            accepted.build.draws.swap_entries,
            accepted.build.stage.arithmetic_cells,
            accepted.check.arithmetic_cells,
            accepted.build.stage.scalar_visits,
            accepted.check.scalar_visits,
            trailing.check.arithmetic_cells,
            trailing.check.scalar_visits
        );
    }

    #[test]
    fn maximum_subset_grid_checks_every_cardinality_and_rejects_trailing_separator() {
        let binomial = [
            1, 20, 190, 1140, 4845, 15504, 38760, 77520, 125970, 167960, 184756, 167960, 125970,
            77520, 38760, 15504, 4845, 1140, 190, 20, 1,
        ];
        check_extreme(25, &[[1; 20].as_slice(), &[400]].concat(), &binomial);
        let mut weights = [40; 21];
        weights[20] = 400;
        let mut allowed = binomial;
        allowed[11..].fill(0);
        check_extreme(25, &weights, &allowed);
        weights[20] = 1;
        allowed[1..].fill(0);
        check_extreme(25, &weights, &allowed);
    }

    #[test]
    fn maximum_market_checks_every_field_and_rejects_trailing_separator() {
        // Reversed prices require the maximum insertion moves. Swapping the
        // two halves of each ballot fills all ten sparse swap entries.
        let mut input: Vec<_> = (90..=99).chain((1..=10).rev()).collect();
        for _ in 0..10 {
            input.extend((5..10).chain(0..5));
        }
        check_extreme(
            29,
            &input,
            &[10, 890, 40, 30, 20, 10, 0, 90, 80, 70, 60, 50],
        );
        input[..10].fill(1);
        input[10..20].fill(99);
        check_extreme(29, &input, &[0, 0, 40, 30, 20, 10, 0, 90, 80, 70, 60, 50]);
        // A final zero-marginal trade extends the maximizing prefix.
        input[..10].fill(99);
        input[10..20].fill(1);
        input[10] = 99;
        check_extreme(
            29,
            &input,
            &[10, 882, 40, 30, 20, 10, 0, 90, 80, 70, 60, 50],
        );
        input[10] = 1;
        check_extreme(
            29,
            &input,
            &[10, 980, 40, 30, 20, 10, 0, 90, 80, 70, 60, 50],
        );

        input[10..20].fill(10);
        let (ballots, _) = input[20..].as_chunks_mut::<10>();
        for (start, ballot) in ballots.iter_mut().enumerate() {
            for (rank, candidate) in ballot.iter_mut().enumerate() {
                *candidate = ((start + rank) % 10) as i64;
            }
        }
        check_extreme(
            29,
            &input,
            &[10, 890, 45, 45, 45, 45, 45, 45, 45, 45, 45, 45],
        );
    }

    #[test]
    fn every_level_matches_the_draw_recipe_and_fits_the_witness_bounds() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = 3 + usize::from(level);
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                assert_eq!(usize::from(job.resolved().factor), factor);
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);

                let trace = RefCell::new(Vec::new());
                let mut streams = Streams::new(&job);
                streams.observe_draws(|draw| trace.borrow_mut().push(draw));
                let mut sink = InputSink::new(limits.input);
                let mut stage = StageUsage::default();
                let State(problem) = build(&job, &mut streams, &mut sink, &mut stage).unwrap();
                let expected: Vec<_> = populations(family, p)
                    .into_iter()
                    .enumerate()
                    .map(|(index, range)| Draw {
                        stream: 0,
                        index: index as u32,
                        range: Some(range),
                    })
                    .collect();
                assert_eq!(*trace.borrow(), expected, "ID {family}, e={level}");
                assert_eq!(
                    streams.usage().words as usize,
                    if family == 25 {
                        2 * p + 1
                    } else {
                        p * p + 2 * p
                    }
                );
                assert!(streams.usage().swap_entries <= if family == 25 { 0 } else { p });

                let mut witness_usage = BuildUsage::default();
                let witness = families::witness(&job, fixture_space(), &mut witness_usage).unwrap();
                let usage = run(&job, &witness, Verdict::Pass);
                assert_eq!(usage.build, witness_usage);
                assert_eq!(usage.build.draws, streams.usage());
                assert_eq!(usage.build.stage.input_ids, sink.len());
                assert_eq!(usage.check.input_ids, sink.len());
                assert_eq!(usage.check.output_ids, witness.len());
                assert_eq!(usage.check.decoded_bytes, witness.len() - 2);
                assert_eq!(usage.check.turns, 1);
                assert_eq!(usage.build.stage.scalar_visits, streams.usage().words);
                assert_eq!(usage.build.stage.arithmetic_cells, expected.len());
                let (check_cells, check_visits) = match problem {
                    Problem::Subsets { limit, .. } => {
                        let arity = 2 * p + 1;
                        let layer = arity * (limit + 1);
                        (
                            arity + 2 * MAX_FIELDS + 2 * layer + 1,
                            2 * arity + arity * layer,
                        )
                    }
                    Problem::Market { .. } => (
                        expected.len() + 2 * MAX_FIELDS + 2,
                        2 * (p + 2) + 2 * p * p + 1,
                    ),
                };
                assert_eq!(usage.check.arithmetic_cells, check_cells);
                assert_eq!(usage.check.scalar_visits as usize, check_visits);
                let common_output = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                let family_output = if family == 25 {
                    (30 * p + 12).max(8 * (2 * p + 1) + 2).max(5 * p * p + 2)
                } else {
                    44.max(20 * p + 18)
                };
                assert!(sink.len() <= (128 + 4 * p * p).min(limits.input.ids()));
                assert!(witness.len() <= common_output.min(family_output).min(limits.output_ids));
                assert!(usage.check.decoded_bytes <= limits.decoded_bytes);

                eprintln!(
                    "family={family} level={level} words={} swaps={} input={} output={} bytes={} build_cells={} check_cells={} build_visits={} check_visits={}",
                    usage.build.draws.words,
                    usage.build.draws.swap_entries,
                    sink.len(),
                    witness.len(),
                    usage.check.decoded_bytes,
                    stage.arithmetic_cells,
                    usage.check.arithmetic_cells,
                    stage.scalar_visits,
                    usage.check.scalar_visits
                );
            }
        }
    }

    #[test]
    fn history_and_input_limits_at_every_band() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let mut witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                *witness.last_mut().unwrap() = USER;

                for delta in [-1, 0, 1] {
                    let actual_limit = frame.len().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(InputLimit::AtMost(actual_limit));
                    let built = build(
                        &job,
                        &mut Streams::new(&job),
                        &mut sink,
                        &mut StageUsage::default(),
                    );
                    if delta >= 0 {
                        assert!(built.is_ok());
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    } else {
                        assert!(matches!(
                            built,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert!(sink.is_empty());
                    }

                    let input_total = limits.input.ids().checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(limits.input);
                    build(
                        &job,
                        &mut Streams::new(&job),
                        &mut sink,
                        &mut StageUsage::default(),
                    )
                    .unwrap();
                    let append = vec![0; input_total - frame.len()];
                    if delta <= 0 {
                        sink.extend::<()>(&append).unwrap();
                        let ids = sink.into_ids::<()>().unwrap();
                        assert_eq!(ids.len(), input_total);
                        assert_eq!(ids[..frame.len()], frame);
                    } else {
                        assert_eq!(
                            sink.extend::<()>(&append),
                            Err(Error::InvalidRules("scripted input length"))
                        );
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    }

                    let expected = if delta <= 0 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let output_total = limits.output_ids.checked_add_signed(delta).unwrap();
                    let mut ids = vec![0; output_total - witness.len()];
                    ids.extend_from_slice(&witness);
                    let mut script = ids.iter().copied();
                    let mut usage = Counters::default();
                    let (observed, verdict) = greedy(
                        &job,
                        &Decoder::default(),
                        |_| Ok(script.next().expect("Greedy exceeded script")),
                        &mut usage,
                    )
                    .unwrap();
                    let consumed = output_total.min(limits.output_ids);
                    assert_eq!(observed, ids[..consumed]);
                    assert_eq!(verdict, expected);
                    assert_eq!(usage.check.output_ids, consumed);
                    assert_eq!(usage.check.input_ids, frame.len());
                    assert_eq!(usage.check.turns, 1);
                    if delta <= 0 {
                        assert_eq!(script.next(), None);
                        run(&job, &ids, expected);
                    } else {
                        assert_eq!(script.next(), Some(USER));
                        assert_eq!(
                            replay(
                                &job,
                                &Decoder::default(),
                                &ids,
                                Verdict::Fail,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }

                    let byte_total = limits.decoded_bytes.checked_add_signed(delta).unwrap();
                    let decoder = Decoder {
                        thinking_bytes: byte_total - (witness.len() - 2),
                    };
                    let history: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                    let mut usage = Counters::default();
                    assert_eq!(
                        replay(&job, &decoder, &history, expected, &mut usage),
                        Ok(expected)
                    );
                    assert_eq!(usage.check.output_ids, history.len());
                    assert_eq!(
                        usage.check.decoded_bytes,
                        if delta <= 0 {
                            byte_total
                        } else {
                            decoder.thinking_bytes
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn build_and_check_counters_enforce_their_caps_at_every_band() {
        for family in FAMILIES {
            let limits = WorkLimits::for_family(family);
            let visit_cap = limits.scalar_visits.unwrap();
            let cell_cap = limits.arithmetic_cells.unwrap();
            for level in 0..=7 {
                let job = band_job(family, level);
                let input_limit = job.resolved().reservations.input;
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let baseline = run(&job, &witness, Verdict::Pass);
                let answer = Decoder::default()
                    .decode_span(&witness[1..witness.len() - 1], 502)
                    .unwrap();
                for delta in [-1, 0, 1] {
                    let words = limits.words.checked_add_signed(delta).unwrap();
                    let mut streams = Streams::new(&job);
                    for _ in 0..words - 1 {
                        streams.word(1).unwrap();
                    }
                    let draw = streams.pick(1, 1);
                    if delta <= 0 {
                        assert_eq!(draw, Ok(0));
                        assert_eq!(streams.usage().words, words);
                    } else {
                        assert_eq!(draw, Err(Error::InvalidRules("generated word limit")));
                        assert_eq!(streams.usage().words, limits.words);
                    }

                    let visits = visit_cap.checked_add_signed(delta).unwrap();
                    let cells = cell_cap.checked_add_signed(delta as isize).unwrap();
                    for test_cells in [false, true] {
                        let usage = |cost| {
                            if test_cells {
                                StageUsage {
                                    arithmetic_cells: cells,
                                    ..StageUsage::default()
                                }
                            } else {
                                StageUsage {
                                    scalar_visits: visits - cost,
                                    ..StageUsage::default()
                                }
                            }
                        };
                        let mut streams = Streams::new(&job);
                        let mut input = InputSink::new(input_limit);
                        let mut build_usage = usage(baseline.build.stage.scalar_visits);
                        let result = build(&job, &mut streams, &mut input, &mut build_usage);

                        let (_, attempt) =
                            families::build(&job, &mut BuildUsage::default()).unwrap();
                        let mut check_usage = usage(baseline.check.scalar_visits);
                        let checked =
                            attempt.check_turn(TurnInput::Answer(&answer), &mut check_usage);
                        if delta <= 0 {
                            assert!(result.is_ok());
                            assert!(matches!(checked, Ok(Turn::Pass)));
                            if test_cells {
                                assert_eq!(build_usage.arithmetic_cells, cells);
                                assert_eq!(check_usage.arithmetic_cells, cells);
                            } else {
                                assert_eq!(build_usage.scalar_visits, visits);
                                assert_eq!(check_usage.scalar_visits, visits);
                            }
                        } else {
                            let error = if test_cells {
                                "arithmetic scratch limit"
                            } else {
                                "scalar visit limit"
                            };
                            assert!(
                                matches!(result, Err(Error::InvalidRules(reason)) if reason == error)
                            );
                            assert!(
                                matches!(checked, Err(Error::InvalidRules(reason)) if reason == error)
                            );
                            assert_eq!(streams.usage().words, 0);
                            assert!(input.is_empty());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn full_raw_work_reservations_are_checked_before_expansion_at_every_band() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        let unit = 134_217_728;
        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
            let draw = OutcomeDraw {
                base: base.clone(),
                plan: plan.clone(),
            };
            let schedule = plan.schedule(&registry).unwrap();
            let required = unit * factor as u128;
            for family in FAMILIES {
                let band = schedule
                    .bands()
                    .iter()
                    .find(|band| band.family().id == family && band.level() == level)
                    .unwrap();
                for work in required - 1..=required + 1 {
                    for reserved in [[required, work], [work, required]] {
                        let source =
                            RuleJobs::new(&registry, &draw, &base, &plan, &parameters, reserved)
                                .unwrap();
                        let result = Job::validate(&source, band.first(), GENERATED_KIND, 0);
                        if work < required {
                            assert!(matches!(
                                result,
                                Err(Error::InvalidRules("outcome work reservation"))
                            ));
                        } else {
                            let job = result.unwrap();
                            let reservations = job.resolved().reservations;
                            assert_eq!(
                                [reservations.build_work, reservations.check_work],
                                [required; 2]
                            );
                            assert!(families::build(&job, &mut BuildUsage::default()).is_ok());
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn local_loop_bounds_are_inclusive() {
        let subsets = band_job(25, 7);
        let job = subsets.context();
        for n in MAX_WEIGHTS - 1..=MAX_WEIGHTS + 1 {
            for limit in MAX_LIMIT - 1..=MAX_LIMIT + 1 {
                let mut fields = vec![0; n + 1];
                let mut usage = StageUsage::default();
                let result = subset_counts(&job, &vec![1; n], limit, &mut fields, 0, &mut usage);
                if n <= MAX_WEIGHTS && limit <= MAX_LIMIT {
                    assert_eq!(result, Ok(()));
                    assert_eq!(fields.iter().sum::<i64>(), 1 << n);
                    let cells = (n + 1) * (limit + 1);
                    assert_eq!(usage.arithmetic_cells, 2 * cells + 1);
                    assert_eq!(usage.scalar_visits as usize, (n + 1) * cells);
                } else {
                    assert_eq!(result, Err(Error::InvalidRules("subset count bounds")));
                    assert_eq!(usage, StageUsage::default());
                }
            }
        }

        let market = band_job(29, 7);
        let job = market.context();
        for p in MAX_P - 1..=MAX_P + 1 {
            let mut fields = vec![0; p + 2];
            let mut usage = StageUsage::default();
            let mut bids: Vec<_> = (1..=p as u32).collect();
            let mut asks = bids.iter().copied().rev().collect::<Vec<_>>();
            let ballots: Vec<_> = (0..p as u32).cycle().take(p * p).collect();
            let result = market_fields(
                &job,
                &mut bids,
                &mut asks,
                &ballots,
                &mut fields,
                0,
                &mut usage,
            );
            if p <= MAX_P {
                assert_eq!(result, Ok(()));
                assert_eq!(&fields[..2], &[(p / 2 + p % 2) as i64, (p * p / 4) as i64]);
                assert_eq!(usage.scalar_visits as usize, 2 * p * p + 1);
                assert_eq!(usage.arithmetic_cells, 2);
            } else {
                assert_eq!(result, Err(Error::InvalidRules("market count bounds")));
                assert_eq!(usage, StageUsage::default());
            }
        }
    }

    #[test]
    fn shared_shuffle_enforces_sparse_entry_neighbours() {
        let job = band_job(29, 7);
        let limit = WorkLimits::for_family(29).swap_entries as u32;
        // A shared partner creates the odd peak, otherwise use disjoint pairs.
        for entries in limit - 1..=limit + 1 {
            let count = entries.div_ceil(2);
            let shared = entries % 2;
            let population = u64::from(2 * count);
            let picks: Vec<_> = (0..count)
                .map(|i| {
                    let partner = count + i.saturating_sub(shared);
                    (1, i, population - u64::from(i), partner - i)
                })
                .collect();
            let mut streams = Streams::prescribed(&job, &picks).unwrap();
            let mut out = vec![u32::MAX; count as usize];
            let result = streams.distinct(1, population, &mut out);
            assert_eq!(streams.usage().words, count);
            if entries <= limit {
                assert_eq!(result, Ok(()));
                assert_eq!(streams.usage().swap_entries, entries as usize);
            } else {
                assert_eq!(
                    result,
                    Err(Error::InvalidRules("generated swap entry limit"))
                );
                assert_eq!(streams.usage().swap_entries, (limit - 1) as usize);
                assert_eq!(out.last(), Some(&u32::MAX));
            }
        }
    }

    #[test]
    fn malformed_histories_and_wrong_claims_are_distinguished() {
        for family in FAMILIES {
            let job = band_job(family, 0);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let answer = Decoder::default()
                .decode_span(&witness[1..witness.len() - 1], 128)
                .unwrap();
            let (first, rest) = answer.split_once(',').unwrap();
            for bad_first in [
                format!("+{first}"),
                format!("0{first}"),
                "-0".into(),
                "9223372036854775808".into(),
                "-9223372036854775809".into(),
            ] {
                run(
                    &job,
                    &spell(&format!("{bad_first},{rest}"), END_OF_TEXT),
                    Verdict::Fail,
                );
            }
            run(
                &job,
                &spell(&format!(" {answer}"), END_OF_TEXT),
                Verdict::Fail,
            );
            let mut double_close = witness.clone();
            double_close.insert(1, THINK_CLOSE);
            let mut bad_utf8 = witness.clone();
            bad_utf8.insert(0, 95);
            let mut wrong_stop = witness.clone();
            *wrong_stop.last_mut().unwrap() = OBSERVATION;
            let mut unused = witness.clone();
            unused.insert(1, 154879);
            for bad in [
                &witness[1..],
                &double_close,
                &bad_utf8,
                &wrong_stop,
                &unused,
                &[END_OF_TEXT],
            ] {
                run(&job, bad, Verdict::Fail);
            }
            let mut extended = witness.clone();
            extended.push(USER);
            for (bad, claim, reason) in [
                (
                    &witness[..witness.len() - 1],
                    Verdict::Pass,
                    "truncated generated history",
                ),
                (
                    extended.as_slice(),
                    Verdict::Pass,
                    "extended generated history",
                ),
                (witness.as_slice(), Verdict::Fail, "generated verdict"),
            ] {
                assert_eq!(
                    replay(
                        &job,
                        &Decoder::default(),
                        bad,
                        claim,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment(reason))
                );
            }
        }
    }

    #[test]
    fn checker_rejects_a_state_from_a_different_family_or_band() {
        let job = band_job(25, 0);
        for (family, level) in [(25, 7), (29, 0)] {
            let state = build(
                &job,
                &mut Streams::new(&job),
                &mut InputSink::new(job.resolved().reservations.input),
                &mut StageUsage::default(),
            )
            .unwrap();
            let other = band_job(family, level);
            let mut usage = StageUsage::default();
            assert!(matches!(
                check_turn(&other.context(), state, TurnInput::Answer("0"), &mut usage),
                Err(Error::InvalidRules("discrete state shape"))
            ));
            assert_eq!(usage, StageUsage::default());
        }
    }

    #[test]
    fn build_requires_fresh_streams_before_drawing() {
        for family in FAMILIES {
            let job = band_job(family, 7);
            let limit = job.resolved().reservations.input;
            let mut streams = Streams::new(&job);
            let mut input = InputSink::new(limit);
            build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();

            let draws = streams.usage();
            let mut new_input = InputSink::new(limit);
            let mut usage = StageUsage::default();
            assert!(matches!(
                build(&job, &mut streams, &mut new_input, &mut usage),
                Err(Error::InvalidRules("discrete build must start fresh"))
            ));
            assert_eq!(streams.usage(), draws);
            assert!(new_input.is_empty());
            assert_eq!(usage, StageUsage::default());
        }
    }
}
