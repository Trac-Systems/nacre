//! Interest, amortization and accounting for generator 1.

use super::{
    DrawUsage, Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams,
    Turn, TurnInput, math, notation,
};

const MAX_PERIODS: usize = 10;
const MAX_ANSWER_FIELDS: usize = MAX_PERIODS + 2;

pub(super) struct State(Problem);

enum Problem {
    Loan {
        principal: u64,
        rate: u64,
        payments: Vec<u64>,
    },
    Accounts {
        count: usize,
        postings: Vec<Posting>,
    },
}

struct Posting {
    debit: usize,
    credit: usize,
    amount: u64,
}

fn period_count(level: u8) -> Option<usize> {
    let count = 3 + usize::from(level);
    (count <= MAX_PERIODS).then_some(count)
}

fn reserve_build<R: JobSource>(
    job: &JobContext<'_, R>,
    usage: &mut StageUsage,
    frame_bound: usize,
    cells: usize,
    visits: usize,
) -> Result<(), R> {
    if frame_bound > job.reservations().input.ids() {
        return Err(Error::InvalidRules("scripted input length"));
    }
    math::record_work(job, usage, cells, visits as u32)
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    if job.resolved().generator != 1 {
        return Err(context.refusal());
    }
    if !input.is_empty() || streams.usage() != DrawUsage::default() {
        return Err(Error::InvalidRules("balances build must start fresh"));
    }
    let p = period_count(context.level()).ok_or(Error::InvalidRules("balances level"))?;
    let problem = match context.family() {
        19 => {
            // Eight frame/opcode IDs, then one comma and up to seven,
            // three and six digits for each kind of field, respectively.
            reserve_build(&context, usage, 20 + 7 * p, p + 3, p + 2)?;
            let principal = streams.p(0, 1_000_000)?;
            let rate = streams.p(0, 500)?;
            let mut payments = Vec::with_capacity(p);
            for _ in 0..p {
                payments.push(streams.p(0, 100_000)?);
            }
            notation::prompt(
                job,
                [principal, rate]
                    .into_iter()
                    .chain(payments.iter().copied())
                    .map(|field| field as i64),
                input,
            )?;
            Problem::Loan {
                principal,
                rate,
                payments,
            }
        }
        20 => {
            // Each of the 2p triples uses at most ten IDs. Allow four
            // scalar temporaries while constructing one posting.
            reserve_build(&context, usage, 8 + 20 * p, 6 * p + 4, 6 * p)?;
            let mut postings = Vec::with_capacity(2 * p);
            for _ in 0..2 * p {
                let debit = streams.u(0, p as u64)? as usize;
                let offset = streams.p(0, (p - 1) as u64)? as usize;
                let credit = (debit + offset) % p;
                let amount = streams.p(0, 99_999)?;
                postings.push(Posting {
                    debit,
                    credit,
                    amount,
                });
            }
            notation::prompt(
                job,
                postings
                    .iter()
                    .flat_map(|row| [row.debit as i64, row.credit as i64, row.amount as i64]),
                input,
            )?;
            Problem::Accounts { count: p, postings }
        }
        _ => return Err(context.refusal()),
    };
    Ok(State(problem))
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    // The dispatcher owns the state together with its borrowed job context.
    match (&state.0, job.family(), period_count(job.level())) {
        (Problem::Loan { payments, .. }, 19, Some(p)) if payments.len() == p => {}
        (Problem::Accounts { count, .. }, 20, Some(p)) if *count == p => {}
        _ => return Err(Error::InvalidRules("balances state context")),
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    // Keep the generated fields live alongside the fixed parser buffer.
    // Solving adds the expected fields, accumulators and arithmetic scratch.
    let (arity, input_cells, solve_cells, solve_visits) = match &state.0 {
        Problem::Loan { payments, .. } => (4, payments.len() + 2, 20, payments.len() + 4),
        Problem::Accounts { count, postings } => (
            count + 2,
            3 * postings.len(),
            MAX_PERIODS + 8,
            postings.len() + count + 2,
        ),
    };
    math::record_work(job, usage, input_cells + MAX_ANSWER_FIELDS, arity as u32)?;
    let mut submitted = [0; MAX_ANSWER_FIELDS];
    if !notation::integer_list(job, answer, &mut submitted[..arity])? {
        return Ok(Turn::Fail);
    }

    math::record_work(
        job,
        usage,
        input_cells + 2 * MAX_ANSWER_FIELDS + solve_cells,
        (solve_visits + arity) as u32,
    )?;
    let mut expected = [0; MAX_ANSWER_FIELDS];
    match state.0 {
        Problem::Loan {
            principal,
            rate,
            payments,
        } => expected[..4].copy_from_slice(&amortize(job, principal, rate, &payments)?),
        Problem::Accounts { count, postings } => {
            accounting(job, &postings, &mut expected[..count + 2])?;
        }
    }

    Ok(if submitted[..arity] == expected[..arity] {
        Turn::Pass
    } else {
        Turn::Fail
    })
}

fn positive(value: u64) -> Signed {
    Signed::new(false, u128::from(value))
}

fn answer_field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("balances answer field"))
}

fn amortize<R: JobSource>(
    job: &JobContext<'_, R>,
    principal: u64,
    rate: u64,
    payments: &[u64],
) -> Result<[i64; 4], R> {
    let rate = positive(rate);
    let interest = |balance| math::nearest_even(job, math::multiply(job, balance, rate)?, 10_000);
    let mut unpaid = positive(principal);
    let mut amortizing = unpaid;
    let mut total_interest = positive(0);
    let mut total_applied = positive(0);
    for &payment in payments {
        unpaid = math::add(job, unpaid, interest(unpaid)?)?;
        let accrued = interest(amortizing)?;
        total_interest = math::add(job, total_interest, accrued)?;
        let due = math::add(job, amortizing, accrued)?;
        let applied = due.magnitude().min(u128::from(payment));
        amortizing = Signed::new(false, due.magnitude() - applied);
        total_applied = math::add(job, total_applied, Signed::new(false, applied))?;
    }
    Ok([
        answer_field::<R>(unpaid)?,
        answer_field::<R>(amortizing)?,
        answer_field::<R>(total_interest)?,
        answer_field::<R>(total_applied)?,
    ])
}

fn accounting<R: JobSource>(
    job: &JobContext<'_, R>,
    postings: &[Posting],
    fields: &mut [i64],
) -> Result<(), R> {
    let mut balances = [positive(0); MAX_PERIODS];
    for posting in postings {
        let amount = positive(posting.amount);
        balances[posting.debit] = math::add(job, balances[posting.debit], amount)?;
        balances[posting.credit] = math::add(
            job,
            balances[posting.credit],
            Signed::new(true, amount.magnitude()),
        )?;
    }

    let (accounts, totals) = fields.split_at_mut(fields.len() - 2);
    let mut positive_total = positive(0);
    let mut negative_total = positive(0);
    for (&balance, field) in balances.iter().zip(accounts) {
        *field = answer_field::<R>(balance)?;
        let total = if balance.is_negative() {
            &mut negative_total
        } else {
            &mut positive_total
        };
        *total = math::add(job, *total, Signed::new(false, balance.magnitude()))?;
    }
    if positive_total != negative_total {
        return Err(Error::InvalidRules("unbalanced postings"));
    }
    totals[0] = answer_field::<R>(positive_total)?;
    totals[1] = answer_field::<R>(negative_total)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: super::SpaceId,
    usage: &mut super::BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut input = InputSink::new(job.resolved().reservations.input);
    let mut streams = Streams::new(job);
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();
    let fields = witness_fields(&job.context(), &state.0, &mut usage.stage)?;
    super::answer_witness(&field_text(&fields), space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
fn witness_fields<R: JobSource>(
    job: &JobContext<'_, R>,
    problem: &Problem,
    usage: &mut StageUsage,
) -> Result<Vec<i64>, R> {
    Ok(match problem {
        Problem::Loan {
            principal,
            rate,
            payments,
        } => {
            math::record_work(job, usage, payments.len() + 14, (2 * payments.len()) as u32)?;
            // Compute each path independently. The bias implements even ties
            // for nonnegative products. The largest product is below 10^9.
            let grow = |balance: i64| {
                let product = balance * *rate as i64;
                balance + (product + 4_999 + (product / 10_000) % 2) / 10_000
            };
            let principal = *principal as i64;
            let unpaid = payments.iter().fold(principal, |balance, _| grow(balance));
            let (mut balance, mut applied) = (principal, 0);
            for &payment in payments {
                let due = grow(balance);
                balance = (due - payment as i64).max(0);
                applied += due - balance;
            }
            vec![unpaid, balance, balance + applied - principal, applied]
        }
        Problem::Accounts { count, postings } => {
            math::record_work(
                job,
                usage,
                3 * postings.len() + count + 8,
                (count * (postings.len() + 3)) as u32,
            )?;
            // Sum each account column independently over the postings.
            let mut fields = Vec::with_capacity(count + 2);
            for account in 0..*count {
                fields.push(
                    postings
                        .iter()
                        .map(|row| {
                            (i64::from(row.debit == account) - i64::from(row.credit == account))
                                * row.amount as i64
                        })
                        .sum::<i64>(),
                );
            }
            let debits = fields.iter().filter(|&&value| value > 0).sum();
            let credits: i64 = fields.iter().filter(|&&value| value < 0).sum();
            fields.extend([debits, -credits]);
            fields
        }
    })
}

#[cfg(test)]
fn field_text(fields: &[i64]) -> String {
    fields
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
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
        let jobs = shadow_jobs(&shadow_registry(), 2, level);
        let band = jobs
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(&jobs, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn draw_ranges(family: u64, p: usize) -> Vec<u64> {
        if family == 19 {
            [1_000_000, 500]
                .into_iter()
                .chain(std::iter::repeat_n(100_000, p))
                .collect()
        } else {
            [p as u64, p as u64 - 1, 99_999].repeat(2 * p)
        }
    }

    struct Scripted {
        job: Job<RuleJobs>,
        picks: Vec<(u64, u32)>,
        input: InputLimit,
    }

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.job.position());
            let job = self.job.resolved();
            Ok(ResolvedJob {
                key: self.picks.clone(),
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: job.level,
                factor: job.factor,
                ordinal: job.ordinal,
                reservations: families::Reservations {
                    input: self.input,
                    ..job.reservations
                },
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> nacre_codec::Hash {
            panic!("balance families only use picks")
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

    fn script(family: u64, level: u8, fields: &[i64]) -> Scripted {
        let job = band_job(family, level);
        let p = 3 + usize::from(level);
        let offsets: Vec<_> = if family == 19 {
            fields.iter().map(|value| value - 1).collect()
        } else {
            let (rows, remainder) = fields.as_chunks::<3>();
            assert!(remainder.is_empty());
            rows.iter()
                .flat_map(|&[debit, credit, amount]| {
                    let distance = (credit - debit).rem_euclid(p as i64);
                    [debit, distance - 1, amount - 1]
                })
                .collect()
        };
        let ranges = draw_ranges(family, p);
        assert_eq!(fields.len(), ranges.len());
        let picks = ranges
            .into_iter()
            .zip(offsets)
            .map(|(range, offset)| {
                assert!((0..range as i64).contains(&offset));
                (range, offset as u32)
            })
            .collect();
        let input = job.resolved().reservations.input;
        Scripted { job, picks, input }
    }

    fn scripted_job(script: &Scripted) -> Job<Scripted> {
        Job::validate(script, script.job.position(), GENERATED_KIND, 0).unwrap()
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
                    id if id == fixture_space().id() => Ok(b' '),
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    fn spell(answer: &str, stop: u32) -> Vec<u32> {
        families::answer_witness::<()>(answer, fixture_space(), stop).unwrap()
    }

    fn parse_fields(text: &str) -> Vec<i64> {
        text.split(',')
            .map(|value| value.parse().unwrap())
            .collect()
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

    fn assert_example(job: &Job<Scripted>, pass: &str, fail: &str) {
        let witness = families::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
        assert_eq!(witness, spell(pass, END_OF_TEXT));
        replay(job, &witness, Verdict::Pass);
        replay(job, &spell(pass, USER), Verdict::Pass);
        replay(job, &spell(fail, END_OF_TEXT), Verdict::Fail);
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[19, 20]);
    }

    #[test]
    fn worked_examples_render_and_check_exactly() {
        for (family, input, pass, fail) in [
            (19, "220,100,500,40,40,40", "116,0,9,109", "116,0,9,120"),
            (19, "220,10,500,20,1,1", "10,0,0,10", "11,0,1,11"),
            (19, "220,30,500,1,1,1", "36,33,6,3", "35,32,5,3"),
            (
                20,
                "228,0,1,10,1,2,3,2,0,4,0,2,5,1,0,2,2,1,1",
                "9,-6,-3,9,9",
                "9,-3,-6,9,9",
            ),
            (
                20,
                "228,0,1,4,1,0,4,1,2,5,2,1,5,0,2,6,2,0,6",
                "0,0,0,0,0",
                "0,0,0,15,15",
            ),
            (
                20,
                "228,2,0,99999,2,0,99999,2,0,99999,2,1,1,2,1,1,1,0,3",
                "-300000,1,299999,300000,300000",
                "-300000,1,299999,299999,299999",
            ),
        ] {
            let fields = parse_fields(input);
            let job = scripted_job(&script(family, 0, &fields[1..]));
            let expected: Vec<_> = [154822, 154824, 154827]
                .into_iter()
                .chain(input.bytes().map(|byte| u32::from(byte - b'!')))
                .chain([154828, 154841])
                .collect();
            let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            assert_eq!(frame, expected);
            assert_example(&job, pass, fail);
        }
    }

    fn widest_fields(family: u64, p: usize) -> Vec<i64> {
        if family == 19 {
            [1_000_000, 500]
                .into_iter()
                .chain(std::iter::repeat_n(100_000, p))
                .collect()
        } else {
            [p as i64 - 1, 0, 99_999].repeat(2 * p)
        }
    }

    #[test]
    fn maximum_size_rejects_each_mutated_component() {
        for family in [19, 20] {
            let job = scripted_job(&script(family, 7, &widest_fields(family, 10)));
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let fields = parse_fields(
                &Decoder::default()
                    .decode_span(&witness[1..witness.len() - 1], 256)
                    .unwrap(),
            );
            let expected = if family == 19 {
                vec![1_628_894, 371_106, 371_106, 1_000_000]
            } else {
                vec![
                    -1_999_980, 0, 0, 0, 0, 0, 0, 0, 0, 1_999_980, 1_999_980, 1_999_980,
                ]
            };
            assert_eq!(fields, expected);
            let baseline = replay(&job, &witness, Verdict::Pass);
            for (index, _) in fields.iter().enumerate() {
                let mut changed = fields.clone();
                changed[index] += 1;
                let usage = replay(
                    &job,
                    &spell(&field_text(&changed), END_OF_TEXT),
                    Verdict::Fail,
                );
                assert_eq!(
                    usage.check.arithmetic_cells,
                    baseline.check.arithmetic_cells
                );
                assert_eq!(usage.check.scalar_visits, baseline.check.scalar_visits);
            }
        }
    }

    #[test]
    fn extreme_loan_payments_and_ties_and_opposing_postings() {
        for (fields, pass, fail) in [
            (
                [1_000_000, 500, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
                "1628894,1628882,628892,10",
                "1628894,1628882,628892,11",
            ),
            (
                [
                    80_000, 500, 84_000, 1, 100_000, 1, 100_000, 1, 100_000, 1, 100_000, 1,
                ],
                "130310,0,4000,84000",
                "130310,0,4000,84001",
            ),
            (
                [
                    30, 500, 100_000, 1, 100_000, 1, 100_000, 1, 100_000, 1, 100_000, 1,
                ],
                "50,0,2,32",
                "50,0,2,33",
            ),
        ] {
            let job = scripted_job(&script(19, 7, &fields));
            assert_example(&job, pass, fail);
        }
        let job = scripted_job(&script(20, 7, &[9, 0, 99_999, 0, 9, 99_999].repeat(10)));
        assert_example(&job, "0,0,0,0,0,0,0,0,0,0,0,0", "0,0,0,0,0,0,0,0,0,0,1,1");
    }

    #[test]
    fn seeded_draw_trace_and_constructive_witness_fit_each_level() {
        for family in [19, 20] {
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
                build(&job, &mut streams, &mut sink, &mut StageUsage::default()).unwrap();
                let expected: Vec<_> = draw_ranges(family, p)
                    .into_iter()
                    .enumerate()
                    .map(|(index, range)| Draw {
                        stream: 0,
                        index: index as u32,
                        range: Some(range),
                    })
                    .collect();
                assert_eq!(*trace.borrow(), expected);
                let words = if family == 19 { p + 2 } else { 6 * p };
                assert_eq!(
                    streams.usage(),
                    DrawUsage {
                        words: words as u32,
                        swap_entries: 0
                    }
                );
                let frame = sink.into_ids::<()>().unwrap();
                let opcode = (100 + 8 * (family - 4) + u64::from(level)).to_string();
                assert!(
                    frame[3..].starts_with(
                        &opcode
                            .bytes()
                            .map(|b| u32::from(b - b'!'))
                            .collect::<Vec<_>>()
                    )
                );
                assert_eq!(frame[6], u32::from(b',' - b'!'));

                let wide_job = scripted_job(&script(family, level, &widest_fields(family, p)));
                let mut measurements = Vec::new();
                for (bounds, construction) in [
                    {
                        let mut construction = BuildUsage::default();
                        let ids =
                            families::witness(&job, fixture_space(), &mut construction).unwrap();
                        (replay(&job, &ids, Verdict::Pass), construction)
                    },
                    {
                        let mut construction = BuildUsage::default();
                        let ids = families::witness(&wide_job, fixture_space(), &mut construction)
                            .unwrap();
                        (replay(&wide_job, &ids, Verdict::Pass), construction)
                    },
                ] {
                    let input = bounds.build.stage;
                    let check = bounds.check;
                    let tight_input = if family == 19 { 20 + 7 * p } else { 8 + 20 * p };
                    let tight_output = if family == 19 { 33 } else { 9 * p + 17 };
                    let b19 = 36.max(9 * (p + 2) + 2).max(8 + 21 * p);
                    assert!(tight_input <= (128 + 4 * p * p).min(limits.input.ids()));
                    assert!(tight_output <= b19.min(limits.output_ids));
                    assert!(
                        check.output_ids
                            <= (30 * p + 20)
                                .max(5 * p * p + 2)
                                .max(7 * p * (p + 1) / 2 + 5)
                    );
                    assert!(input.input_ids <= tight_input);
                    assert!(check.output_ids <= tight_output);
                    assert_eq!(check.decoded_bytes, check.output_ids - 2);
                    assert!(check.decoded_bytes <= limits.decoded_bytes);
                    assert_eq!(bounds.build.draws, streams.usage());
                    assert_eq!(construction.draws, bounds.build.draws);
                    assert_eq!(construction.stage.input_ids, input.input_ids);
                    let (build_cells, check_cells, check_visits, witness_cells, witness_visits) =
                        if family == 19 {
                            (p + 3, p + 46, p + 12, p + 14, 3 * p + 2)
                        } else {
                            (
                                6 * p + 4,
                                6 * p + 42,
                                5 * p + 6,
                                7 * p + 8,
                                6 * p + p * (2 * p + 3),
                            )
                        };
                    assert_eq!(
                        (input.arithmetic_cells, input.scalar_visits),
                        (build_cells, words as u32)
                    );
                    assert_eq!(
                        (check.arithmetic_cells, check.scalar_visits),
                        (check_cells, check_visits as u32)
                    );
                    assert_eq!(
                        (
                            construction.stage.arithmetic_cells,
                            construction.stage.scalar_visits
                        ),
                        (witness_cells, witness_visits as u32)
                    );
                    measurements.push((input.input_ids, check.output_ids, check.decoded_bytes));
                }
                assert_eq!(measurements[0].0, frame.len());
                println!(
                    "{family} e={level}: {words} words, seeded and widest input/output/bytes {measurements:?}"
                );
            }
        }
    }

    #[test]
    fn input_reservations_cover_the_band_and_actual_frame_neighbours() {
        for family in [19, 20] {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = 3 + usize::from(level);
                let mut source = script(family, level, &widest_fields(family, p));
                let job = scripted_job(&source);
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                for len in 512 * factor - 1..=512 * factor + 1 {
                    let mut sink = InputSink::new(job.resolved().reservations.input);
                    let ids = vec![0; len];
                    if len <= 512 * factor {
                        assert_eq!(sink.extend::<()>(&ids), Ok(()));
                        assert_eq!(sink.into_ids::<()>().unwrap().len(), len);
                    } else {
                        assert_eq!(
                            sink.extend::<()>(&ids),
                            Err(Error::InvalidRules("scripted input length"))
                        );
                        assert!(sink.is_empty());
                    }
                }
                for cap in frame.len() - 1..=frame.len() + 1 {
                    source.input = InputLimit::AtMost(cap);
                    let job = scripted_job(&source);
                    let mut usage = BuildUsage::default();
                    let result = families::build(&job, &mut usage);
                    if cap >= frame.len() {
                        assert_eq!(result.unwrap().0, frame);
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert_eq!(usage, BuildUsage::default());
                    }
                }
            }
        }
    }

    #[test]
    fn history_enforces_output_ids_and_aggregate_decoded_bytes_at_each_level() {
        for family in [19, 20] {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let job = band_job(family, level);
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let output_cap = 128 * factor;
                let byte_cap = 8192 * factor;
                for delta in [-1, 0, 1] {
                    let len = output_cap.checked_add_signed(delta).unwrap();
                    let mut ids = vec![0; len - witness.len()];
                    ids.extend_from_slice(&witness);
                    let mut script = ids.iter().copied();
                    let mut usage = Counters::default();
                    let (observed, verdict) = history::greedy(
                        &job,
                        &Decoder::default(),
                        |_| Ok(script.next().expect("Greedy exceeded script")),
                        &mut usage,
                    )
                    .unwrap();
                    assert_eq!(observed, ids[..len.min(output_cap)]);
                    assert_eq!(usage.check.output_ids, observed.len());
                    assert_eq!(usage.check.turns, 1);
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
                                Verdict::Fail,
                                &mut Counters::default()
                            ),
                            Err(Error::InvalidCommitment("generated history shape"))
                        );
                    }
                    replay(&job, &observed, verdict);

                    let len = byte_cap.checked_add_signed(delta).unwrap();
                    let decoder = Decoder {
                        thinking_bytes: len - (witness.len() - 2),
                    };
                    let ids: Vec<_> = [94].into_iter().chain(witness.iter().copied()).collect();
                    let verdict = if delta <= 0 {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut usage = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &ids, verdict, &mut usage),
                        Ok(verdict)
                    );
                    assert_eq!(
                        usage.check.decoded_bytes,
                        if delta <= 0 {
                            len
                        } else {
                            decoder.thinking_bytes
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn complete_ordinary_history_and_canonical_integer_fields_are_required() {
        for family in [19, 20] {
            let job = band_job(family, 0);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let valid = Decoder::default()
                .decode_span(&witness[1..witness.len() - 1], 128)
                .unwrap();
            let (first, rest) = valid.split_once(',').unwrap();
            for malformed in [
                format!("+{first},{rest}"),
                format!("0{first},{rest}"),
                format!("-0,{rest}"),
                format!("9223372036854775808,{rest}"),
                format!("-9223372036854775809,{rest}"),
                format!(" {valid}"),
                format!("{valid},"),
                format!("{valid},0"),
                rest.to_owned(),
                String::new(),
            ] {
                replay(&job, &spell(&malformed, END_OF_TEXT), Verdict::Fail);
            }
            let mut bad_stop = witness.clone();
            *bad_stop.last_mut().unwrap() = OBSERVATION;
            for malformed in [
                vec![END_OF_TEXT],
                bad_stop,
                witness[1..].to_vec(),
                [THINK_CLOSE]
                    .into_iter()
                    .chain(witness.iter().copied())
                    .collect(),
                [95].into_iter().chain(witness.iter().copied()).collect(),
                [154_818]
                    .into_iter()
                    .chain(witness.iter().copied())
                    .collect(),
                [vec![THINK_CLOSE, 95, 96], witness[1..].to_vec()].concat(),
            ] {
                replay(&job, &malformed, Verdict::Fail);
            }
            let valid_thinking: Vec<_> = [95, 96]
                .into_iter()
                .chain(witness.iter().copied())
                .collect();
            let usage = replay(&job, &valid_thinking, Verdict::Pass);
            assert_eq!(usage.check.decoded_bytes, valid.len() + 2);

            let mut extended = witness.clone();
            extended.push(0);
            for (ids, claimed, reason) in [
                (
                    &witness[..witness.len() - 1],
                    Verdict::Pass,
                    "truncated generated history",
                ),
                (&extended, Verdict::Pass, "extended generated history"),
                (&witness, Verdict::Fail, "generated verdict"),
            ] {
                assert_eq!(
                    history::replay(
                        &job,
                        &Decoder::default(),
                        ids,
                        claimed,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment(reason))
                );
            }
        }
    }

    #[test]
    fn trailing_separator_reserves_parser_scratch_and_visits() {
        for family in [19, 20] {
            let job = band_job(family, 7);
            let mut witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            witness.insert(witness.len() - 1, u32::from(b',' - b'!'));
            let usage = replay(&job, &witness, Verdict::Fail).check;
            let (cells, arity) = if family == 19 { (24, 4) } else { (72, 12) };
            assert_eq!(
                (usage.arithmetic_cells, usage.scalar_visits),
                (cells, arity)
            );

            let answer = Decoder::default()
                .decode_span(&witness[1..witness.len() - 1], 128)
                .unwrap();
            for (mut usage, reason) in [
                (
                    StageUsage {
                        arithmetic_cells: (1 << 16) + 1,
                        ..StageUsage::default()
                    },
                    "arithmetic scratch limit",
                ),
                (
                    StageUsage {
                        scalar_visits: (1 << 20) - arity + 1,
                        ..StageUsage::default()
                    },
                    "scalar visit limit",
                ),
            ] {
                let (_, attempt) = families::build(&job, &mut BuildUsage::default()).unwrap();
                let before = usage;
                let result = attempt.check_turn(TurnInput::Answer(&answer), &mut usage);
                assert!(matches!(result, Err(Error::InvalidRules(actual)) if actual == reason));
                assert_eq!(usage, before);
            }
        }
    }

    #[test]
    fn builds_require_fresh_streams_and_attempts_keep_their_own_state() {
        for family in [19, 20] {
            let first = widest_fields(family, 3);
            let mut second = first.clone();
            if family == 19 {
                second[0] /= 2;
            } else {
                second[2] /= 2;
            }
            let job_a = scripted_job(&script(family, 0, &first));
            let job_b = scripted_job(&script(family, 0, &second));
            let a = families::witness(&job_a, fixture_space(), &mut BuildUsage::default()).unwrap();
            let b = families::witness(&job_b, fixture_space(), &mut BuildUsage::default()).unwrap();
            replay(&job_a, &a, Verdict::Pass);
            replay(&job_a, &b, Verdict::Fail);
            replay(&job_b, &a, Verdict::Fail);
            replay(&job_b, &b, Verdict::Pass);

            let mut streams = Streams::new(&job_a);
            let mut sink = InputSink::new(job_a.resolved().reservations.input);
            let mut usage = StageUsage::default();
            let state = build(&job_a, &mut streams, &mut sink, &mut usage).unwrap();
            let wrong_band = band_job(family, 1);
            assert!(matches!(
                check_turn(
                    &wrong_band.context(),
                    state,
                    TurnInput::Answer("0"),
                    &mut usage
                ),
                Err(Error::InvalidRules("balances state context"))
            ));

            let spent = streams.usage();
            let mut next = InputSink::new(job_a.resolved().reservations.input);
            let mut usage = StageUsage::default();
            assert!(matches!(
                build(&job_a, &mut streams, &mut next, &mut usage),
                Err(Error::InvalidRules("balances build must start fresh"))
            ));
            assert_eq!(streams.usage(), spent);
            assert_eq!(usage, StageUsage::default());
            assert!(next.is_empty());
        }
    }

    #[test]
    fn authenticated_work_grants_preflight_at_each_level() {
        let registry = shadow_registry();
        let base = base_receipt([7; 32]);
        let parameters = ParameterTable::active();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let plan = Plan::new(&registry, 2, vec![level; registry.families().len()]).unwrap();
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
                    for family in [19, 20] {
                        let band = source
                            .schedule()
                            .bands()
                            .iter()
                            .find(|band| band.family().id == family && band.level() == level)
                            .unwrap();
                        let result = Job::validate(&source, band.first(), GENERATED_KIND, 0);
                        if available < required {
                            assert!(matches!(
                                result,
                                Err(Error::InvalidRules("outcome work reservation"))
                            ));
                        } else {
                            let mut usage = BuildUsage::default();
                            families::build(&result.unwrap(), &mut usage).unwrap();
                            assert!(usage.draws.words > 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn draw_caps_apply_to_each_family_and_level() {
        for family in [19, 20] {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = WorkLimits::for_family(family);
                assert_eq!((limits.words, limits.swap_entries), (256, 256));

                let mut streams = Streams::new(&job);
                for count in 1..=257 {
                    let result = streams.pick(0, 1);
                    if count <= 256 {
                        assert_eq!(result, Ok(0));
                        assert_eq!(streams.usage().words, count);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("generated word limit")));
                        assert_eq!(streams.usage().words, 256);
                    }
                }

                for entries in 255u32..=257 {
                    // In the shared swap helper, disjoint partners add two
                    // entries. Reuse the first partner once for odd totals.
                    let count = entries.div_ceil(2);
                    let shared = entries % 2;
                    let script: Vec<_> = (0..count)
                        .map(|index| {
                            let partner = count + index.saturating_sub(shared);
                            (0, index, u64::from(2 * count - index), partner - index)
                        })
                        .collect();
                    let mut streams = Streams::prescribed(&job, &script).unwrap();
                    let mut swaps = vec![u32::MAX; count as usize];
                    let result = streams.distinct(0, u64::from(2 * count), &mut swaps);
                    if entries <= 256 {
                        assert_eq!(result, Ok(()));
                        assert_eq!(streams.usage().swap_entries, entries as usize);
                    } else {
                        assert_eq!(
                            result,
                            Err(Error::InvalidRules("generated swap entry limit"))
                        );
                        assert_eq!(streams.usage().swap_entries, 255);
                        assert_eq!(swaps.last(), Some(&u32::MAX));
                    }
                }
            }
        }
    }

    #[test]
    fn build_and_check_scratch_and_visit_limits_at_each_level() {
        assert_eq!([6, 7, 8].map(period_count), [Some(9), Some(10), None]);
        for family in [19, 20] {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = WorkLimits::for_family(family);
                let visit_cap = limits.scalar_visits.unwrap();
                let cell_cap = limits.arithmetic_cells.unwrap();
                assert_eq!((visit_cap, cell_cap), (1 << 20, 1 << 16));
                let witness =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let answer = Decoder::default()
                    .decode_span(&witness[1..witness.len() - 1], 256)
                    .unwrap();
                let baseline = replay(&job, &witness, Verdict::Pass);
                for delta in [-1, 0, 1] {
                    let cells = cell_cap.checked_add_signed(delta).unwrap();
                    let visits = visit_cap.checked_add_signed(delta as i32).unwrap();
                    let build_cost = baseline.build.stage.scalar_visits;
                    let check_cost = baseline.check.scalar_visits;
                    for (mut build_usage, mut check_usage, reason) in [
                        (
                            StageUsage {
                                arithmetic_cells: cells,
                                ..StageUsage::default()
                            },
                            StageUsage {
                                arithmetic_cells: cells,
                                ..StageUsage::default()
                            },
                            "arithmetic scratch limit",
                        ),
                        (
                            StageUsage {
                                scalar_visits: visits - build_cost,
                                ..StageUsage::default()
                            },
                            StageUsage {
                                scalar_visits: visits - check_cost,
                                ..StageUsage::default()
                            },
                            "scalar visit limit",
                        ),
                    ] {
                        let mut streams = Streams::new(&job);
                        let mut sink = InputSink::new(job.resolved().reservations.input);
                        let result = build(&job, &mut streams, &mut sink, &mut build_usage);
                        let (_, attempt) =
                            families::build(&job, &mut BuildUsage::default()).unwrap();
                        let checked =
                            attempt.check_turn(TurnInput::Answer(&answer), &mut check_usage);
                        if delta <= 0 {
                            assert!(result.is_ok());
                            assert!(matches!(checked, Ok(Turn::Pass)));
                            if reason == "arithmetic scratch limit" {
                                assert_eq!(build_usage.arithmetic_cells, cells);
                                assert_eq!(check_usage.arithmetic_cells, cells);
                            } else {
                                assert_eq!(build_usage.scalar_visits, visits);
                                assert_eq!(check_usage.scalar_visits, visits);
                            }
                        } else {
                            assert!(
                                matches!(result, Err(Error::InvalidRules(actual)) if actual == reason)
                            );
                            assert!(
                                matches!(checked, Err(Error::InvalidRules(actual)) if actual == reason)
                            );
                            assert!(sink.is_empty());
                            assert_eq!(streams.usage(), DrawUsage::default());
                        }
                    }
                }
            }
        }
    }
}
