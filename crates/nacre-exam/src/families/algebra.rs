//! Generated polynomial operations and rational linear systems.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn, TurnInput,
    math::{self, Signed},
    notation,
};

const MAX_P: usize = 10;
const MAX_COEFFICIENTS: usize = 2 * MAX_P + 1;
const COEFFICIENT_LIMIT: i64 = 1024;
const ROW_CELLS: usize = MAX_P * (MAX_P + 1);
const POLYNOMIAL_CELLS: usize = 2 + 2 * (MAX_P + 1) + MAX_COEFFICIENTS;
// Include scalar intermediates and fixed array storage, even at smaller levels.
const SCALAR_CELLS: usize = 16;
const LINEAR_SOLVE_CELLS: usize = ROW_CELLS + 4 * MAX_P + SCALAR_CELLS;

type Rows = [[i64; MAX_P + 1]; MAX_P];

pub(super) struct State(Problem);

enum Problem {
    Polynomial(Box<Polynomial>),
    Linear(Box<Rows>),
}

struct Polynomial {
    operation: Operation,
    shift: i64,
    a: [i64; MAX_P + 1],
    b: [i64; MAX_P + 1],
    points: [u32; MAX_COEFFICIENTS],
}

#[derive(Clone, Copy)]
enum Operation {
    Sum,
    Product,
    Derivative,
}

fn order<R: JobSource>(job: &JobContext<'_, R>) -> Result<usize, R> {
    let p = 3 + usize::from(job.level());
    if p > MAX_P {
        return Err(Error::InvalidRules("algebra level"));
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
    let p = order(&context)?;
    let problem = match context.family() {
        4 => {
            let visits = 2 + 2 * (p + 1) + (2 * p + 1);
            math::record_work(
                &context,
                usage,
                POLYNOMIAL_CELLS + SCALAR_CELLS,
                visits as u32,
            )?;
            let operation = streams.u(0, 3)?;
            let shift = streams.p(0, 9)? as i64;
            let mut a = [0; MAX_P + 1];
            let mut b = [0; MAX_P + 1];
            for coefficient in a[..=p].iter_mut().chain(&mut b[..=p]) {
                *coefficient = streams.s(0, 9)?;
            }
            let mut points = [0; MAX_COEFFICIENTS];
            streams.distinct(1, 32, &mut points[..2 * p + 1])?;
            notation::prompt(
                job,
                [i64::from(operation), shift]
                    .into_iter()
                    .chain(a[..=p].iter().chain(&b[..=p]).copied()),
                input,
            )?;
            let operation = match operation {
                0 => Operation::Sum,
                1 => Operation::Product,
                2 => Operation::Derivative,
                _ => return Err(Error::InvalidRules("polynomial operation")),
            };
            Problem::Polynomial(Box::new(Polynomial {
                operation,
                shift,
                a,
                b,
                points,
            }))
        }
        5 => {
            // Charge the triangle, right sides, shuffle and augmented row copies.
            let visits = p * (p + 1) / 2 + 2 * p + p * (MAX_P + 1);
            math::record_work(
                &context,
                usage,
                2 * ROW_CELLS + MAX_P + SCALAR_CELLS,
                visits as u32,
            )?;
            let mut rows = [[0; MAX_P + 1]; MAX_P];
            for (pivot, row) in rows[..p].iter_mut().enumerate() {
                for coefficient in &mut row[..pivot] {
                    *coefficient = streams.s(0, 3)?;
                }
                row[pivot] = streams.p(0, 3)? as i64;
            }
            for row in &mut rows[..p] {
                row[p] = streams.s(0, 9)?;
            }
            let mut permutation = [0; MAX_P];
            streams.distinct(0, p as u64, &mut permutation[..p])?;
            let mut shuffled = Box::new([[0; MAX_P + 1]; MAX_P]);
            for (row, &source) in shuffled[..p].iter_mut().zip(&permutation[..p]) {
                *row = rows[source as usize];
            }
            notation::prompt(
                job,
                shuffled[..p]
                    .iter()
                    .flat_map(|row| row[..=p].iter().copied()),
                input,
            )?;
            Problem::Linear(shuffled)
        }
        _ => return Err(job.refusal()),
    };
    Ok(State(problem))
}

fn signed(value: i64) -> Signed {
    Signed::new(value < 0, u128::from(value.unsigned_abs()))
}

fn negative(value: Signed) -> Signed {
    Signed::new(!value.is_negative(), value.magnitude())
}

fn evaluate<R: JobSource>(
    job: &JobContext<'_, R>,
    x: Signed,
    coefficients: impl DoubleEndedIterator<Item = Signed>,
) -> Result<Signed, R> {
    coefficients
        .rev()
        .try_fold(signed(0), |value, coefficient| {
            math::add(job, math::multiply(job, value, x)?, coefficient)
        })
}

fn polynomial_matches<R: JobSource>(
    job: &JobContext<'_, R>,
    polynomial: &Polynomial,
    p: usize,
    answer: &str,
    usage: &mut StageUsage,
) -> Result<bool, R> {
    let count = 2 * p + 1;
    let cells = POLYNOMIAL_CELLS + MAX_COEFFICIENTS + MAX_P + SCALAR_CELLS;
    math::record_work(job, usage, cells, 0)?;
    let mut fields = [0; MAX_COEFFICIENTS];
    let fields = &mut fields[..count];
    if !notation::integer_list(job, answer, fields)? {
        return Ok(false);
    }
    math::record_work(job, usage, cells, count as u32)?;
    if fields
        .iter()
        .any(|&value| !(-COEFFICIENT_LIMIT..=COEFFICIENT_LIMIT).contains(&value))
    {
        return Ok(false);
    }

    let mut derivative = [signed(0); MAX_P];
    let other_terms = match polynomial.operation {
        Operation::Sum | Operation::Product => p + 1,
        Operation::Derivative => {
            math::record_work(job, usage, cells, p as u32)?;
            for (i, coefficient) in derivative[..p].iter_mut().enumerate() {
                *coefficient =
                    math::multiply(job, signed((i + 1) as i64), signed(polynomial.a[i + 1]))?;
            }
            p
        }
    };
    for &point in &polynomial.points[..count] {
        let visits = 1 + count + (p + 1) + other_terms;
        math::record_work(job, usage, cells, visits as u32)?;
        let x = Signed::new(false, u128::from(point));
        let d = math::add(job, x, signed(polynomial.shift))?;
        let a = evaluate(job, x, polynomial.a[..=p].iter().copied().map(signed))?;
        let target = match polynomial.operation {
            Operation::Sum => {
                let b = evaluate(job, x, polynomial.b[..=p].iter().copied().map(signed))?;
                math::multiply(job, math::add(job, a, b)?, d)?
            }
            Operation::Product => {
                let b = evaluate(job, x, polynomial.b[..=p].iter().copied().map(signed))?;
                math::multiply(job, a, b)?
            }
            Operation::Derivative => {
                let slope = evaluate(job, x, derivative[..p].iter().copied())?;
                math::add(job, math::multiply(job, slope, d)?, negative(a))?
            }
        };
        if evaluate(job, x, fields.iter().copied().map(signed))? != target {
            return Ok(false);
        }
    }
    Ok(true)
}

fn answer_field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("algebra answer field range"))
}

fn solve<R: JobSource>(
    job: &JobContext<'_, R>,
    rows: &Rows,
    p: usize,
    other_cells: usize,
    usage: &mut StageUsage,
) -> Result<[i64; 2 * MAX_P], R> {
    let cells = LINEAR_SOLVE_CELLS + other_cells;
    math::record_work(job, usage, cells, (p * p + p) as u32)?;
    let mut row_at = [p; MAX_P];
    let mut common = signed(1);
    for (index, row) in rows[..p].iter().enumerate() {
        let pivot = row[..p]
            .iter()
            .rposition(|&coefficient| coefficient != 0)
            .ok_or(Error::InvalidRules("missing linear pivot"))?;
        if row_at[pivot] != p || row[pivot] < 1 {
            return Err(Error::InvalidRules("invalid linear pivot"));
        }
        row_at[pivot] = index;
        common = math::multiply(job, common, signed(row[pivot]))?;
    }

    // Solve for N = common * x. The diagonal product guarantees that
    // each division in forward substitution is exact.
    let mut numerators = [signed(0); MAX_P];
    for (pivot, &index) in row_at[..p].iter().enumerate() {
        math::record_work(job, usage, cells, (1 + pivot) as u32)?;
        let row = &rows[index];
        let mut residual = math::multiply(job, common, signed(row[p]))?;
        for (&coefficient, &earlier) in row[..pivot].iter().zip(&numerators[..pivot]) {
            let term = math::multiply(job, signed(coefficient), earlier)?;
            residual = math::add(job, residual, negative(term))?;
        }
        let diagonal = row[pivot] as u128;
        if !residual.magnitude().is_multiple_of(diagonal) {
            return Err(Error::InvalidRules("nonintegral scaled coordinate"));
        }
        numerators[pivot] = Signed::new(residual.is_negative(), residual.magnitude() / diagonal);
    }

    math::record_work(job, usage, cells, p as u32)?;
    let mut fields = [0; 2 * MAX_P];
    let (coordinates, _) = fields.as_chunks_mut::<2>();
    for (coordinate, &numerator) in coordinates.iter_mut().zip(&numerators[..p]) {
        let (numerator, denominator) =
            math::reduce(job, numerator, common.magnitude(), cells, usage)?;
        coordinate[0] = answer_field::<R>(numerator)?;
        coordinate[1] = answer_field::<R>(Signed::new(false, denominator))?;
    }
    Ok(fields)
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
    let p = order(job)?;
    let matches = match state.0 {
        Problem::Polynomial(polynomial) => polynomial_matches(job, &polynomial, p, answer, usage)?,
        Problem::Linear(rows) => {
            let cells = ROW_CELLS + 2 * MAX_P;
            math::record_work(job, usage, cells, 0)?;
            let mut fields = [0; 2 * MAX_P];
            let fields = &mut fields[..2 * p];
            if !notation::integer_list(job, answer, fields)? {
                return Ok(Turn::Fail);
            }
            let expected = solve(job, &rows, p, 2 * MAX_P, usage)?;
            math::record_work(job, usage, cells, (2 * p) as u32)?;
            fields == &expected[..2 * p]
        }
    };
    Ok(if matches { Turn::Pass } else { Turn::Fail })
}

#[cfg(test)]
fn polynomial_witness<R: JobSource>(
    job: &JobContext<'_, R>,
    polynomial: &Polynomial,
    p: usize,
    usage: &mut StageUsage,
) -> Result<[i64; MAX_COEFFICIENTS], R> {
    let count = 2 * p + 1;
    let contributions = match polynomial.operation {
        Operation::Sum => p + 1,
        Operation::Product => (p + 1) * (p + 2),
        Operation::Derivative => (p + 1) + p,
    };
    math::record_work(
        job,
        usage,
        POLYNOMIAL_CELLS + 2 * MAX_COEFFICIENTS + SCALAR_CELLS,
        (contributions + count) as u32,
    )?;
    let mut values = [signed(0); MAX_COEFFICIENTS];
    let a = &polynomial.a[..=p];
    let b = &polynomial.b[..=p];
    let c = signed(polynomial.shift);
    match polynomial.operation {
        Operation::Sum => {
            for (i, (&a, &b)) in a.iter().zip(b).enumerate() {
                let sum = math::add(job, signed(a), signed(b))?;
                values[i] = math::add(job, values[i], math::multiply(job, sum, c)?)?;
                values[i + 1] = sum;
            }
        }
        Operation::Product => {
            for (i, &a) in a.iter().enumerate() {
                for (j, &b) in b.iter().enumerate() {
                    let product = math::multiply(job, signed(a), signed(b))?;
                    values[i + j] = math::add(job, values[i + j], product)?;
                }
            }
        }
        Operation::Derivative => {
            for (value, &coefficient) in values.iter_mut().zip(a) {
                *value = negative(signed(coefficient));
            }
            for (i, &coefficient) in a.iter().enumerate().skip(1) {
                let slope = math::multiply(job, signed(i as i64), signed(coefficient))?;
                values[i] = math::add(job, values[i], slope)?;
                values[i - 1] = math::add(job, values[i - 1], math::multiply(job, slope, c)?)?;
            }
        }
    }
    let mut fields = [0; MAX_COEFFICIENTS];
    for (field, value) in fields[..count].iter_mut().zip(values) {
        *field = answer_field::<R>(value)?;
    }
    Ok(fields)
}

#[cfg(test)]
fn spell_witness<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    space: super::SpaceId,
    usage: &mut StageUsage,
) -> Result<Vec<u32>, R> {
    let p = order(job)?;
    let answer = match state.0 {
        Problem::Polynomial(polynomial) => {
            let fields = polynomial_witness(job, &polynomial, p, usage)?;
            format_fields(&fields[..2 * p + 1])
        }
        Problem::Linear(rows) => {
            let fields = solve(job, &rows, p, 0, usage)?;
            format_fields(&fields[..2 * p])
        }
    };
    super::answer_witness(&answer, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
fn format_fields(fields: &[i64]) -> String {
    use std::fmt::Write;

    let mut answer = String::new();
    for (index, value) in fields.iter().enumerate() {
        if index != 0 {
            answer.push(',');
        }
        write!(answer, "{value}").expect("writing to String succeeds");
    }
    answer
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
    spell_witness(&job.context(), state, space, &mut usage.stage)
}

#[cfg(test)]
mod tests {
    use nacre_codec::Hash;
    use nacre_rules::outcome::{FamilyNotImplemented, GenerationKey};
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder,
        Verdict, WorkLimits, answer_witness,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    type Pick = (u8, u32, u64, u32);
    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn band_position(source: &RuleJobs, family: u64) -> u64 {
        source
            .schedule()
            .bands()
            .iter()
            .rfind(|band| band.family().id == family)
            .unwrap()
            .first()
    }

    fn job(source: &RuleJobs, family: u64) -> Job<RuleJobs> {
        Job::validate(source, band_position(source, family), GENERATED_KIND, 0).unwrap()
    }

    // Keep the normal build and history paths while substituting hand-picked
    // field draws or a boundary reservation for this one test job.
    struct Fixture<'a> {
        source: &'a RuleJobs,
        picks: Option<&'a [Pick]>,
        input_cap: Option<usize>,
        level: Option<u8>,
    }

    impl<'a> JobSource for Fixture<'a> {
        type Key = (GenerationKey, Option<&'a [Pick]>);
        type Refusal = FamilyNotImplemented;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let ResolvedJob {
                key,
                seed,
                family,
                generator,
                level,
                factor,
                ordinal,
                mut reservations,
            } = self.source.resolve(position)?;
            if let Some(cap) = self.input_cap {
                reservations.input = InputLimit::AtMost(cap);
            }
            Ok(ResolvedJob {
                key: (key, self.picks),
                seed,
                family,
                generator,
                level: self.level.unwrap_or(level),
                factor,
                ordinal,
                reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(key: &Self::Key, stream: u8, index: u32) -> Hash {
            assert!(key.1.is_none(), "unexpected raw word in prescribed fixture");
            RuleJobs::word(&key.0, stream, index)
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            n: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            let Some(picks) = key.1 else {
                return RuleJobs::pick(&key.0, stream, index, n);
            };
            let &(_, _, range, pick) = picks
                .iter()
                .find(|&&(s, i, ..)| (s, i) == (stream, index))
                .expect("unexpected draw in prescribed fixture");
            assert_eq!(n, range, "stream {stream}, index {index}");
            Ok(pick)
        }
    }

    fn fixture_job<'a>(source: &'a RuleJobs, family: u64, picks: &'a [Pick]) -> Job<Fixture<'a>> {
        let fixture = Fixture {
            source,
            picks: Some(picks),
            input_cap: None,
            level: None,
        };
        Job::validate(&fixture, band_position(source, family), GENERATED_KIND, 0).unwrap()
    }

    fn push_pick(picks: &mut Vec<Pick>, stream: u8, range: u64, value: u32) {
        let index = picks.iter().filter(|pick| pick.0 == stream).count() as u32;
        picks.push((stream, index, range, value));
    }

    fn push_signed(picks: &mut Vec<Pick>, magnitude: i64, value: i64) {
        assert!(value != 0 && value.abs() <= magnitude);
        push_pick(
            picks,
            0,
            (2 * magnitude) as u64,
            (value + magnitude - i64::from(value > 0)) as u32,
        );
    }

    fn push_permutation(picks: &mut Vec<Pick>, stream: u8, population: usize, order: &[usize]) {
        let mut slots: Vec<_> = (0..population).collect();
        for (i, &item) in order.iter().enumerate() {
            let offset = slots[i..].iter().position(|&slot| slot == item).unwrap();
            push_pick(picks, stream, (population - i) as u64, offset as u32);
            slots.swap(i, i + offset);
        }
    }

    fn polynomial_picks(
        operation: u32,
        shift: u32,
        coefficients: &[i64],
        points: &[usize],
    ) -> Vec<Pick> {
        let mut picks = vec![(0, 0, 3, operation), (0, 1, 9, shift - 1)];
        for &coefficient in coefficients {
            push_signed(&mut picks, 9, coefficient);
        }
        push_permutation(&mut picks, 1, 32, points);
        picks
    }

    fn linear_picks(rows: &[&[i64]], permutation: &[usize]) -> Vec<Pick> {
        let mut picks = Vec::new();
        for (pivot, row) in rows.iter().enumerate() {
            assert_eq!(row.len(), rows.len() + 1);
            assert!(row[pivot + 1..rows.len()].iter().all(|&value| value == 0));
            for &coefficient in &row[..pivot] {
                push_signed(&mut picks, 3, coefficient);
            }
            push_pick(&mut picks, 0, 3, (row[pivot] - 1) as u32);
        }
        for row in rows {
            push_signed(&mut picks, 9, row[rows.len()]);
        }
        push_permutation(&mut picks, 0, rows.len(), permutation);
        picks
    }

    struct GraphicDecoder {
        thought_bytes: usize,
    }

    impl SpanDecoder for GraphicDecoder {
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

    const GRAPHIC: GraphicDecoder = GraphicDecoder { thought_bytes: 0 };

    fn history_for(answer: &str, stop: u32) -> Vec<u32> {
        answer_witness::<FamilyNotImplemented>(answer, fixture_space(), stop).unwrap()
    }

    fn assert_answer<R: JobSource<Refusal = FamilyNotImplemented>>(
        job: &Job<R>,
        text: &str,
        verdict: Verdict,
    ) -> Counters {
        let mut counters = Counters::default();
        assert_eq!(
            history::replay(
                job,
                &GRAPHIC,
                &history_for(text, END_OF_TEXT),
                verdict,
                &mut counters
            ),
            Ok(verdict)
        );
        counters
    }

    fn assert_example(job: &Job<Fixture<'_>>, prompt: &str, pass: &str, fail: &str, draws: usize) {
        let mut usage = BuildUsage::default();
        let (input, _) = families::build(job, &mut usage).unwrap();
        let expected: Vec<_> = [154822, 154824, 154827]
            .into_iter()
            .chain(prompt.bytes().map(|byte| u32::from(byte - b'!')))
            .chain([154828, 154841])
            .collect();
        assert_eq!(input, expected);
        assert_eq!(usage.draws.words as usize, draws);
        assert_eq!(
            families::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap(),
            history_for(pass, END_OF_TEXT)
        );
        assert_answer(job, pass, Verdict::Pass);
        assert_answer(job, fail, Verdict::Fail);

        let mut fields: Vec<i64> = pass
            .split(',')
            .map(|field| field.parse().unwrap())
            .collect();
        for index in 0..fields.len() {
            fields[index] += 1;
            assert_answer(job, &format_fields(&fields), Verdict::Fail);
            fields[index] -= 1;
        }
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[4, 5]);
    }

    #[test]
    fn polynomial_worked_examples_and_single_field_mutations() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for (operation, shift, coefficients, prompt, pass, fail) in [
            (
                0,
                2,
                [1, 2, -1, 3, 2, -1, 1, -1],
                "100,0,2,1,2,-1,3,2,-1,1,-1",
                "6,5,1,4,2,0,0",
                "6,-115,275,-221,87,-15,1",
            ),
            (
                1,
                1,
                [1, 1, 1, 1, 1, -1, 1, -1],
                "100,1,1,1,1,1,1,1,-1,1,-1",
                "1,0,1,0,-1,0,-1",
                "1,0,1,0,-1,0,1",
            ),
            (
                2,
                3,
                [2, -1, 2, -1, 1, 1, 1, 1],
                "100,2,3,2,-1,2,-1,1,1,1,1",
                "-5,12,-7,-2,0,0,0",
                "-5,12,-7,-2,0,0",
            ),
        ] {
            let picks = polynomial_picks(operation, shift, &coefficients, &[0, 1, 2, 3, 4, 5, 6]);
            let job = fixture_job(&source, 4, &picks);
            assert_example(&job, prompt, pass, fail, picks.len());
            if operation == 0 {
                let passed = assert_answer(&job, pass, Verdict::Pass);
                let late_failure = assert_answer(&job, fail, Verdict::Fail);
                assert_eq!(late_failure.check.scalar_visits, passed.check.scalar_visits);
            }
        }
    }

    #[test]
    fn linear_worked_examples_and_single_field_mutations() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for (rows, permutation, prompt, pass, fail) in [
            (
                [[1, 0, 0, 1], [1, 2, 0, 5], [-1, 1, 3, -2]],
                [2, 0, 1],
                "108,-1,1,3,-2,1,0,0,1,1,2,0,5",
                "1,1,2,1,-1,1",
                "1,1,2,1,1,1",
            ),
            (
                [[2, 0, 0, 1], [1, 3, 0, 2], [-1, 2, 2, -1]],
                [1, 2, 0],
                "108,1,3,0,2,-1,2,2,-1,2,0,0,1",
                "1,2,1,2,-3,4",
                "1,2,1,2,-6,8",
            ),
            (
                [[3, 0, 0, -2], [3, 1, 0, -2], [1, -2, 3, 1]],
                [0, 2, 1],
                "108,3,0,0,-2,1,-2,3,1,3,1,0,-2",
                "-2,3,0,1,5,9",
                "-2,3,0,1,5,3",
            ),
        ] {
            let rows = rows.each_ref().map(|row| row.as_slice());
            let picks = linear_picks(&rows, &permutation);
            let job = fixture_job(&source, 5, &picks);
            assert_example(&job, prompt, pass, fail, picks.len());
            let passed = assert_answer(&job, pass, Verdict::Pass);
            let late_failure = assert_answer(&job, fail, Verdict::Fail);
            assert_eq!(late_failure.check.scalar_visits, passed.check.scalar_visits);
        }
    }

    #[test]
    fn polynomial_extremes_use_all_points_and_screen_coefficient_range() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        let points: Vec<_> = (21..32).chain(0..10).collect();
        for (operation, coefficients, expected) in [
            (
                0,
                [-9; 22],
                [
                    -162, -180, -180, -180, -180, -180, -180, -180, -180, -180, -180, -18, 0, 0, 0,
                    0, 0, 0, 0, 0, 0,
                ],
            ),
            (
                1,
                [-9; 22],
                std::array::from_fn(|i| 81 * (11 - i.abs_diff(10)) as i64),
            ),
            (
                2,
                [-9; 22],
                std::array::from_fn(|i| match i {
                    0..=9 => 9 - 9 * i as i64 - 81 * (i as i64 + 1),
                    10 => -81,
                    _ => 0,
                }),
            ),
        ] {
            let picks = polynomial_picks(operation, 9, &coefficients, &points);
            let job = fixture_job(&source, 4, &picks);
            let pass = format_fields(&expected);
            let used = assert_answer(&job, &pass, Verdict::Pass);
            let mut witness = BuildUsage::default();
            assert_eq!(
                families::witness(&job, fixture_space(), &mut witness).unwrap(),
                history_for(&pass, END_OF_TEXT)
            );
            assert_eq!(used.build.draws.swap_entries, 32);
            eprintln!("polynomial extreme {operation}: {used:?}, witness: {witness:?}");
            for edge in [-1024, 1024, -1025, 1025] {
                let mut fields = expected;
                fields[20] = edge;
                let failed = assert_answer(&job, &format_fields(&fields), Verdict::Fail);
                assert_eq!(failed.check.scalar_visits > 21, edge.abs() == 1024);
            }
        }
    }

    #[test]
    fn linear_extremes_reverse_rows_and_reach_coordinate_and_denominator_bounds() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        for (diagonal, lower, rhs) in [(1, -3, -9), (3, -3, 9), (3, -1, 1)] {
            let mut rows = [[0; 11]; 10];
            let mut expected = [0; 20];
            let (coordinates, _) = expected.as_chunks_mut::<2>();
            for (pivot, (row, fields)) in rows.iter_mut().zip(coordinates).enumerate() {
                row[..pivot].fill(lower);
                row[pivot] = diagonal;
                row[10] = rhs;
                let power = pivot as u32;
                let (numerator, denominator) = match (diagonal, lower) {
                    (1, -3) => (rhs * 4i64.pow(power), 1),
                    (3, -3) => (3 * 2i64.pow(power), 1),
                    (3, -1) => (4i64.pow(power), 3i64.pow(power + 1)),
                    _ => unreachable!(),
                };
                assert!(numerator.abs() <= 2_359_296 * denominator);
                assert_eq!(59_049 % denominator, 0);
                fields.copy_from_slice(&[numerator, denominator]);
            }
            let rows = rows.each_ref().map(|row| row.as_slice());
            let picks = linear_picks(&rows, &[9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);
            let job = fixture_job(&source, 5, &picks);
            let pass = format_fields(&expected);
            let used = assert_answer(&job, &pass, Verdict::Pass);
            let mut witness = BuildUsage::default();
            assert_eq!(
                families::witness(&job, fixture_space(), &mut witness).unwrap(),
                history_for(&pass, END_OF_TEXT)
            );
            expected[19] += 1;
            let failed = assert_answer(&job, &format_fields(&expected), Verdict::Fail);
            assert_eq!(failed.check.scalar_visits, used.check.scalar_visits);
            eprintln!("linear extreme {diagonal}/{lower}/{rhs}: {used:?}, witness: {witness:?}");
        }
    }

    #[test]
    fn draws_and_constructive_witnesses_fit_every_band() {
        let registry = shadow_registry();
        for (level, factor) in FACTORS.into_iter().enumerate() {
            let source = shadow_jobs(&registry, 2, level as u8);
            let p = 3 + level;
            let common_output_bound = (30 * p + 20)
                .max(5 * p * p + 2)
                .max(7 * p * (p + 1) / 2 + 5);
            let b4_output_bound = (6 * (2 * p + 1) + 2)
                .max(20 * p + 2)
                .max(48)
                .max(16 * p + 9);
            for family in [4, 5] {
                let job = job(&source, family);
                let limits = job.resolved().reservations;
                assert_eq!(job.context().factor() as usize, factor);
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);

                let mut draws = Vec::new();
                let mut input = InputSink::new(limits.input);
                let mut build_usage = StageUsage::default();
                let drawn = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| draws.push(draw));
                    build(&job, &mut streams, &mut input, &mut build_usage).unwrap();
                    streams.usage()
                };
                let expected: Vec<_> = if family == 4 {
                    [(0, 3), (0, 9)]
                        .into_iter()
                        .chain(std::iter::repeat_n((0, 18), 2 * p + 2))
                        .chain((0..2 * p + 1).map(|i| (1, 32 - i as u64)))
                        .collect()
                } else {
                    (0..p)
                        .flat_map(|i| std::iter::repeat_n((0, 6), i).chain([(0, 3)]))
                        .chain(std::iter::repeat_n((0, 18), p))
                        .chain((1..=p as u64).rev().map(|range| (0, range)))
                        .collect()
                };
                let mut word_counts = [0; 2];
                assert_eq!(draws.len(), expected.len());
                for (draw, (stream, range)) in draws.into_iter().zip(expected) {
                    let index = &mut word_counts[stream as usize];
                    assert_eq!(
                        draw,
                        Draw {
                            stream,
                            index: *index,
                            range: Some(range)
                        }
                    );
                    *index += 1;
                }
                assert_eq!(
                    word_counts.map(|count| count as usize),
                    if family == 4 {
                        [2 * p + 4, 2 * p + 1]
                    } else {
                        [p * (p + 1) / 2 + 2 * p, 0]
                    }
                );

                let mut constructed = BuildUsage::default();
                let witness = families::witness(&job, fixture_space(), &mut constructed).unwrap();
                assert_eq!(constructed.draws, drawn);
                assert!(drawn.words <= 256);
                assert!(
                    drawn.swap_entries
                        <= if family == 4 {
                            32.min(2 * (2 * p + 1))
                        } else {
                            p
                        }
                );
                assert_eq!(input.len(), constructed.stage.input_ids);
                assert!(input.len() <= limits.input.ids().min(128 + 4 * p * p));
                assert!(
                    witness.len()
                        <= limits
                            .output_ids
                            .min(b4_output_bound)
                            .min(common_output_bound)
                );
                let mut counters = Counters::default();
                assert_eq!(
                    history::replay(&job, &GRAPHIC, &witness, Verdict::Pass, &mut counters),
                    Ok(Verdict::Pass)
                );
                assert_eq!(
                    build_usage.scalar_visits,
                    counters.build.stage.scalar_visits
                );
                for stage in [counters.build.stage, constructed.stage, counters.check] {
                    assert!(stage.arithmetic_cells <= (1 << 16));
                    assert!(stage.scalar_visits <= (1 << 20));
                    assert!(stage.decoded_bytes <= limits.decoded_bytes);
                }
                assert_eq!(counters.check.turns, 1);
                assert_eq!(counters.check.output_ids, witness.len());
                assert_eq!(counters.check.decoded_bytes, witness.len() - 2);
                eprintln!(
                    "family {family} level {level} draws {word_counts:?}: {counters:?}, witness: {constructed:?}"
                );
            }
        }
    }

    #[test]
    fn input_reservation_and_output_and_byte_limits_at_every_band() {
        let registry = shadow_registry();
        for level in 0..=7 {
            let source = shadow_jobs(&registry, 2, level);
            for family in [4, 5] {
                let job = job(&source, family);
                let limits = job.resolved().reservations;
                let (input, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                for input_cap in input.len() - 1..=input.len() + 1 {
                    let fixture = Fixture {
                        source: &source,
                        picks: None,
                        input_cap: Some(input_cap),
                        level: None,
                    };
                    let test_job =
                        Job::validate(&fixture, job.position(), GENERATED_KIND, 0).unwrap();
                    let generated =
                        families::build(&test_job, &mut BuildUsage::default()).map(|(ids, _)| ids);
                    if input_cap < input.len() {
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
                    let mut counters = Counters::default();
                    let expected_len = total.min(limits.output_ids);
                    let verdict = if total > limits.output_ids {
                        Verdict::Fail
                    } else {
                        Verdict::Pass
                    };
                    assert_eq!(
                        history::greedy(&job, &GRAPHIC, |_| Ok(ids.next().unwrap()), &mut counters),
                        Ok((script[..expected_len].to_vec(), verdict))
                    );
                    assert_eq!(
                        ids.next(),
                        (total > limits.output_ids).then_some(END_OF_TEXT)
                    );
                    assert_eq!(counters.check.output_ids, expected_len);
                    if total > limits.output_ids {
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
                let answer_bytes = witness.len() - 2;
                for total in limits.decoded_bytes - 1..=limits.decoded_bytes + 1 {
                    let decoder = GraphicDecoder {
                        thought_bytes: total - answer_bytes,
                    };
                    let verdict = if total > limits.decoded_bytes {
                        Verdict::Fail
                    } else {
                        Verdict::Pass
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(&job, &decoder, &script, verdict, &mut counters),
                        Ok(verdict)
                    );
                    assert_eq!(counters.check.output_ids, script.len());
                    let counted = if total > limits.decoded_bytes {
                        total - answer_bytes
                    } else {
                        total
                    };
                    assert_eq!(counters.check.decoded_bytes, counted);
                }
            }
        }
    }

    #[test]
    fn maximum_order_and_work_counter_boundaries() {
        let source = shadow_jobs(&shadow_registry(), 2, 7);
        for family in [4, 5] {
            let job = job(&source, family);
            for level in [6, 7, 8] {
                let fixture = Fixture {
                    source: &source,
                    picks: None,
                    input_cap: None,
                    level: Some(level),
                };
                let boundary = Job::validate(&fixture, job.position(), GENERATED_KIND, 0).unwrap();
                let built = families::build(&boundary, &mut BuildUsage::default());
                if level <= 7 {
                    assert!(built.is_ok());
                } else {
                    assert!(matches!(built, Err(Error::InvalidRules("algebra level"))));
                }
            }

            let script =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let mut used = Counters::default();
            assert_eq!(
                history::replay(&job, &GRAPHIC, &script, Verdict::Pass, &mut used),
                Ok(Verdict::Pass)
            );
            let limits = WorkLimits::for_family(family);
            let visit_cap = limits.scalar_visits.unwrap();
            let cell_cap = limits.arithmetic_cells.unwrap();
            // Fresh counters are required per attempt, so probe each stage
            // directly with its allowance pre-spent up to the boundary.
            let close = script.iter().position(|&id| id == THINK_CLOSE).unwrap();
            let answer = notation::decode_span(
                &job.context(),
                &GRAPHIC,
                &script[close + 1..script.len() - 1],
                job.resolved().reservations.decoded_bytes,
            )
            .unwrap()
            .unwrap();
            let run = |check: bool, seed: StageUsage| -> (Result<Verdict, RuleJobs>, StageUsage) {
                let mut build_usage = BuildUsage::default();
                if !check {
                    build_usage.stage = seed;
                }
                let attempt = match families::build(&job, &mut build_usage) {
                    Ok((_, attempt)) => attempt,
                    Err(error) => return (Err(error), build_usage.stage),
                };
                if !check {
                    return (Ok(Verdict::Pass), build_usage.stage);
                }
                let mut usage = seed;
                let verdict = attempt
                    .check_turn(TurnInput::Answer(&answer), &mut usage)
                    .map(|turn| match turn {
                        Turn::Pass => Verdict::Pass,
                        _ => Verdict::Fail,
                    });
                (verdict, usage)
            };
            for (check, baseline) in [(false, used.build.stage), (true, used.check)] {
                for total in visit_cap - 1..=visit_cap + 1 {
                    let seed = StageUsage {
                        scalar_visits: total - baseline.scalar_visits,
                        ..StageUsage::default()
                    };
                    let (result, stage) = run(check, seed);
                    if total <= visit_cap {
                        assert_eq!(result, Ok(Verdict::Pass));
                        assert_eq!(stage.scalar_visits, total);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("scalar visit limit")));
                    }
                }
                for total in cell_cap - 1..=cell_cap + 1 {
                    let seed = StageUsage {
                        arithmetic_cells: total,
                        ..StageUsage::default()
                    };
                    let (result, stage) = run(check, seed);
                    if total <= cell_cap {
                        assert_eq!(result, Ok(Verdict::Pass));
                        assert_eq!(stage.arithmetic_cells, total);
                    } else {
                        assert_eq!(result, Err(Error::InvalidRules("arithmetic scratch limit")));
                    }
                }
            }

            for total in limits.words - 1..=limits.words + 1 {
                let mut streams = Streams::new(&job);
                for _ in 0..total - used.build.draws.words {
                    assert_eq!(streams.pick(2, 1), Ok(0));
                }
                let mut input = InputSink::new(job.resolved().reservations.input);
                let built = build(&job, &mut streams, &mut input, &mut StageUsage::default());
                if total <= limits.words {
                    assert!(built.is_ok());
                    assert_eq!(streams.usage().words, total);
                } else {
                    assert!(matches!(
                        built,
                        Err(Error::InvalidRules("generated word limit"))
                    ));
                    assert!(input.is_empty());
                }
            }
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
                let mut out = vec![u32::MAX; count];
                let result = streams.distinct(0, population, &mut out);
                if entries <= cap {
                    assert_eq!(result, Ok(()));
                    assert_eq!(streams.usage().swap_entries, entries);
                } else {
                    assert_eq!(
                        result,
                        Err(Error::InvalidRules("generated swap entry limit"))
                    );
                    assert_eq!(out[count - 1], u32::MAX);
                }
            }
        }
    }

    #[test]
    fn history_and_integer_syntax_reject_malformed_answers() {
        let source = shadow_jobs(&shadow_registry(), 1, 0);
        for family in [4, 5] {
            let job = job(&source, family);
            let witness =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let mut user_stop = witness.clone();
            *user_stop.last_mut().unwrap() = USER;
            assert_eq!(
                history::replay(
                    &job,
                    &GRAPHIC,
                    &user_stop,
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Ok(Verdict::Pass)
            );
            let mut double_close = vec![THINK_CLOSE];
            double_close.extend_from_slice(&witness);
            let mut observation = witness.clone();
            *observation.last_mut().unwrap() = OBSERVATION;
            let no_close = &witness[1..];
            let mut undecodable = witness.clone();
            undecodable.insert(1, 102);
            let mut invalid_utf8 = witness.clone();
            invalid_utf8.insert(0, 101);
            for invalid in [
                &[END_OF_TEXT][..],
                &double_close,
                &observation,
                no_close,
                &undecodable,
                &invalid_utf8,
            ] {
                assert_eq!(
                    history::replay(
                        &job,
                        &GRAPHIC,
                        invalid,
                        Verdict::Fail,
                        &mut Counters::default()
                    ),
                    Ok(Verdict::Fail)
                );
            }
            assert_eq!(
                history::replay(
                    &job,
                    &GRAPHIC,
                    &witness[..witness.len() - 1],
                    Verdict::Fail,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
            let mut extended = witness.clone();
            extended.push(0);
            assert_eq!(
                history::replay(
                    &job,
                    &GRAPHIC,
                    &extended,
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Err(Error::InvalidCommitment("extended generated history"))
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

            let answer = GRAPHIC
                .decode_span(&witness[1..witness.len() - 1], usize::MAX)
                .unwrap();
            let (_, rest) = answer.split_once(',').unwrap();
            for invalid in [
                "+1",
                "-0",
                "00",
                "9223372036854775808",
                "-9223372036854775809",
                "",
                " 1",
            ] {
                assert_answer(&job, &format!("{invalid},{rest}"), Verdict::Fail);
            }
            assert_answer(&job, &format!("{answer},"), Verdict::Fail);
            assert_answer(&job, &format!("{answer},0"), Verdict::Fail);
        }
    }
}
