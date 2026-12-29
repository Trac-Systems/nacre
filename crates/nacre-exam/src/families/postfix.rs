//! Family 1 generates and checks bounded integer postfix programs.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn, TurnInput,
    math, notation,
};

const MAX_ARITY: usize = 10;
const HIDDEN_PAIRS: usize = 6;
const MAX_TESTS: usize = 2 * MAX_ARITY - 1 + 2 * HIDDEN_PAIRS;
const MAX_INSTRUCTIONS: usize = 256;
const MAX_DEPTH: usize = 64;
const MAX_EXECUTIONS: u32 = (MAX_TESTS * MAX_INSTRUCTIONS) as u32;

#[derive(Clone, Copy, Default)]
struct Example {
    arguments: [i32; MAX_ARITY],
    expected: i64,
}

struct Coefficients {
    constant: i64,
    linear: [i64; MAX_ARITY],
    adjacent: [i64; MAX_ARITY - 2],
}

impl Coefficients {
    fn value(&self, arguments: &[i32]) -> i64 {
        // The sum of absolute terms is below i32::MAX at every generated test.
        let mut value = self.constant;
        for (&coefficient, &argument) in self.linear.iter().zip(arguments) {
            value += coefficient * i64::from(argument);
        }
        for (&coefficient, pair) in self.adjacent.iter().zip(arguments[1..].windows(2)) {
            value += coefficient * i64::from(pair[0]) * i64::from(pair[1]);
        }
        value
    }
}

pub(super) struct State {
    arity: usize,
    examples: Vec<Example>,
    #[cfg(test)]
    coefficients: Coefficients,
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let arity = 3 + usize::from(context.level());
    if arity > MAX_ARITY {
        return Err(Error::InvalidRules("program level"));
    }
    let shown_count = 2 * arity - 1;
    let test_count = shown_count + 2 * HIDDEN_PAIRS;
    // One visit per reference term, including the constant, on each test.
    math::record_work(&context, usage, 0, (test_count * shown_count) as u32)?;

    let mut coefficients = Coefficients {
        constant: streams.s(0, 999_999)?,
        linear: [0; MAX_ARITY],
        adjacent: [0; MAX_ARITY - 2],
    };
    for coefficient in &mut coefficients.linear[..arity] {
        *coefficient = streams.s(0, 9_999)?;
    }
    for coefficient in &mut coefficients.adjacent[..arity - 2] {
        *coefficient = streams.s(0, 9_999)?;
    }

    let mut examples = vec![Example::default(); test_count];
    for (index, example) in examples[..shown_count].iter_mut().enumerate().skip(1) {
        if index <= arity {
            example.arguments[index - 1] = 1;
        } else {
            let adjacent = index - arity;
            example.arguments[adjacent..=adjacent + 1].fill(1);
        }
    }

    let mut first_coordinates = [0; HIDDEN_PAIRS];
    streams.distinct(1, 32_768, &mut first_coordinates)?;
    let (pairs, _) = examples[shown_count..].as_chunks_mut::<2>();
    for ([first_test, shifted_test], first) in pairs.iter_mut().zip(first_coordinates) {
        first_test.arguments[0] = first as i32 + 2;
        for argument in &mut first_test.arguments[1..arity] {
            *argument = streams.s(2, 32)? as i32;
        }
        *shifted_test = *first_test;
        shifted_test.arguments[0] += 131_072;
    }
    for example in &mut examples {
        example.expected = coefficients.value(&example.arguments[..arity]);
    }

    let fields =
        std::iter::once(arity as i64).chain(examples[..shown_count].iter().flat_map(|example| {
            example.arguments[..arity]
                .iter()
                .copied()
                .map(i64::from)
                .chain(std::iter::once(example.expected))
        }));
    notation::prompt(job, fields, input)?;

    Ok(State {
        arity,
        examples,
        #[cfg(test)]
        coefficients,
    })
}

#[derive(Clone, Copy)]
enum Value {
    Integer(i32),
    Boolean(bool),
}

impl Value {
    fn integer(self) -> Option<i32> {
        match self {
            Self::Integer(value) => Some(value),
            Self::Boolean(_) => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Instruction {
    Literal(i32),
    Argument(usize),
    Add,
    Subtract,
    Multiply,
    Equal,
    Less,
    Select,
}

impl Instruction {
    fn parse<R: JobSource>(
        job: &JobContext<'_, R>,
        token: &str,
        arity: usize,
    ) -> Result<Option<Self>, R> {
        let operator = match token {
            "+" => Self::Add,
            "-" => Self::Subtract,
            "*" => Self::Multiply,
            "==" => Self::Equal,
            "<" => Self::Less,
            "sel" => Self::Select,
            _ => {
                let mut field = [0];
                if let Some(index) = token.strip_prefix('$') {
                    if !notation::integer_list(job, index, &mut field)? {
                        return Ok(None);
                    }
                    return Ok(usize::try_from(field[0])
                        .ok()
                        .filter(|&index| index < arity)
                        .map(Self::Argument));
                }
                if !notation::integer_list(job, token, &mut field)? {
                    return Ok(None);
                }
                return Ok(i32::try_from(field[0]).ok().map(Self::Literal));
            }
        };
        Ok(Some(operator))
    }

    fn result(self, arguments: &[i32], stack: &mut Vec<Value>) -> Option<Value> {
        match self {
            Self::Literal(value) => Some(Value::Integer(value)),
            Self::Argument(index) => Some(Value::Integer(arguments[index])),
            Self::Select => {
                let otherwise = stack.pop()?;
                let when_true = stack.pop()?;
                let Value::Boolean(condition) = stack.pop()? else {
                    return None;
                };
                match (when_true, otherwise) {
                    (Value::Integer(_), Value::Integer(_))
                    | (Value::Boolean(_), Value::Boolean(_)) => {
                        Some(if condition { when_true } else { otherwise })
                    }
                    _ => None,
                }
            }
            operation => {
                let right = i64::from(stack.pop()?.integer()?);
                let left = i64::from(stack.pop()?.integer()?);
                let result = match operation {
                    Self::Add => left + right,
                    Self::Subtract => left - right,
                    Self::Multiply => left * right,
                    Self::Equal => return Some(Value::Boolean(left == right)),
                    Self::Less => return Some(Value::Boolean(left < right)),
                    _ => unreachable!("push and selection handled separately"),
                };
                i32::try_from(result).ok().map(Value::Integer)
            }
        }
    }
}

fn evaluate<R: JobSource>(
    program: &[Instruction],
    arguments: &[i32],
    stack: &mut Vec<Value>,
    visit_limit: u32,
    usage: &mut StageUsage,
) -> Result<Option<i32>, R> {
    stack.clear();
    for &instruction in program {
        if usage.scalar_visits >= visit_limit {
            return Err(Error::InvalidRules("program instruction execution limit"));
        }
        usage.scalar_visits += 1;
        let Some(value) = instruction.result(arguments, stack) else {
            return Ok(None);
        };
        if stack.len() == MAX_DEPTH {
            return Ok(None);
        }
        usage.arithmetic_cells = usage
            .arithmetic_cells
            .max(MAX_INSTRUCTIONS + stack.len() + 1);
        stack.push(value);
    }
    match stack.as_slice() {
        [Value::Integer(value)] => Ok(Some(*value)),
        _ => Ok(None),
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
    if answer.len() > job.reservations().decoded_bytes {
        return Ok(Turn::Fail);
    }
    // The instruction buffer and the single numeric parse slot can be live together.
    math::record_work(job, usage, MAX_INSTRUCTIONS + 1, 0)?;
    let mut program = [Instruction::Literal(0); MAX_INSTRUCTIONS];
    let mut tokens = answer.split(' ');
    let mut length = 0;
    for (slot, token) in program.iter_mut().zip(&mut tokens) {
        math::record_work(job, usage, 0, 1)?;
        let Some(instruction) = Instruction::parse(job, token, state.arity)? else {
            return Ok(Turn::Fail);
        };
        *slot = instruction;
        length += 1;
    }
    if tokens.next().is_some() {
        return Ok(Turn::Fail);
    }

    // The total visit limit includes parsing and the fixed execution allowance.
    let visit_limit = MAX_EXECUTIONS + length as u32;
    let mut stack = Vec::with_capacity(MAX_DEPTH);
    for example in &state.examples {
        let arguments = &example.arguments[..state.arity];
        if evaluate::<R>(
            &program[..length],
            arguments,
            &mut stack,
            visit_limit,
            usage,
        )?
        .map(i64::from)
            != Some(example.expected)
        {
            return Ok(Turn::Fail);
        }
    }
    Ok(Turn::Pass)
}

#[cfg(test)]
impl State {
    fn witness_text(&self) -> String {
        use std::fmt::Write as _;

        let mut text = self.coefficients.constant.to_string();
        for (index, coefficient) in self.coefficients.linear[..self.arity].iter().enumerate() {
            write!(text, " {coefficient} ${index} * +").unwrap();
        }
        for (index, coefficient) in (1..).zip(&self.coefficients.adjacent[..self.arity - 2]) {
            write!(text, " {coefficient} ${index} * ${} * +", index + 1).unwrap();
        }
        text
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
    super::answer_witness(&state.witness_text(), space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use nacre_codec::Hash;
    use nacre_rules::outcome::FamilyNotImplemented;
    use nacre_text::{END_OF_TEXT, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        BuildUsage, Counters, Draw, GENERATED_KIND, InputLimit, ResolvedJob, SpanDecoder, Verdict,
        answer_witness,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    type Pick = (u8, u32, u64, u32);

    struct Prescribed<'a> {
        job: &'a Job<RuleJobs>,
        picks: &'a [Pick],
    }

    impl<'a> JobSource for Prescribed<'a> {
        type Key = &'a [Pick];
        type Refusal = FamilyNotImplemented;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.job.position());
            let job = self.job.resolved();
            Ok(ResolvedJob {
                key: self.picks,
                seed: job.seed,
                family: job.family,
                generator: job.generator,
                level: job.level,
                factor: job.factor,
                ordinal: job.ordinal,
                reservations: job.reservations,
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> Hash {
            panic!("program generation uses picks")
        }

        fn pick(
            key: &Self::Key,
            stream: u8,
            index: u32,
            n: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            let &(_, _, range, pick) = key
                .iter()
                .find(|&&(s, i, _, _)| (s, i) == (stream, index))
                .expect("prescribed pick");
            assert_eq!(range, n);
            Ok(pick)
        }
    }

    fn at_level(level: u8, test: impl FnOnce(&Job<RuleJobs>)) {
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == 1 && band.level() == level)
            .unwrap();
        let ordinal = band.quota() - 1;
        let job = Job::validate(
            &source,
            band.first() + u64::from(ordinal),
            GENERATED_KIND,
            ordinal,
        )
        .unwrap();
        test(&job);
    }

    fn prescribed_job<'a>(source: &Prescribed<'a>) -> Job<Prescribed<'a>> {
        Job::validate(
            source,
            source.job.position(),
            GENERATED_KIND,
            source.job.resolved().ordinal,
        )
        .unwrap()
    }

    fn signed_pick(stream: u8, index: usize, bound: i64, value: i64) -> Pick {
        assert!(value != 0 && value.abs() <= bound);
        (
            stream,
            index as u32,
            (2 * bound) as u64,
            (value + bound - i64::from(value > 0)) as u32,
        )
    }

    fn worked_picks(coefficients: &[i64; 5]) -> Vec<Pick> {
        coefficients
            .iter()
            .enumerate()
            .map(|(index, &value)| {
                signed_pick(0, index, if index == 0 { 999_999 } else { 9_999 }, value)
            })
            .chain((0..6).map(|index| (1, index, 32_768 - u64::from(index), 0)))
            .chain((0..12).map(|index| signed_pick(2, index, 32, 1)))
            .collect()
    }

    const COMPACT_THINKING: u32 = 100;

    #[derive(Default)]
    struct Decoder {
        thinking_bytes: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids == [COMPACT_THINKING] {
                // Supply even a one-over result to exercise the history driver's byte check.
                return Ok(" ".repeat(self.thinking_bytes));
            }
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("fixture byte limit"));
            }
            let space = fixture_space().id();
            ids.iter()
                .map(|&id| match id {
                    0..=93 => Ok(char::from(b'!' + id as u8)),
                    id if id == space => Ok(' '),
                    _ => Err(nacre_text::Error::Invalid("fixture ID")),
                })
                .collect()
        }
    }

    fn replay_answer<R: JobSource>(job: &Job<R>, answer: &str, verdict: Verdict) -> StageUsage
    where
        R::Refusal: std::fmt::Debug,
    {
        let ids = answer_witness::<R::Refusal>(answer, fixture_space(), END_OF_TEXT).unwrap();
        let mut counters = Counters::default();
        let result = history::replay(job, &Decoder::default(), &ids, verdict, &mut counters);
        assert!(
            matches!(result, Ok(actual) if actual == verdict),
            "{answer}: {result:?}"
        );
        counters.check
    }

    fn assert_frame(ids: &[u32], text: &str) {
        assert_eq!(&ids[..3], &[154822, 154824, 154827]);
        assert_eq!(&ids[ids.len() - 2..], &[154828, 154841]);
        assert!(
            ids[3..ids.len() - 2]
                .iter()
                .copied()
                .eq(text.bytes().map(|byte| u32::from(byte - b'!')))
        );
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[1]);
    }

    #[test]
    fn worked_examples_render_and_check_through_history() {
        let cases = [
            (
                [1, 1, 1, 1, 1],
                "26,3,0,0,0,1,1,0,0,2,0,1,0,2,0,0,1,2,0,1,1,4",
                "1 $0 + $1 + $2 + $1 $2 * +",
                "1 $0 + $1 + $2 + $1 $2 * + 1 $0 < 1 0 sel +",
            ),
            (
                [-2, 3, -1, 2, -2],
                "26,3,0,0,0,-2,1,0,0,1,0,1,0,-3,0,0,1,0,0,1,1,-3",
                "-2 3 $0 * + $1 - 2 $2 * + 2 $1 * $2 * -",
                "1 1 == -2 3 $0 * + $1 - 2 $2 * + 2 $1 * $2 * - 2147483647 1 + sel",
            ),
            (
                [5, -1, 2, -3, 4],
                "26,3,0,0,0,5,1,0,0,4,0,1,0,7,0,0,1,2,0,1,1,8",
                "5 $0 - 2 $1 * + 3 $2 * - 4 $1 * $2 * +",
                "5 $0 - 2 $1 * + 3 $2 * - 4 $1 * $2 * -",
            ),
        ];
        at_level(0, |job| {
            for (index, (coefficients, input, pass, fail)) in cases.into_iter().enumerate() {
                let picks = worked_picks(&coefficients);
                let job = prescribed_job(&Prescribed { job, picks: &picks });
                let (ids, _) = crate::families::build(&job, &mut BuildUsage::default()).unwrap();
                assert_frame(&ids, input);
                replay_answer(&job, pass, Verdict::Pass);
                let failed = replay_answer(&job, fail, Verdict::Fail);
                if index == 0 {
                    assert_eq!(failed.scalar_visits, 7 * fail.split(' ').count() as u32);
                }
            }
        });
    }

    #[test]
    fn changing_each_witness_instruction_fails() {
        at_level(0, |job| {
            let picks = worked_picks(&[1; 5]);
            let job = prescribed_job(&Prescribed { job, picks: &picks });
            let mut input = InputSink::new(job.resolved().reservations.input);
            let mut streams = Streams::prescribed(&job, &picks).unwrap();
            let state = build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
            let witness = state.witness_text();
            replay_answer(&job, &witness, Verdict::Pass);
            let mut tokens: Vec<_> = witness.split(' ').collect();
            for index in 0..tokens.len() {
                let original = tokens[index];
                tokens[index] = match original {
                    "1" => "2",
                    "$0" => "$1",
                    "$1" => "$2",
                    "$2" => "$0",
                    "+" | "*" => "==",
                    _ => unreachable!("fixture witness instruction"),
                };
                replay_answer(&job, &tokens.join(" "), Verdict::Fail);
                tokens[index] = original;
            }
        });
    }

    #[test]
    fn canonical_literals_and_typed_operations() {
        at_level(0, |job| {
            let witness = seeded_text(job);
            for zero in [
                "2147483647 2147483647 -",
                "-2147483648 -2147483648 -",
                "1 2 - 1 +",
                "1 0 < 7 0 sel",
                "0 1 < 2 3 < 3 2 < sel 0 1 sel",
            ] {
                replay_answer(job, &format!("{zero} {witness} +"), Verdict::Pass);
            }
            for bad in [
                "",
                "00",
                "-0",
                "+1",
                "$-0",
                "$-1",
                "$03",
                "$3",
                "$+0",
                "$",
                "2147483648",
                "-2147483649",
                "9223372036854775808",
                "1,2",
                "dup",
                " 1",
                "1 ",
                "1  1",
                "0 0",
                "0 0 ==",
                "+",
                "1 +",
                "0 0 == 1 +",
                "1 2 3 sel",
                "0 0 == 1 0 0 == sel",
                "2147483647 1 +",
                "-2147483648 1 -",
                "-2147483648 -1 *",
            ] {
                replay_answer(job, bad, Verdict::Fail);
            }
            let eager = format!("0 0 == {witness} 2147483647 1 + sel");
            let failed = replay_answer(job, &eager, Verdict::Fail);
            assert_eq!(
                failed.scalar_visits as usize,
                2 * eager.split(' ').count() - 1
            );

            let mut usage = StageUsage::default();
            let (mut input, mut streams) = (
                InputSink::new(job.resolved().reservations.input),
                Streams::new(job),
            );
            for bad in ["１", "1\t1", "1\n1", "1\u{00a0}1"] {
                let state = build(job, &mut streams, &mut input, &mut usage).unwrap();
                assert!(matches!(
                    check_turn(&job.context(), state, TurnInput::Answer(bad), &mut usage),
                    Ok(Turn::Fail),
                ));
                input = InputSink::new(job.resolved().reservations.input);
                streams = Streams::new(job);
                usage = StageUsage::default();
            }
        });
    }

    fn seeded_text(job: &Job<RuleJobs>) -> String {
        let witness = super::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
        Decoder::default()
            .decode_span(&witness[1..witness.len() - 1], usize::MAX)
            .unwrap()
    }

    fn draw_audit(arity: usize) -> Vec<Draw> {
        (0..2 * arity - 1)
            .map(|index| Draw {
                stream: 0,
                index: index as u32,
                range: Some(if index == 0 { 1_999_998 } else { 19_998 }),
            })
            .chain((0..6).map(|index| Draw {
                stream: 1,
                index,
                range: Some(32_768 - u64::from(index)),
            }))
            .chain((0..6 * (arity - 1)).map(|index| Draw {
                stream: 2,
                index: index as u32,
                range: Some(64),
            }))
            .collect()
    }

    fn extreme_picks(arity: usize) -> Vec<Pick> {
        std::iter::once(signed_pick(0, 0, 999_999, -999_999))
            .chain((1..2 * arity - 1).map(|index| signed_pick(0, index, 9_999, -9_999)))
            .chain((0..6).map(|index| (1, index, 32_768 - u64::from(index), 32_767 - 2 * index)))
            .chain((0..6 * (arity - 1)).map(|index| signed_pick(2, index, 32, 32)))
            .collect()
    }

    #[test]
    fn each_level_matches_the_draw_audit_and_witness_bounds() {
        for (level, factor) in [1, 2, 4, 8, 16, 32, 64, 126].into_iter().enumerate() {
            at_level(level as u8, |job| {
                let arity = 3 + level;
                let reservations = job.resolved().reservations;
                assert_eq!(
                    (
                        reservations.input,
                        reservations.output_ids,
                        reservations.decoded_bytes
                    ),
                    (
                        InputLimit::AtMost(512 * factor),
                        128 * factor,
                        8192 * factor
                    ),
                );
                assert_eq!(reservations.build_work, 134_217_728 * factor as u128);
                assert_eq!(reservations.check_work, reservations.build_work);

                let mut draws = Vec::new();
                let mut input = InputSink::new(reservations.input);
                let mut usage = StageUsage::default();
                let mut streams = Streams::new(job);
                streams.observe_draws(|draw| draws.push(draw));
                let state = build(job, &mut streams, &mut input, &mut usage).unwrap();
                assert_eq!(state.examples.len(), 2 * arity - 1 + 12);
                let observed = streams.usage();
                drop(streams);
                assert_eq!(draws, draw_audit(arity));
                assert_eq!(
                    observed.words as usize,
                    (2 * arity - 1) + 6 + 6 * (arity - 1)
                );
                assert!(observed.swap_entries <= 12);

                let ids = input.into_ids::<FamilyNotImplemented>().unwrap();
                let (dispatched, _) =
                    crate::families::build(job, &mut BuildUsage::default()).unwrap();
                assert_eq!(ids, dispatched);
                assert_eq!(
                    ids[3..5],
                    [
                        15 + (26 + 4 * level as u32) / 10,
                        15 + (26 + 4 * level as u32) % 10
                    ]
                );
                let witness =
                    super::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let mut counters = Counters::default();
                assert_eq!(
                    history::replay(
                        job,
                        &Decoder::default(),
                        &witness,
                        Verdict::Pass,
                        &mut counters
                    ),
                    Ok(Verdict::Pass),
                );
                assert_eq!(counters.build.draws, observed);
                assert_eq!(
                    counters.build.stage.scalar_visits,
                    ((2 * arity - 1) * (2 * arity + 11)) as u32
                );
                assert_eq!(counters.check.turns, 1);

                let picks = extreme_picks(arity);
                let extreme = prescribed_job(&Prescribed { job, picks: &picks });
                let mut extreme_input = InputSink::new(reservations.input);
                let mut extreme_streams = Streams::prescribed(&extreme, &picks).unwrap();
                let extreme_state = build(
                    &extreme,
                    &mut extreme_streams,
                    &mut extreme_input,
                    &mut StageUsage::default(),
                )
                .unwrap();
                assert_eq!(extreme_streams.usage().swap_entries, 12);
                let extreme_witness = extreme_state.witness_text();
                let extreme_check = replay_answer(&extreme, &extreme_witness, Verdict::Pass);
                assert_eq!(extreme_check.arithmetic_cells, MAX_INSTRUCTIONS + 3);
                let expected_max = -999_999
                    - 9_999 * (163_841 + (arity as i64 - 1) * 32 + (arity as i64 - 2) * 32 * 32);
                assert_eq!(extreme_state.examples[2 * arity].expected, expected_max);
                assert_eq!(extreme_state.examples[2 * arity].arguments[0], 163_841);

                let input_bound = 10 + (2 * arity - 1) * (2 * arity + 9);
                let output_bound = 7 + 13 * arity + 18 * (arity - 2) + 2;
                assert!(ids.len() <= input_bound && extreme_input.len() <= input_bound);
                assert!(input_bound <= reservations.input.ids());
                assert!(witness.len() <= output_bound && extreme_check.output_ids <= output_bound);
                assert!(output_bound <= reservations.output_ids);
                assert!(extreme_check.decoded_bytes <= reservations.decoded_bytes);
                assert_eq!(
                    state.witness_text().split(' ').count(),
                    1 + 4 * arity + 6 * (arity - 2)
                );
                eprintln!(
                    "e={level}: draws {}/{}/{}; swaps {}/{}; input {}/{}; witness {}/{}; build visits {}; witness visits {}; check cells {}",
                    2 * arity - 1,
                    6,
                    6 * (arity - 1),
                    observed.swap_entries,
                    extreme_streams.usage().swap_entries,
                    ids.len(),
                    extreme_input.len(),
                    witness.len(),
                    extreme_check.output_ids,
                    usage.scalar_visits,
                    extreme_check.scalar_visits,
                    extreme_check.arithmetic_cells,
                );
            });
        }
    }

    #[test]
    fn trailing_separator_records_parser_scratch() {
        at_level(7, |job| {
            let mut answer = pad_instructions(&seeded_text(job), MAX_INSTRUCTIONS);
            answer.push(' ');
            let usage = replay_answer(job, &answer, Verdict::Fail);
            assert_eq!(usage.arithmetic_cells, MAX_INSTRUCTIONS + 1);
            assert_eq!(usage.scalar_visits as usize, MAX_INSTRUCTIONS);
        });
    }

    fn pad_instructions(witness: &str, count: usize) -> String {
        let mut text = witness.to_owned();
        let mut remaining = count - witness.split(' ').count();
        if remaining % 2 == 1 {
            text.push_str(" 0 0 == 0 0 sel +");
            remaining -= 7;
        }
        text.push_str(&" 0 +".repeat(remaining / 2));
        assert_eq!(text.split(' ').count(), count);
        text
    }

    #[test]
    fn instruction_depth_and_execution_boundaries() {
        at_level(7, |job| {
            let witness = seeded_text(job);
            assert_eq!(replay_answer(job, "", Verdict::Fail).scalar_visits, 0);
            let constant = witness.split(' ').next().unwrap();
            assert_eq!(replay_answer(job, constant, Verdict::Fail).scalar_visits, 3);
            for count in [255, 256, 257] {
                let answer = pad_instructions(&witness, count);
                let verdict = if count <= MAX_INSTRUCTIONS {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                };
                let expected_visits = if verdict == Verdict::Pass {
                    count * (1 + MAX_TESTS)
                } else {
                    MAX_INSTRUCTIONS
                };
                assert_eq!(
                    replay_answer(job, &answer, verdict).scalar_visits as usize,
                    expected_visits
                );
            }
            for depth in [63, 64, 65] {
                let answer = format!(
                    "{}{}{witness} +",
                    "0 ".repeat(depth),
                    "+ ".repeat(depth - 1)
                );
                let verdict = if depth <= MAX_DEPTH {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                };
                assert_eq!(
                    replay_answer(job, &answer, verdict).arithmetic_cells,
                    MAX_INSTRUCTIONS + depth.min(MAX_DEPTH)
                );
            }

            let state = build(
                job,
                &mut Streams::new(job),
                &mut InputSink::new(job.resolved().reservations.input),
                &mut StageUsage::default(),
            )
            .unwrap();
            let last_argument = state.examples.last().unwrap().arguments[0];
            let late_failure = format!("{witness} $0 {last_argument} == 1 0 sel +");
            let answer = pad_instructions(&late_failure, MAX_INSTRUCTIONS);
            assert_eq!(
                replay_answer(job, &answer, Verdict::Fail).scalar_visits,
                MAX_EXECUTIONS + MAX_INSTRUCTIONS as u32
            );

            let mut stack = Vec::with_capacity(MAX_DEPTH);
            for visits in MAX_EXECUTIONS - 1..=MAX_EXECUTIONS + 1 {
                let mut usage = StageUsage {
                    scalar_visits: visits,
                    ..StageUsage::default()
                };
                let result = evaluate::<RuleJobs>(
                    &[Instruction::Literal(0)],
                    &[],
                    &mut stack,
                    MAX_EXECUTIONS,
                    &mut usage,
                );
                if visits < MAX_EXECUTIONS {
                    assert_eq!(result, Ok(Some(0)));
                    assert_eq!(usage.scalar_visits, MAX_EXECUTIONS);
                } else {
                    assert_eq!(
                        result,
                        Err(Error::InvalidRules("program instruction execution limit"))
                    );
                    assert_eq!(usage.scalar_visits, visits);
                }
            }
        });
    }

    #[test]
    fn reservation_and_decoded_byte_boundaries_at_every_level() {
        for level in 0..=7 {
            at_level(level, |job| {
                let reservations = job.resolved().reservations;
                let (ids, _) = crate::families::build(job, &mut BuildUsage::default()).unwrap();
                for limit in ids.len() - 1..=ids.len() + 1 {
                    let mut input = InputSink::new(InputLimit::AtMost(limit));
                    let built = build(
                        job,
                        &mut Streams::new(job),
                        &mut input,
                        &mut StageUsage::default(),
                    );
                    if limit < ids.len() {
                        assert!(matches!(
                            built,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert!(input.is_empty());
                    } else {
                        assert!(built.is_ok());
                        assert_eq!(input.into_ids::<FamilyNotImplemented>().unwrap(), ids);
                    }
                }

                let mut witness =
                    super::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                for stop in [END_OF_TEXT, USER] {
                    *witness.last_mut().unwrap() = stop;
                    for length in reservations.output_ids - 1..=reservations.output_ids + 1 {
                        let mut history = vec![fixture_space().id(); length - witness.len()];
                        history.extend_from_slice(&witness);
                        let mut counters = Counters::default();
                        let result = history::replay(
                            job,
                            &Decoder::default(),
                            &history,
                            Verdict::Pass,
                            &mut counters,
                        );
                        if length <= reservations.output_ids {
                            assert_eq!(result, Ok(Verdict::Pass));
                            assert_eq!(counters.check.output_ids, length);
                        } else {
                            assert_eq!(
                                result,
                                Err(Error::InvalidCommitment("generated history shape"))
                            );
                        }
                    }
                }

                let mut history = vec![COMPACT_THINKING];
                history.extend_from_slice(&witness);
                for bytes in reservations.decoded_bytes - 1..=reservations.decoded_bytes + 1 {
                    let thinking_bytes = bytes - (witness.len() - 2);
                    let decoder = Decoder { thinking_bytes };
                    let verdict = if bytes <= reservations.decoded_bytes {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(job, &decoder, &history, verdict, &mut counters),
                        Ok(verdict)
                    );
                    assert_eq!(
                        counters.check.decoded_bytes,
                        if verdict == Verdict::Pass {
                            bytes
                        } else {
                            thinking_bytes
                        }
                    );
                }
            });
        }
    }

    #[test]
    fn greedy_and_replay_use_the_same_program_history() {
        at_level(0, |job| {
            let (input, _) = crate::families::build(job, &mut BuildUsage::default()).unwrap();
            let witness = super::witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            assert_eq!(witness[0], THINK_CLOSE);
            let mut counters = Counters::default();
            let mut index = 0;
            assert_eq!(
                history::greedy(
                    job,
                    &Decoder::default(),
                    |prefix| {
                        assert_eq!(&prefix[..input.len()], input);
                        assert_eq!(&prefix[input.len()..], &witness[..index]);
                        let id = witness[index];
                        index += 1;
                        Ok(id)
                    },
                    &mut counters,
                ),
                Ok((witness.clone(), Verdict::Pass)),
            );
            let mut replayed = Counters::default();
            assert_eq!(
                history::replay(
                    job,
                    &Decoder::default(),
                    &witness,
                    Verdict::Pass,
                    &mut replayed
                ),
                Ok(Verdict::Pass)
            );
            assert_eq!(replayed, counters);
        });
    }
}
