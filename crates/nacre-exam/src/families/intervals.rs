//! Ordered parse counts, subtraction games and optimal play on a row.

use super::{
    Error, InputSink, Job, JobContext, JobSource, Result, Signed, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};

const PARSING: u64 = 21;
const GAMES: u64 = 24;
const MAX_LEVEL: u8 = 7;
const PROMPT_OVERHEAD: usize = 8;
const BUILD_SCALARS: usize = 4;
const SOLVE_SCALARS: usize = 12;
const ZERO: Signed = Signed::new(false, 0);

enum Problem {
    Parsing {
        symbols: Vec<u32>,
    },
    Games {
        pile: usize,
        moves: Vec<u32>,
        scores: Vec<i64>,
    },
}

pub(super) struct State {
    p: usize,
    problem: Problem,
}

fn input_bound(family: u64, p: usize) -> usize {
    if family == PARSING {
        // Every table entry and terminal has one decimal digit.
        PROMPT_OVERHEAD + 2 * (p * p + p)
    } else {
        let pile_ids = if 10 * p >= 100 { 4 } else { 3 };
        let two_digit_moves = p.min((2 * p).saturating_sub(9));
        PROMPT_OVERHEAD + pile_ids + 6 * p + two_digit_moves
    }
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let context = job.context();
    let family = context.family();
    if job.resolved().generator != 1 || !matches!(family, PARSING | GAMES) {
        return Err(context.refusal());
    }
    if context.level() > MAX_LEVEL {
        return Err(Error::InvalidRules("interval level"));
    }
    if !input.is_empty() || streams.usage() != super::DrawUsage::default() {
        return Err(Error::InvalidRules("interval build must start fresh"));
    }
    let p = 3 + usize::from(context.level());
    if context.reservations().input.ids() < input_bound(family, p) {
        return Err(Error::InvalidRules("scripted input length"));
    }

    let problem = if family == PARSING {
        let words = p * p + p;
        math::record_work(&context, usage, words + BUILD_SCALARS, words as u32)?;
        let symbols = (0..words)
            .map(|_| streams.u(0, p as u64))
            .collect::<Result<Vec<_>, R>>()?;
        notation::prompt(job, symbols.iter().copied().map(i64::from), input)?;
        Problem::Parsing { symbols }
    } else {
        // Include move-buffer initialization and the pass converting offsets.
        math::record_work(
            &context,
            usage,
            2 * p + 1 + BUILD_SCALARS,
            (4 * p + 1) as u32,
        )?;
        let pile = streams.p(0, (10 * p) as u64)? as usize;
        let mut moves = vec![0; p];
        streams.distinct(0, (2 * p) as u64, &mut moves)?;
        for step in &mut moves {
            *step += 1;
        }
        let scores = (0..p)
            .map(|_| streams.s(0, 99))
            .collect::<Result<Vec<_>, R>>()?;
        let fields = [pile as i64]
            .into_iter()
            .chain(moves.iter().copied().map(i64::from))
            .chain(scores.iter().copied());
        notation::prompt(job, fields, input)?;
        Problem::Games {
            pile,
            moves,
            scores,
        }
    };
    Ok(State { p, problem })
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    // The dispatcher carries the originating context alongside this state.
    let p = state.p;
    let (family, arity, state_cells) = match &state.problem {
        Problem::Parsing { symbols } => (PARSING, p, symbols.len()),
        Problem::Games {
            pile,
            moves,
            scores,
        } => (GAMES, pile + 2, 1 + moves.len() + scores.len()),
    };
    if job.family() != family || 3 + usize::from(job.level()) != p {
        return Err(Error::InvalidRules("interval state context"));
    }
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };

    // The trusted arity fixes the destination before any answer bytes are scanned.
    let live_cells = state_cells + arity;
    math::record_work(job, usage, live_cells, arity as u32)?;
    let mut submitted = vec![0; arity];
    if !notation::integer_list(job, answer, &mut submitted)? {
        return Ok(Turn::Fail);
    }

    let correct = match state.problem {
        Problem::Parsing { symbols } => {
            let (productions, terminals) = symbols.split_at(p * p);
            let intervals = p * (p + 1) / 2;
            let splits = p * (p - 1) * (p + 1) / 6;
            let table_cells = p * intervals;
            // Charge initialization, leaves, lengths, all longer intervals,
            // all splits, left-root passes, every ordered pair and comparison.
            let visits = table_cells + (p - 1) + intervals + splits * (1 + p + p * p) + p;
            math::record_work(
                job,
                usage,
                live_cells + table_cells + SOLVE_SCALARS,
                visits as u32,
            )?;

            let counts = parse_counts::<R>(productions, terminals)?;
            let full = interval_offset(p, 0, p);
            let roots = &counts[full..full + p];
            let mut correct = true;
            for (&field, &root_count) in submitted.iter().zip(roots) {
                correct &= field == answer_field::<R>(Signed::new(false, root_count))?;
            }
            correct
        }
        Problem::Games {
            pile,
            moves,
            scores,
        } => {
            let intervals = p * (p + 1) / 2;
            // Charge all initialized cells, including the empty positions, all
            // candidate moves, each row interval and the final comparisons.
            let visits = (pile + 1) + (p + 1) + pile * (1 + p) + p + intervals + arity;
            math::record_work(
                job,
                usage,
                live_cells + (pile + 1) + (p + 1) + SOLVE_SCALARS,
                visits as u32,
            )?;

            let values = pile_values(pile, &moves);
            let (difference, first) = row_value(job, &scores)?;
            let mut correct = true;
            for (&field, &value) in submitted[..pile].iter().zip(&values[1..]) {
                correct &= field == i64::from(value);
            }
            correct &= submitted[pile] == answer_field::<R>(difference)?;
            correct &= submitted[pile + 1] == first as i64;
            correct
        }
    };
    Ok(if correct { Turn::Pass } else { Turn::Fail })
}

// Nonempty intervals are packed by exclusive end, then by start.
fn interval_offset(p: usize, start: usize, end: usize) -> usize {
    p * (end * (end - 1) / 2 + start)
}

fn parse_counts<R: JobSource>(productions: &[u32], terminals: &[u32]) -> Result<Vec<u128>, R> {
    let p = terminals.len();
    let mut counts = vec![0u128; p * p * (p + 1) / 2];
    for (start, &terminal) in terminals.iter().enumerate() {
        counts[interval_offset(p, start, start + 1) + terminal as usize] = 1;
    }
    for len in 2..=p {
        for start in 0..=p - len {
            let end = start + len;
            let destination = interval_offset(p, start, end);
            for split in start + 1..end {
                let left = interval_offset(p, start, split);
                let right = interval_offset(p, split, end);
                for i in 0..p {
                    for j in 0..p {
                        let parent = productions[i * p + j] as usize;
                        let combinations = counts[left + i]
                            .checked_mul(counts[right + j])
                            .ok_or(Error::InvalidRules("parse count product"))?;
                        let cell = &mut counts[destination + parent];
                        *cell = cell
                            .checked_add(combinations)
                            .ok_or(Error::InvalidRules("parse count sum"))?;
                    }
                }
            }
        }
    }
    Ok(counts)
}

fn pile_values(pile: usize, moves: &[u32]) -> Vec<u32> {
    let mut values = vec![0; pile + 1];
    for size in 1..=pile {
        let mut successors = 0u128;
        for &step in moves {
            if let Some(next) = size.checked_sub(step as usize) {
                // At most p distinct values can be present, so the mex is at most p.
                successors |= 1u128 << values[next];
            }
        }
        values[size] = successors.trailing_ones();
    }
    values
}

fn score_key(score: Signed) -> (bool, u128) {
    if score.is_negative() {
        (false, u128::MAX - score.magnitude())
    } else {
        (true, score.magnitude())
    }
}

fn row_value<R: JobSource>(job: &JobContext<'_, R>, scores: &[i64]) -> Result<(Signed, usize), R> {
    let p = scores.len();
    let mut differences = vec![ZERO; p + 1];
    let mut first = 0;
    for len in 1..=p {
        for start in 0..=p - len {
            let end = start + len - 1;
            // The entries to the right still describe the previous length.
            let after_left = differences[start + 1];
            let after_right = differences[start];
            let left = math::add(
                job,
                Signed::new(scores[start] < 0, u128::from(scores[start].unsigned_abs())),
                Signed::new(!after_left.is_negative(), after_left.magnitude()),
            )?;
            let right = math::add(
                job,
                Signed::new(scores[end] < 0, u128::from(scores[end].unsigned_abs())),
                Signed::new(!after_right.is_negative(), after_right.magnitude()),
            )?;
            if score_key(left) >= score_key(right) {
                differences[start] = left;
            } else {
                differences[start] = right;
                if len == p {
                    first = end;
                }
            }
        }
    }
    Ok((differences[0], first))
}

fn answer_field<R: JobSource>(value: Signed) -> Result<i64, R> {
    i64::try_from(value).map_err(|_| Error::InvalidRules("interval answer field"))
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
    let fields = witness_fields(&job.context(), &state, &mut usage.stage)?;
    super::answer_witness(&join_fields(&fields), space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
fn join_fields(fields: &[i64]) -> String {
    fields
        .iter()
        .map(i64::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
fn witness_fields<R: JobSource>(
    job: &JobContext<'_, R>,
    state: &State,
    usage: &mut StageUsage,
) -> Result<Vec<i64>, R> {
    const STACK_SIZE: usize = 3 + MAX_LEVEL as usize;

    struct Shapes<'a> {
        productions: &'a [u32],
        terminals: &'a [u32],
        roots: Vec<i64>,
    }

    impl Shapes<'_> {
        // Enumerate postfix tree shapes by either emitting a leaf or joining
        // the top two roots. A shape with p leaves and one root is complete.
        fn enumerate<R: JobSource>(
            &mut self,
            job: &JobContext<'_, R>,
            usage: &mut StageUsage,
            mut stack: [u32; STACK_SIZE],
            leaves: usize,
            depth: usize,
        ) -> Result<(), R> {
            math::record_work(job, usage, 0, 1)?;
            let p = self.terminals.len();
            if leaves == p && depth == 1 {
                self.roots[stack[0] as usize] += 1;
                return Ok(());
            }
            if leaves < p {
                stack[depth] = self.terminals[leaves];
                self.enumerate(job, usage, stack, leaves + 1, depth + 1)?;
            }
            if depth >= 2 {
                let left = stack[depth - 2] as usize;
                let right = stack[depth - 1] as usize;
                stack[depth - 2] = self.productions[p * left + right];
                self.enumerate(job, usage, stack, leaves, depth - 1)?;
            }
            Ok(())
        }
    }

    // Independent minimax keeps scores in the first player's perspective.
    fn minimax(scores: &[i64], first_turn: bool) -> i64 {
        if scores.is_empty() {
            return 0;
        }
        let last = scores.len() - 1;
        if first_turn {
            (scores[0] + minimax(&scores[1..], false))
                .max(scores[last] + minimax(&scores[..last], false))
        } else {
            (minimax(&scores[1..], true) - scores[0])
                .min(minimax(&scores[..last], true) - scores[last])
        }
    }

    let p = state.p;
    match &state.problem {
        Problem::Parsing { symbols } => {
            // At depth 2p, reserve one stack and eight scalars per frame.
            math::record_work(
                job,
                usage,
                symbols.len() + p + 2 * p * (STACK_SIZE + 8),
                p as u32,
            )?;
            let (productions, terminals) = symbols.split_at(p * p);
            let mut shapes = Shapes {
                productions,
                terminals,
                roots: vec![0; p],
            };
            shapes.enumerate(job, usage, [0; STACK_SIZE], 0, 0)?;
            Ok(shapes.roots)
        }
        Problem::Games {
            pile,
            moves,
            scores,
        } => {
            let pile_visits = 3 + pile * (2 + (p + 1) * (1 + p));
            let board_visits = (1 << (p + 1)) - 1;
            let cells = 2 * p + 1 + pile + 3 + 8 * (p + 1);
            math::record_work(job, usage, cells, (pile_visits + board_visits) as u32)?;
            let mut values = Vec::with_capacity(pile + 3);
            values.push(0);
            for size in 1..=*pile {
                // Search for an unattainable value directly from the move list.
                let missing = (0..=p as i64)
                    .find(|&candidate| {
                        moves.iter().all(|&step| {
                            size.checked_sub(step as usize)
                                .is_none_or(|next| values[next] != candidate)
                        })
                    })
                    .ok_or(Error::InvalidRules("game witness mex"))?;
                values.push(missing);
            }
            let left = scores[0] + minimax(&scores[1..], false);
            let right = scores[p - 1] + minimax(&scores[..p - 1], false);
            values.remove(0);
            values.extend([
                left.max(right),
                if left >= right { 0 } else { (p - 1) as i64 },
            ]);
            Ok(values)
        }
    }
}

#[cfg(test)]
mod tests {
    use nacre_rules::{
        ParameterTable,
        outcome::{OutcomeDraw, Plan},
    };
    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, USER};

    use super::*;
    use crate::families::{
        self, BuildUsage, Counters, Draw, DrawUsage, GENERATED_KIND, InputLimit, ResolvedJob,
        SpanDecoder, Verdict, WorkLimits,
        api::test_support::{RuleJobs, base_receipt, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FAMILIES: [u64; 2] = [PARSING, GAMES];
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

    fn ranges(family: u64, p: usize) -> Vec<u64> {
        if family == PARSING {
            vec![p as u64; p * p + p]
        } else {
            [10 * p as u64]
                .into_iter()
                .chain((p as u64 + 1..=2 * p as u64).rev())
                .chain(std::iter::repeat_n(198, p))
                .collect()
        }
    }

    struct Scripted {
        template: Job<RuleJobs>,
        picks: Vec<(u64, u32)>,
        input: InputLimit,
    }

    impl JobSource for Scripted {
        type Key = Vec<(u64, u32)>;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            assert_eq!(position, self.template.position());
            let job = self.template.resolved();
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
            panic!("interval jobs draw picks")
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

    fn values(text: &str) -> Vec<i64> {
        text.split(',')
            .map(|field| field.parse().unwrap())
            .collect()
    }

    fn picks(family: u64, p: usize, operands: &[i64]) -> Vec<(u64, u32)> {
        let offsets = if family == PARSING {
            operands
                .iter()
                .map(|&field| field as u32)
                .collect::<Vec<_>>()
        } else {
            let mut offsets = vec![operands[0] as u32 - 1];
            let mut permutation: Vec<_> = (1..=2 * p as i64).collect();
            for (slot, &step) in operands[1..=p].iter().enumerate() {
                let offset = permutation[slot..].iter().position(|&x| x == step).unwrap();
                permutation.swap(slot, slot + offset);
                offsets.push(offset as u32);
            }
            offsets.extend(
                operands[p + 1..]
                    .iter()
                    .map(|&score| (score + 99 - i64::from(score > 0)) as u32),
            );
            offsets
        };
        let populations = ranges(family, p);
        assert_eq!(populations.len(), offsets.len());
        populations.into_iter().zip(offsets).collect()
    }

    fn scripted(family: u64, level: u8, operands: &[i64], input: Option<usize>) -> Job<Scripted> {
        let template = band_job(family, level);
        let position = template.position();
        let input = input.map_or(template.resolved().reservations.input, InputLimit::AtMost);
        Job::validate(
            &Scripted {
                template,
                picks: picks(family, 3 + usize::from(level), operands),
                input,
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
                    96 => Ok(0xa9),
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

    fn fixture_frame(payload: &str) -> Vec<u32> {
        [154822, 154824, 154827]
            .into_iter()
            .chain(payload.bytes().map(|byte| u32::from(byte - 33)))
            .chain([154828, 154841])
            .collect()
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[21, 24]);
    }

    #[test]
    fn worked_examples_render_and_grade_exactly() {
        for (family, input, pass, fail) in [
            (PARSING, "236,0,0,0,0,0,0,0,0,0,0,1,2", "2,0,0", "1,0,0"),
            (PARSING, "236,0,2,1,1,0,2,2,1,0,0,1,1", "1,1,0", "0,2,0"),
            (PARSING, "236,0,1,2,1,2,0,2,0,1,2,1,2", "0,0,2", "0,1,1"),
            (GAMES, "260,5,1,2,3,1,2,3", "1,2,3,0,1,2,2", "1,2,3,0,1,2,0"),
            (
                GAMES,
                "260,6,2,4,6,-1,-5,-1",
                "0,1,1,2,2,3,-5,0",
                "0,1,1,2,2,3,-5,2",
            ),
            (
                GAMES,
                "260,7,1,3,4,5,-2,1",
                "1,0,1,2,3,2,0,2,0",
                "1,0,1,2,3,2,1,2,0",
            ),
        ] {
            let job = scripted(family, 0, &values(input)[1..], None);
            let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
            assert_eq!(frame, fixture_frame(input));
            assert_eq!(
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap(),
                spell(pass, END_OF_TEXT)
            );
            replay(&job, &spell(pass, END_OF_TEXT), Verdict::Pass);
            replay(&job, &spell(pass, USER), Verdict::Pass);
            replay(&job, &spell(fail, END_OF_TEXT), Verdict::Fail);
        }
    }

    fn largest_operands(family: u64, p: usize) -> Vec<i64> {
        if family == PARSING {
            vec![p as i64 - 1; p * p + p]
        } else {
            [10 * p as i64]
                .into_iter()
                .chain(p as i64 + 1..=2 * p as i64)
                .chain(std::iter::repeat_n(-99, p))
                .collect()
        }
    }

    fn check_field_mutations(job: &Job<Scripted>, fields: &[i64]) -> Counters {
        let passed = replay(
            job,
            &spell(&join_fields(fields), END_OF_TEXT),
            Verdict::Pass,
        );
        for index in 0..fields.len() {
            let mut wrong = fields.to_vec();
            wrong[index] += 1;
            let counter = replay(
                job,
                &spell(&join_fields(&wrong), END_OF_TEXT),
                Verdict::Fail,
            );
            assert_eq!(counter.check.scalar_visits, passed.check.scalar_visits);
            assert_eq!(
                counter.check.arithmetic_cells,
                passed.check.arithmetic_cells
            );
        }
        passed
    }

    #[test]
    fn largest_cases_reject_a_mutation_at_every_answer_position() {
        let p = 10;
        let parse_job = scripted(PARSING, 7, &largest_operands(PARSING, p), None);
        let mut expected = vec![0; p];
        expected[9] = 4862;
        let parse_peak = check_field_mutations(&parse_job, &expected);
        eprintln!(
            "ID 21 e=7 extreme: input {} output {} bytes {}, check visits/cells {}/{}",
            parse_peak.check.input_ids,
            parse_peak.check.output_ids,
            parse_peak.check.decoded_bytes,
            parse_peak.check.scalar_visits,
            parse_peak.check.arithmetic_cells,
        );

        let operands = largest_operands(GAMES, p);
        let game_job = scripted(GAMES, 7, &operands, None);
        let mut usage = BuildUsage::default();
        let answer = families::witness(&game_job, fixture_space(), &mut usage).unwrap();
        let pass = Decoder::default()
            .decode_span(&answer[1..answer.len() - 1], 502)
            .unwrap();
        let expected = values(&pass);
        assert_eq!(&expected[..11], &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(&expected[100..], &[0, 0]);
        assert_eq!(usage.draws.swap_entries, 20);
        let game_peak = check_field_mutations(&game_job, &expected);
        let mut tied_end = expected.clone();
        tied_end[101] = 9;
        let tied_end = replay(
            &game_job,
            &spell(&join_fields(&tied_end), END_OF_TEXT),
            Verdict::Fail,
        );
        assert_eq!(tied_end.check, game_peak.check);
        assert_eq!(usage.stage.scalar_visits, 14_391);
        assert_eq!(usage.stage.arithmetic_cells, 212);
        eprintln!(
            "ID 24 e=7 extreme: input {} output {} bytes {}, check visits/cells {}/{}",
            game_peak.check.input_ids,
            game_peak.check.output_ids,
            game_peak.check.decoded_bytes,
            game_peak.check.scalar_visits,
            game_peak.check.arithmetic_cells,
        );

        let mut alternating = operands;
        for score in alternating[p + 1..].iter_mut().step_by(2) {
            *score = 99;
        }
        let game_job = scripted(GAMES, 7, &alternating, None);
        let mut expected = expected;
        expected[100] = 990;
        let alternating = spell(&join_fields(&expected), END_OF_TEXT);
        assert_eq!(
            families::witness(&game_job, fixture_space(), &mut BuildUsage::default()).unwrap(),
            alternating
        );
        let alternating_peak = replay(&game_job, &alternating, Verdict::Pass);
        eprintln!(
            "ID 24 e=7 alternating: input {} output {} bytes {}",
            alternating_peak.check.input_ids,
            alternating_peak.check.output_ids,
            alternating_peak.check.decoded_bytes,
        );
    }

    #[test]
    fn exact_draw_trace_and_witness_bounds_hold_at_every_band() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = 3 + usize::from(level);
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                assert_eq!(
                    limits,
                    families::Reservations {
                        input: InputLimit::AtMost(512 * factor),
                        output_ids: 128 * factor,
                        decoded_bytes: 8192 * factor,
                        build_work: 134_217_728 * factor as u128,
                        check_work: 134_217_728 * factor as u128,
                    }
                );

                let mut trace = Vec::new();
                let mut input = InputSink::new(limits.input);
                let mut stage = StageUsage::default();
                let draws = {
                    let mut streams = Streams::new(&job);
                    streams.observe_draws(|draw| trace.push(draw));
                    build(&job, &mut streams, &mut input, &mut stage).unwrap();
                    streams.usage()
                };
                let expected: Vec<_> = ranges(family, p)
                    .into_iter()
                    .enumerate()
                    .map(|(index, population)| Draw {
                        stream: 0,
                        index: index as u32,
                        range: Some(population),
                    })
                    .collect();
                assert_eq!(trace, expected, "family {family}, band {level}");
                let (words, swaps, build_cells, build_visits, output_bound) = if family == PARSING {
                    let words = p * p + p;
                    (words, 0, words + 4, words, 5 * p + 1)
                } else {
                    (2 * p + 1, 2 * p, 2 * p + 5, 4 * p + 1, 30 * p + 8)
                };
                assert_eq!(draws.words as usize, words);
                assert!(draws.swap_entries <= swaps);
                assert_eq!(stage.arithmetic_cells, build_cells);
                assert_eq!(stage.scalar_visits as usize, build_visits);

                let mut construction = BuildUsage::default();
                let answer = families::witness(&job, fixture_space(), &mut construction).unwrap();
                let counters = replay(&job, &answer, Verdict::Pass);
                assert_eq!(construction.draws, draws);
                assert_eq!(counters.build.draws, draws);
                assert_eq!(counters.check.turns, 1);
                assert_eq!(counters.check.output_ids, answer.len());
                assert_eq!(counters.check.decoded_bytes, answer.len() - 2);
                assert_eq!(counters.check.input_ids, input.len());
                assert_eq!(counters.build.stage.input_ids, input.len());
                assert_eq!(construction.stage.input_ids, input.len());
                assert!(
                    input.len()
                        <= input_bound(family, p)
                            .min(128 + 4 * p * p)
                            .min(limits.input.ids())
                );
                let common = (30 * p + 20)
                    .max(5 * p * p + 2)
                    .max(7 * p * (p + 1) / 2 + 5);
                let group = if family == PARSING {
                    36.max(9 * (p + 2) + 2).max(8 + 21 * p)
                } else {
                    (30 * p + 12).max(8 * (2 * p + 1) + 2).max(5 * p * p + 2)
                };
                assert!(answer.len() <= output_bound.min(group).min(common).min(limits.output_ids));
                assert!(counters.check.decoded_bytes <= limits.decoded_bytes);

                let intervals = p * (p + 1) / 2;
                let splits = p * (p - 1) * (p + 1) / 6;
                let (check_cells, check_visits) = if family == PARSING {
                    (
                        words + p + p * intervals + 12,
                        p * intervals + (p - 1) + intervals + splits * (1 + p + p * p) + 2 * p,
                    )
                } else {
                    let pile = 10 * p;
                    (
                        words + (pile + 2) + pile + 1 + p + 1 + 12,
                        (pile + 1) + (p + 1) + pile * (1 + p) + p + intervals + 2 * (pile + 2),
                    )
                };
                assert!(counters.check.arithmetic_cells <= check_cells);
                assert!(counters.check.scalar_visits as usize <= check_visits);
                if family == PARSING {
                    assert_eq!(counters.check.arithmetic_cells, check_cells);
                    assert_eq!(counters.check.scalar_visits as usize, check_visits);
                }
                eprintln!(
                    "ID {family} e={level}: words {} swaps {}, input {} output {} bytes {}, build visits/cells {}/{}, check visits/cells {}/{}, witness visits/cells {}/{}",
                    draws.words,
                    draws.swap_entries,
                    input.len(),
                    answer.len(),
                    counters.check.decoded_bytes,
                    stage.scalar_visits,
                    stage.arithmetic_cells,
                    counters.check.scalar_visits,
                    counters.check.arithmetic_cells,
                    construction.stage.scalar_visits,
                    construction.stage.arithmetic_cells,
                );
            }
        }
    }

    #[test]
    fn input_limits_and_fresh_build_at_every_band() {
        for family in FAMILIES {
            for (level, factor) in (0..=7).zip(FACTORS) {
                let p = 3 + usize::from(level);
                let operands = largest_operands(family, p);
                let job = scripted(family, level, &operands, None);
                let (frame, _) = families::build(&job, &mut BuildUsage::default()).unwrap();
                assert_eq!(frame.len(), input_bound(family, p));
                let cap = 512 * factor;
                assert_eq!(job.resolved().reservations.input, InputLimit::AtMost(cap));

                for delta in [-1, 0, 1] {
                    let total = cap.checked_add_signed(delta).unwrap();
                    let mut sink = InputSink::new(InputLimit::AtMost(cap));
                    sink.extend::<()>(&frame).unwrap();
                    let appended = sink.extend::<()>(&vec![0; total - frame.len()]);
                    if delta <= 0 {
                        assert_eq!(appended, Ok(()));
                        assert_eq!(sink.len(), total);
                    } else {
                        assert_eq!(appended, Err(Error::InvalidRules("scripted input length")));
                        assert_eq!(sink.into_ids::<()>().unwrap(), frame);
                    }

                    let tight = frame.len().checked_add_signed(delta).unwrap();
                    let bounded = scripted(family, level, &operands, Some(tight));
                    let mut usage = BuildUsage::default();
                    let built = families::build(&bounded, &mut usage);
                    if delta < 0 {
                        assert!(matches!(
                            built,
                            Err(Error::InvalidRules("scripted input length"))
                        ));
                        assert_eq!(usage, BuildUsage::default());
                    } else {
                        assert_eq!(built.unwrap().0, frame);
                    }
                }

                let mut streams = Streams::new(&job);
                let mut input = InputSink::new(job.resolved().reservations.input);
                build(&job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                let measured = streams.usage();
                let mut empty = InputSink::new(job.resolved().reservations.input);
                assert!(matches!(
                    build(&job, &mut streams, &mut empty, &mut StageUsage::default()),
                    Err(Error::InvalidRules("interval build must start fresh"))
                ));
                assert_eq!(streams.usage(), measured);
                assert!(empty.is_empty());
            }
        }
    }

    #[test]
    fn output_and_byte_limits_hold_at_every_band() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = band_job(family, level);
                let limits = job.resolved().reservations;
                let answer =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();

                for delta in [-1, 0, 1] {
                    let length = limits.output_ids.checked_add_signed(delta).unwrap();
                    let mut ids = vec![0; length - answer.len()];
                    ids.extend_from_slice(&answer);
                    let mut scripted = ids.iter().copied();
                    let mut counters = Counters::default();
                    let (generated, verdict) = history::greedy(
                        &job,
                        &Decoder::default(),
                        |_| Ok(scripted.next().expect("Greedy exceeded script")),
                        &mut counters,
                    )
                    .unwrap();
                    assert_eq!(generated, ids[..length.min(limits.output_ids)]);
                    assert_eq!(counters.check.output_ids, generated.len());
                    assert_eq!(counters.check.turns, 1);
                    if delta <= 0 {
                        assert_eq!(verdict, Verdict::Pass);
                        assert_eq!(scripted.next(), None);
                    } else {
                        assert_eq!(verdict, Verdict::Fail);
                        assert_eq!(scripted.next(), Some(END_OF_TEXT));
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

                    let total = limits.decoded_bytes.checked_add_signed(delta).unwrap();
                    let decoder = Decoder {
                        thinking_bytes: total - (answer.len() - 2),
                    };
                    let ids: Vec<_> = [94].into_iter().chain(answer.iter().copied()).collect();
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
                            total
                        } else {
                            decoder.thinking_bytes
                        }
                    );
                }
            }
        }
    }

    #[test]
    fn work_reservations_are_checked_before_draws_at_every_band() {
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
            for family in FAMILIES {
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
                            "ID {family}, e={level}, {reservation:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn word_swap_cell_and_visit_limits_hold_at_every_band() {
        for family in FAMILIES {
            for level in 0..=7 {
                let job = band_job(family, level);
                let ids =
                    families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let baseline = replay(&job, &ids, Verdict::Pass);
                let answer = Decoder::default()
                    .decode_span(&ids[1..ids.len() - 1], 502)
                    .unwrap();
                let limits = WorkLimits::for_family(family);
                let visits = limits.scalar_visits.unwrap();
                let cells = limits.arithmetic_cells.unwrap();

                for delta in [-1, 0, 1] {
                    let words = limits.words.checked_add_signed(delta).unwrap();
                    let mut streams = Streams::new(&job);
                    let result = (0..words).try_for_each(|_| streams.pick(0, 1).map(|_| ()));
                    assert_eq!(streams.usage().words, words.min(limits.words));
                    assert_eq!(
                        result,
                        if delta <= 0 {
                            Ok(())
                        } else {
                            Err(Error::InvalidRules("generated word limit"))
                        }
                    );

                    let entries = limits
                        .swap_entries
                        .checked_add_signed(delta as isize)
                        .unwrap() as u32;
                    let count = entries.div_ceil(2);
                    // Disjoint swaps cost two entries. Share the first partner for odd totals.
                    let picks: Vec<_> = (0..count)
                        .map(|j| {
                            let partner = count + j.saturating_sub(entries % 2);
                            (0, j, 512 - u64::from(j), partner - j)
                        })
                        .collect();
                    let mut streams = Streams::prescribed(&job, &picks).unwrap();
                    let mut out = vec![u32::MAX; count as usize];
                    let result = streams.distinct(0, 512, &mut out);
                    assert_eq!(streams.usage().words, count);
                    if delta <= 0 {
                        assert_eq!(result, Ok(()));
                        assert_eq!(streams.usage().swap_entries, entries as usize);
                    } else {
                        assert_eq!(
                            result,
                            Err(Error::InvalidRules("generated swap entry limit"))
                        );
                        assert_eq!(streams.usage().swap_entries, limits.swap_entries - 1);
                        assert_eq!(out.last(), Some(&u32::MAX));
                    }

                    let visit_total = visits.checked_add_signed(delta).unwrap();
                    let cell_total = cells.checked_add_signed(delta as isize).unwrap();
                    for (injected_cells, injected_visits) in [
                        (cell_total, 0),
                        (0, visit_total - baseline.build.stage.scalar_visits),
                    ] {
                        let mut stage = StageUsage {
                            arithmetic_cells: injected_cells,
                            scalar_visits: injected_visits,
                            ..StageUsage::default()
                        };
                        let mut input = InputSink::new(job.resolved().reservations.input);
                        let mut streams = Streams::new(&job);
                        let result = build(&job, &mut streams, &mut input, &mut stage);
                        if delta <= 0 {
                            assert!(result.is_ok());
                            assert_eq!(
                                stage.arithmetic_cells,
                                injected_cells.max(baseline.build.stage.arithmetic_cells)
                            );
                            assert_eq!(
                                stage.scalar_visits,
                                injected_visits + baseline.build.stage.scalar_visits
                            );
                        } else {
                            let reason = if injected_cells > cells {
                                "arithmetic scratch limit"
                            } else {
                                "scalar visit limit"
                            };
                            assert!(
                                matches!(result, Err(Error::InvalidRules(error)) if error == reason)
                            );
                            assert_eq!(streams.usage(), DrawUsage::default());
                            assert!(input.is_empty());
                        }
                    }

                    for (injected_cells, injected_visits) in [
                        (cell_total, 0),
                        (0, visit_total - baseline.check.scalar_visits),
                    ] {
                        let mut stage = StageUsage {
                            arithmetic_cells: injected_cells,
                            scalar_visits: injected_visits,
                            ..StageUsage::default()
                        };
                        let result = families::build(&job, &mut BuildUsage::default())
                            .unwrap()
                            .1
                            .check_turn(TurnInput::Answer(&answer), &mut stage);
                        if delta <= 0 {
                            assert!(matches!(result, Ok(Turn::Pass)));
                            assert_eq!(
                                stage.arithmetic_cells,
                                injected_cells.max(baseline.check.arithmetic_cells)
                            );
                            assert_eq!(
                                stage.scalar_visits,
                                injected_visits + baseline.check.scalar_visits
                            );
                        } else {
                            let reason = if injected_cells > cells {
                                "arithmetic scratch limit"
                            } else {
                                "scalar visit limit"
                            };
                            assert!(
                                matches!(result, Err(Error::InvalidRules(error)) if error == reason)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn trailing_separator_charges_parser_scratch_and_visits() {
        for family in FAMILIES {
            let p = 10;
            let job = scripted(family, 7, &largest_operands(family, p), None);
            let mut answer =
                families::witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
            answer.insert(answer.len() - 1, u32::from(b',' - b'!'));
            let usage = replay(&job, &answer, Verdict::Fail).check;
            let (state_cells, arity) = if family == PARSING {
                (p * p + p, p)
            } else {
                (2 * p + 1, 10 * p + 2)
            };
            assert_eq!(usage.arithmetic_cells, state_cells + arity);
            assert_eq!(usage.scalar_visits as usize, arity);
        }
    }

    #[test]
    fn checker_rejects_an_incompatible_context_before_reading_the_answer() {
        for family in FAMILIES {
            let job = band_job(family, 0);
            let other = band_job(family, 1);
            let state = build(
                &job,
                &mut Streams::new(&job),
                &mut InputSink::new(job.resolved().reservations.input),
                &mut StageUsage::default(),
            )
            .unwrap();
            let mut usage = StageUsage::default();
            assert!(matches!(
                check_turn(&other.context(), state, TurnInput::Answer(""), &mut usage),
                Err(Error::InvalidRules("interval state context"))
            ));
            assert_eq!(usage, StageUsage::default());
        }
    }

    #[test]
    fn each_replayed_job_checks_its_own_operands() {
        let first = scripted(PARSING, 0, &[0; 12], None);
        let second = scripted(PARSING, 0, &[1; 12], None);
        let answer = spell("2,0,0", END_OF_TEXT);
        replay(&first, &answer, Verdict::Pass);
        replay(&second, &answer, Verdict::Fail);
        replay(&second, &spell("0,2,0", END_OF_TEXT), Verdict::Pass);

        let first = scripted(GAMES, 0, &[1, 1, 2, 3, 5, 5, 5], None);
        let second = scripted(GAMES, 0, &[1, 2, 3, 4, -5, -5, -5], None);
        let answer = spell("1,5,0", END_OF_TEXT);
        replay(&first, &answer, Verdict::Pass);
        replay(&second, &answer, Verdict::Fail);
        replay(&second, &spell("0,-5,0", END_OF_TEXT), Verdict::Pass);
    }

    #[test]
    fn history_rejects_bad_notation_framing_and_claims() {
        for (job, pass) in [
            (scripted(PARSING, 0, &[0; 12], None), "2,0,0"),
            (scripted(GAMES, 0, &[1, 1, 2, 3, 5, 5, 5], None), "1,5,0"),
        ] {
            let (_, rest) = pass.split_once(',').unwrap();
            let (prefix, _) = pass.rsplit_once(',').unwrap();
            for answer in [
                format!("+{pass}"),
                format!("0{pass}"),
                format!("{prefix},-0"),
                rest.to_owned(),
                format!("{pass},0"),
                format!("{pass} "),
                format!("9223372036854775808,{rest}"),
                format!("-9223372036854775809,{rest}"),
            ] {
                replay(&job, &spell(&answer, END_OF_TEXT), Verdict::Fail);
            }

            let good = spell(pass, END_OF_TEXT);
            let (_, tail) = good.split_first().unwrap();
            let utf8_thinking: Vec<_> = [95, 96].into_iter().chain(good.iter().copied()).collect();
            let utf8_answer: Vec<_> = [THINK_CLOSE, 95, 96]
                .into_iter()
                .chain(tail.iter().copied())
                .collect();
            replay(&job, &utf8_thinking, Verdict::Pass);
            replay(&job, &utf8_answer, Verdict::Fail);
            let extended = good.iter().copied().chain([0]).collect::<Vec<_>>();
            let double_close = [THINK_CLOSE]
                .into_iter()
                .chain(good.iter().copied())
                .collect::<Vec<_>>();
            let invalid_utf8 = [95]
                .into_iter()
                .chain(good.iter().copied())
                .collect::<Vec<_>>();
            let unused = [154856]
                .into_iter()
                .chain(good.iter().copied())
                .collect::<Vec<_>>();
            let mut wrong_stop = good.clone();
            *wrong_stop.last_mut().unwrap() = OBSERVATION;
            for ids in [
                &[END_OF_TEXT][..],
                tail,
                &double_close,
                &invalid_utf8,
                &unused,
                &wrong_stop,
            ] {
                replay(&job, ids, Verdict::Fail);
            }
            for (ids, claim, error) in [
                (
                    &good[..good.len() - 1],
                    Verdict::Fail,
                    "truncated generated history",
                ),
                (&extended, Verdict::Pass, "extended generated history"),
                (&good, Verdict::Fail, "generated verdict"),
            ] {
                assert_eq!(
                    history::replay(
                        &job,
                        &Decoder::default(),
                        ids,
                        claim,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment(error))
                );
            }
        }
    }
}
