//! Family 2: two simulated call paths with per-vertex tickets.

use nacre_codec::List;
use nacre_text::{GENERATION_SUFFIX, RESPONSE_CLOSE, RESPONSE_OPEN};

use super::{
    Error, InputLimit, InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn,
    TurnInput, math, notation,
};
use crate::{Action, Cell, State as GradedState, Value};

const MAX_CALLS: usize = 10;
const MAX_EDGES: usize = 2 * MAX_CALLS;
const MAX_VERTICES: usize = MAX_EDGES + 1;
const FUNCTIONS: usize = 26;
const LABEL_BASE: i32 = 1_000_000;
const LABEL_RANGE: u64 = 9_000_000;
const TICKET_BASE: i32 = 10_000_000;
const TICKET_RANGE: u64 = 90_000_000;
const TICKET_DIGITS: usize = 8;
const REPLY_IDS: usize = 12;
const WITNESS_CALL_IDS: usize = 18;

#[cfg(test)]
use super::{BuildUsage, SpaceId};

struct Edge {
    source: [i32; 2],
    destination: [i32; 2],
    marker_write: Option<i32>,
    reply: Vec<u32>,
}

pub(super) struct State {
    edges: Box<[Option<Edge>; FUNCTIONS]>,
    rules: GradedState,
    current: [i32; 3],
}

fn path_length<E>(level: u8) -> std::result::Result<usize, Error<E>> {
    let calls = 3 + usize::from(level);
    if calls > MAX_CALLS {
        return Err(Error::InvalidRules("simulated call path length"));
    }
    Ok(calls)
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    usage: &mut StageUsage,
) -> Result<State, R> {
    let m = path_length(job.resolved().level)?;
    let limits = job.resolved().reservations;
    if 20 + 50 * m > limits.input.ids()
        || WITNESS_CALL_IDS * m > limits.output_ids
        || (TICKET_DIGITS + 2) * m > limits.decoded_bytes
    {
        return Err(Error::InvalidRules("simulated call reservations"));
    }

    let edge_count = 2 * m;
    let mut labels = [0; MAX_VERTICES];
    let mut functions = [0; MAX_EDGES];
    let mut tickets = [0; MAX_VERTICES - 2];
    let mut order = [0; MAX_EDGES];

    streams.distinct(0, LABEL_RANGE, &mut labels[..=edge_count])?;
    streams.distinct(1, FUNCTIONS as u64, &mut functions[..edge_count])?;
    streams.distinct(2, TICKET_RANGE, &mut tickets[..edge_count - 1])?;
    let goal_path = streams.pick(3, 2)? as usize;
    streams.distinct(4, edge_count as u64, &mut order[..edge_count])?;

    let vertex = |index: usize| {
        let ticket = if index == m || index == edge_count {
            0
        } else {
            // The first terminal consumes no ticket slot.
            TICKET_BASE + tickets[index - usize::from(index > m)] as i32
        };
        [LABEL_BASE + labels[index] as i32, ticket]
    };
    let [root, root_ticket] = vertex(0);
    let goal = vertex((goal_path + 1) * m)[0];
    let initial = [root, root_ticket, 0];
    let state_error = |_| Error::InvalidRules("simulated call state");
    let rules = GradedState {
        initial: List::new(initial.to_vec()).map_err(state_error)?,
        goal: List::new(vec![goal, 0, 0]).map_err(state_error)?,
        protected: 4,
    };

    let mut edges = Box::new(std::array::from_fn(|_| None));
    math::record_work(&job.context(), usage, 0, edge_count as u32)?;
    for (index, &function) in functions[..edge_count].iter().enumerate() {
        let path = index / m;
        let source = if index % m == 0 { 0 } else { index };
        let destination = vertex(index + 1);
        let terminal = destination[1] == 0;
        edges[function as usize] = Some(Edge {
            source: vertex(source),
            destination,
            marker_write: (terminal && path != goal_path).then_some(1),
            reply: if terminal {
                Vec::new()
            } else {
                reply(job, destination[1])?
            },
        });
    }

    let rows = order[..edge_count].iter().flat_map(|&index| {
        let function = functions[index as usize];
        let edge = edges[function as usize]
            .as_ref()
            .expect("each listed function has an edge");
        [edge.source[0], function as i32, edge.destination[0]]
    });
    let fields = [root, root_ticket, goal].into_iter().chain(rows);
    notation::prompt(job, fields.map(i64::from), input)?;
    usage.input_ids = input.len();

    Ok(State {
        edges,
        rules,
        current: initial,
    })
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    mut state: State,
    input: TurnInput<'_>,
    usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let TurnInput::Call(call) = input else {
        return Ok(Turn::Fail);
    };
    let &[letter @ b'a'..=b'z'] = call.name().as_bytes() else {
        return Ok(Turn::Fail);
    };
    let [field] = call.fields() else {
        return Ok(Turn::Fail);
    };
    if field.key.as_str() != "x" || field.value != Value::Integer(state.current[1]) {
        return Ok(Turn::Fail);
    }

    // One function table lookup per checked turn across the entire path.
    if usage.scalar_visits as usize >= path_length(job.level())? {
        return Err(Error::InvalidRules("simulated call lookup limit"));
    }
    math::record_work(job, usage, 0, 1)?;
    let Some(edge) = &mut state.edges[usize::from(letter - b'a')] else {
        return Ok(Turn::Fail);
    };

    let action_error = "simulated call action";
    let cells = |[label, ticket]: [i32; 2]| {
        [
            Cell {
                index: 0,
                value: label,
            },
            Cell {
                index: 1,
                value: ticket,
            },
        ]
    };
    let assign = cells(edge.destination)
        .into_iter()
        .chain(edge.marker_write.map(|value| Cell { index: 2, value }));
    let action = Action {
        require: List::new(cells(edge.source).to_vec())
            .map_err(|_| Error::InvalidRules(action_error))?,
        assign: List::new(assign.collect()).map_err(|_| Error::InvalidRules(action_error))?,
        forbidden: false,
    };
    let Some(next) = action
        .apply(&state.rules, &state.current)
        .map_err(|_| Error::InvalidRules(action_error))?
    else {
        return Ok(Turn::Fail);
    };

    if next[1] == 0 {
        return Ok(if next == state.rules.goal.as_slice() {
            Turn::Pass
        } else {
            Turn::Fail
        });
    }

    state.current.copy_from_slice(&next);
    Ok(Turn::Reply {
        ids: std::mem::take(&mut edge.reply),
        state,
    })
}

fn reply<R: JobSource>(job: &Job<R>, ticket: i32) -> Result<Vec<u32>, R> {
    let mut input = InputSink::new(InputLimit::Exact(REPLY_IDS));
    input.extend(&[RESPONSE_OPEN])?;
    notation::decimal(job, i64::from(ticket), &mut input)?;
    input.extend(&[RESPONSE_CLOSE])?;
    input.extend(&GENERATION_SUFFIX)?;
    input.into_ids()
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: SpaceId,
    usage: &mut BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut streams = Streams::new(job);
    let mut input = InputSink::new(job.resolved().reservations.input);
    let built = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    witness_from_state(job, &built?, space)
}

#[cfg(test)]
fn witness_from_state<R: JobSource>(
    job: &Job<R>,
    state: &State,
    space: SpaceId,
) -> Result<Vec<u32>, R> {
    use nacre_text::{
        CALL_CLOSE, CALL_OPEN, KEY_CLOSE, KEY_OPEN, OBSERVATION, THINK_CLOSE, VALUE_CLOSE,
        VALUE_OPEN,
    };

    let m = path_length(job.resolved().level)?;
    let mut ids = vec![0; WITNESS_CALL_IDS * m];
    let mut target = [state.rules.goal.as_slice()[0], 0];
    // Walk backward from the goal. Each non-root vertex has one parent.
    for frame in ids.rchunks_exact_mut(WITNESS_CALL_IDS) {
        let (function, edge) = state
            .edges
            .iter()
            .enumerate()
            .filter_map(|(function, edge)| Some((function, edge.as_ref()?)))
            .find(|(_, edge)| edge.destination == target)
            .ok_or(Error::InvalidRules("simulated call witness edge"))?;
        let letter = char::from(b'a' + function as u8);
        let text = format!("{letter}x{}", edge.source[1]);
        let spelling = super::answer_witness(&text, space, nacre_text::END_OF_TEXT)?;
        let [_, name, key, digits @ .., _] = spelling.as_slice() else {
            return Err(Error::InvalidRules("simulated call witness spelling"));
        };
        if digits.len() != TICKET_DIGITS {
            return Err(Error::InvalidRules("simulated call witness ticket"));
        }
        frame[..7].copy_from_slice(&[
            THINK_CLOSE,
            CALL_OPEN,
            *name,
            KEY_OPEN,
            *key,
            KEY_CLOSE,
            VALUE_OPEN,
        ]);
        frame[7..15].copy_from_slice(digits);
        frame[15..].copy_from_slice(&[VALUE_CLOSE, CALL_CLOSE, OBSERVATION]);
        target = edge.source;
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use nacre_codec::Hash;
    use nacre_text::{
        ASSISTANT, CALL_CLOSE, CALL_OPEN, END_OF_TEXT, GMASK, KEY_CLOSE, KEY_OPEN, OBSERVATION,
        SOP, THINK_CLOSE, THINK_OPEN, USER, VALUE_CLOSE, VALUE_OPEN, VOCAB_SIZE,
    };

    use super::*;
    use crate::families::{
        Counters, Draw, GENERATED_KIND, Reservations, ResolvedJob, SpanDecoder, Verdict,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history::{greedy, replay},
        notation::fixture_space,
        typed,
    };

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];
    const CALL_IDS: usize = 18;

    fn with_jobs(level: u8, test: impl FnOnce(&RuleJobs, u64)) {
        let jobs = shadow_jobs(&shadow_registry(), 2, level);
        let band = jobs
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == 2 && band.level() == level)
            .unwrap();
        test(&jobs, band.first());
    }

    fn with_call_job(level: u8, test: impl FnOnce(&Job<RuleJobs>)) {
        with_jobs(level, |jobs, position| {
            test(&Job::validate(jobs, position, GENERATED_KIND, 0).unwrap());
        });
    }

    fn graphics(text: &str) -> impl Iterator<Item = u32> + '_ {
        text.bytes().map(|byte| u32::from(byte - b'!'))
    }

    struct Decoder {
        long_piece: usize,
        enforce_budget: bool,
    }

    const GRAPHICS: Decoder = Decoder {
        long_piece: 0,
        enforce_budget: true,
    };

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            if ids == [96] {
                if self.enforce_budget && self.long_piece > remaining {
                    return Err(nacre_text::Error::Invalid("fixture byte limit"));
                }
                return Ok(" ".repeat(self.long_piece));
            }
            if ids.len() > remaining {
                return Err(nacre_text::Error::Invalid("fixture byte limit"));
            }
            let bytes = ids
                .iter()
                .map(|&id| match id {
                    0..=93 => Ok(b'!' + id as u8),
                    94 => Ok(0xc3),
                    95 => Ok(0xa9),
                    _ => Err(nacre_text::Error::UndecodableId(id)),
                })
                .collect::<nacre_text::Result<Vec<_>>>()?;
            String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
        }
    }

    type Picks = [Vec<(u64, u32)>; 5];

    // Invert the previous swaps on each selected value's original position.
    // The test only stores one pair per requested value.
    fn distinct_picks(range: u64, values: impl IntoIterator<Item = u32>) -> Vec<(u64, u32)> {
        let mut swaps: Vec<(u32, u32)> = Vec::new();
        values
            .into_iter()
            .enumerate()
            .map(|(index, mut position)| {
                let index = index as u32;
                for &(left, right) in &swaps {
                    if position == left {
                        position = right;
                    } else if position == right {
                        position = left;
                    }
                }
                swaps.push((index, position));
                (range - u64::from(index), position - index)
            })
            .collect()
    }

    struct Prescribed<'a> {
        jobs: &'a RuleJobs,
        picks: &'a Picks,
        reservations: Option<Reservations>,
    }

    impl<'a> JobSource for Prescribed<'a> {
        type Key = &'a Picks;
        type Refusal = <RuleJobs as JobSource>::Refusal;

        fn resolve(&self, position: u64) -> Result<ResolvedJob<Self::Key>, Self> {
            let from = self.jobs.resolve(position)?;
            Ok(ResolvedJob {
                key: self.picks,
                seed: from.seed,
                family: from.family,
                generator: from.generator,
                level: from.level,
                factor: from.factor,
                ordinal: from.ordinal,
                reservations: self.reservations.unwrap_or(from.reservations),
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            RuleJobs::family_not_implemented(family, generator)
        }

        fn word(_: &Self::Key, _: u8, _: u32) -> Hash {
            panic!("simulated calls only use picks")
        }

        fn pick(
            picks: &Self::Key,
            stream: u8,
            index: u32,
            range: u64,
        ) -> std::result::Result<u32, nacre_codec::Error> {
            let (expected, value) = picks[usize::from(stream)][index as usize];
            assert_eq!(range, expected);
            Ok(value)
        }
    }

    fn frame(name: &str, args: &[(&str, &str)]) -> Vec<u32> {
        let mut ids = vec![THINK_CLOSE, CALL_OPEN];
        ids.extend(graphics(name));
        for (key, value) in args {
            ids.push(KEY_OPEN);
            ids.extend(graphics(key));
            ids.extend([KEY_CLOSE, VALUE_OPEN]);
            ids.extend(graphics(value));
            ids.push(VALUE_CLOSE);
        }
        ids.extend([CALL_CLOSE, OBSERVATION]);
        ids
    }

    fn history(names: &str, tickets: [&str; 3]) -> Vec<u32> {
        names
            .bytes()
            .zip(tickets)
            .flat_map(|(name, ticket)| frame(&char::from(name).to_string(), &[("x", ticket)]))
            .collect()
    }

    fn scripted_ticket(ticket: &str) -> Vec<u32> {
        [RESPONSE_OPEN]
            .into_iter()
            .chain(graphics(ticket))
            .chain([RESPONSE_CLOSE, ASSISTANT, THINK_OPEN])
            .collect()
    }

    fn run_causal<R: JobSource>(
        job: &Job<R>,
        prompt: &[u32],
        output: &[u32],
        replies: &[Vec<u32>],
    ) -> Counters
    where
        R::Refusal: std::fmt::Debug,
    {
        let mut expected = prompt.to_vec();
        let mut calls = 0;
        let mut counters = Counters::default();
        let (generated, verdict) = greedy(
            job,
            &GRAPHICS,
            |prefix| {
                assert_eq!(prefix, expected);
                let id = output[calls];
                calls += 1;
                expected.push(id);
                if id == OBSERVATION && calls < output.len() {
                    expected.extend_from_slice(&replies[calls / CALL_IDS - 1]);
                }
                Ok(id)
            },
            &mut counters,
        )
        .unwrap();
        assert_eq!(generated, output);
        assert_eq!(verdict, Verdict::Pass);
        assert_eq!(calls, output.len());
        counters
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[2]);
    }

    #[test]
    fn worked_examples_render_and_check_both_paths() {
        let examples = [
            (
                "27,1000000,10000000,1000003,1000000,0,1000001,1000001,1,1000002,1000002,2,1000003,1000000,3,1000004,1000004,4,1000005,1000005,5,1000006",
                [0, 1, 2, 3, 4, 5],
                0,
                ("abc", ["10000000", "10000001", "10000002"]),
                ("abc", ["10000000", "10000001", "10000001"]),
            ),
            (
                "27,1000000,10000000,1000006,1000005,5,1000006,1000004,4,1000005,1000000,3,1000004,1000002,2,1000003,1000001,1,1000002,1000000,0,1000001",
                [5, 4, 3, 2, 1, 0],
                1,
                ("def", ["10000000", "10000003", "10000004"]),
                ("abc", ["10000000", "10000001", "10000002"]),
            ),
            (
                "27,9999999,99999999,9999996,9999998,24,9999997,9999995,21,9999994,9999999,25,9999998,9999999,22,9999995,9999994,20,9999993,9999997,23,9999996",
                [1, 4, 0, 3, 5, 2],
                0,
                ("zyx", ["99999999", "99999998", "99999997"]),
                ("zyw", ["99999999", "99999998", "99999997"]),
            ),
        ];
        with_jobs(0, |jobs, position| {
            for (index, (prompt, order, goal, pass, fail)) in examples.into_iter().enumerate() {
                let picks = if index == 2 {
                    [
                        distinct_picks(9_000_000, (8_999_993..9_000_000).rev()),
                        distinct_picks(26, (20..26).rev()),
                        distinct_picks(90_000_000, (89_999_995..90_000_000).rev()),
                        vec![(2, goal)],
                        distinct_picks(6, order),
                    ]
                } else {
                    [
                        distinct_picks(9_000_000, 0..7),
                        distinct_picks(26, 0..6),
                        distinct_picks(90_000_000, 0..5),
                        vec![(2, goal)],
                        distinct_picks(6, order),
                    ]
                };
                let source = Prescribed {
                    jobs,
                    picks: &picks,
                    reservations: None,
                };
                let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
                let expected_prompt: Vec<_> = [GMASK, SOP, USER]
                    .into_iter()
                    .chain(graphics(prompt))
                    .chain([ASSISTANT, THINK_OPEN])
                    .collect();
                let (input, _) = crate::families::build(&job, &mut BuildUsage::default()).unwrap();
                assert_eq!(input, expected_prompt, "example {index}");

                let expected_output = history(pass.0, pass.1);
                let constructed =
                    witness(&job, fixture_space(), &mut BuildUsage::default()).unwrap();
                assert_eq!(constructed, expected_output, "example {index}");
                let replies: Vec<_> = pass.1[1..]
                    .iter()
                    .map(|ticket| scripted_ticket(ticket))
                    .collect();
                run_causal(&job, &input, &expected_output, &replies);

                let mut counters = Counters::default();
                let rejected = history(fail.0, fail.1);
                assert_eq!(
                    replay(&job, &GRAPHICS, &rejected, Verdict::Fail, &mut counters),
                    Ok(Verdict::Fail),
                    "example {index}"
                );
                assert_eq!(counters.check.output_ids, 3 * CALL_IDS);
                assert_eq!(counters.check.input_ids, input.len() + 2 * REPLY_IDS);
            }
        });
    }

    #[test]
    fn seeded_draw_audit_and_witness_at_every_level() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_call_job(level, |job| {
                let m = 3 + usize::from(level);
                let limits = job.resolved().reservations;
                assert_eq!(limits.input, InputLimit::AtMost(512 * factor));
                assert_eq!(limits.output_ids, 128 * factor);
                assert_eq!(limits.decoded_bytes, 8192 * factor);
                assert_eq!(limits.build_work, 134_217_728 * factor as u128);
                assert_eq!(limits.check_work, limits.build_work);

                let observed = RefCell::new(Vec::new());
                let mut streams = Streams::new(job);
                streams.observe_draws(|draw| observed.borrow_mut().push(draw));
                let mut input = InputSink::new(limits.input);
                let mut stage = StageUsage::default();
                let state = build(job, &mut streams, &mut input, &mut stage).unwrap();
                let draws = streams.usage();
                let counts = [2 * m + 1, 2 * m, 2 * m - 1, 1, 2 * m];
                let ranges = [9_000_000, 26, 90_000_000, 2, 2 * m as u64];
                let expected: Vec<_> = counts
                    .into_iter()
                    .zip(ranges)
                    .enumerate()
                    .flat_map(|(stream, (count, range))| {
                        (0..count as u32).map(move |index| Draw {
                            stream: stream as u8,
                            index,
                            range: Some(range - u64::from(index)),
                        })
                    })
                    .collect();
                assert_eq!(*observed.borrow(), expected);
                assert_eq!(draws.words, 8 * m as u32 + 1);
                assert!(draws.swap_entries <= 4 * m + 2);
                assert_eq!(state.edges.iter().flatten().count(), 2 * m);
                let reply_scratch: usize = state
                    .edges
                    .iter()
                    .flatten()
                    .map(|edge| edge.reply.len())
                    .sum();
                assert_eq!(reply_scratch, 2 * REPLY_IDS * (m - 1));
                assert_eq!(stage.scalar_visits as usize, 2 * m);

                let initial_ids = input.len();
                let ids = input.into_ids::<()>().unwrap();
                let opcode: Vec<_> = graphics(&(27 + 4 * level).to_string()).collect();
                assert_eq!(&ids[3..5], opcode);
                assert_eq!(stage.input_ids, initial_ids);

                let mut witness_usage = BuildUsage::default();
                let output =
                    crate::families::witness(job, fixture_space(), &mut witness_usage).unwrap();
                assert_eq!(witness_usage.draws, draws);
                assert_eq!(witness_usage.stage, stage);
                assert_eq!(output.len(), CALL_IDS * m);
                assert!(output.len() <= limits.output_ids);
                let mut counters = Counters::default();
                assert_eq!(
                    replay(job, &GRAPHICS, &output, Verdict::Pass, &mut counters),
                    Ok(Verdict::Pass)
                );
                assert_eq!(counters.build, witness_usage);
                let checked = counters.check;
                assert_eq!(checked.turns, m);
                assert_eq!(checked.scalar_visits as usize, m);
                assert_eq!(checked.decoded_bytes, 10 * m);
                assert!(checked.decoded_bytes <= limits.decoded_bytes);
                assert_eq!(checked.output_ids, output.len());
                assert_eq!(checked.input_ids, initial_ids + REPLY_IDS * (m - 1));
                assert!(checked.input_ids <= 20 + 50 * m);
                assert!(checked.input_ids <= limits.input.ids());
                println!(
                    "e={level} draws={counts:?} swaps={} initial={initial_ids} input={} output={} bytes={} turns={} visits={}/{}",
                    draws.swap_entries,
                    checked.input_ids,
                    checked.output_ids,
                    checked.decoded_bytes,
                    checked.turns,
                    stage.scalar_visits,
                    checked.scalar_visits,
                );
            });
        }
    }

    #[test]
    fn largest_legal_paths_and_late_protected_write() {
        with_jobs(7, |jobs, position| {
            let picks = [
                distinct_picks(9_000_000, (8_999_979..9_000_000).rev()),
                distinct_picks(26, (6..26).rev()),
                distinct_picks(90_000_000, (89_999_981..90_000_000).rev()),
                vec![(2, 1)],
                distinct_picks(20, (0..20).rev()),
            ];
            let source = Prescribed {
                jobs,
                picks: &picks,
                reservations: None,
            };
            let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
            let mut build_usage = BuildUsage::default();
            let output = witness(&job, fixture_space(), &mut build_usage).unwrap();
            assert_eq!(build_usage.draws.words, 81);
            assert_eq!(build_usage.draws.swap_entries, 42);
            assert_eq!(build_usage.stage.input_ids, 408);
            assert_eq!(output.len(), 180);

            let mut counters = Counters::default();
            assert_eq!(
                replay(&job, &GRAPHICS, &output, Verdict::Pass, &mut counters),
                Ok(Verdict::Pass)
            );
            assert_eq!(counters.check.input_ids, 516);
            assert_eq!(counters.check.turns, 10);
            assert_eq!(counters.check.decoded_bytes, 100);

            let losing: Vec<_> = (0..10)
                .flat_map(|index| {
                    let name = char::from(b'z' - index).to_string();
                    let ticket = (99_999_999 - i32::from(index)).to_string();
                    frame(&name, &[("x", &ticket)])
                })
                .collect();
            let mut counters = Counters::default();
            assert_eq!(
                replay(&job, &GRAPHICS, &losing, Verdict::Fail, &mut counters),
                Ok(Verdict::Fail)
            );
            assert_eq!(counters.check.input_ids, 516);
            assert_eq!(counters.check.output_ids, 180);
            assert_eq!(counters.check.scalar_visits, 10);
        });
    }

    #[test]
    fn rejects_each_changed_call_field_and_malformed_frame() {
        with_call_job(0, |job| {
            let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let fails = |ids: &[u32]| {
                assert_eq!(
                    replay(job, &GRAPHICS, ids, Verdict::Fail, &mut Counters::default()),
                    Ok(Verdict::Fail)
                );
            };

            for turn in 0..3 {
                let start = turn * CALL_IDS;
                let end = start + CALL_IDS;
                // The first call cannot use a later function. A later call
                // cannot reuse the root function, even with its own ticket.
                let wrong_name = good[if turn == 0 { CALL_IDS + 2 } else { 2 }];
                let wrong_ticket = 15 + (good[start + 14] - 15 + 1) % 10;
                for (offset, replacement) in [
                    (2, wrong_name),
                    (4, u32::from(b'y' - b'!')),
                    (14, wrong_ticket),
                    (0, 0),
                    (1, 0),
                    (3, VALUE_OPEN),
                    (5, VALUE_CLOSE),
                    (6, KEY_OPEN),
                    (15, KEY_CLOSE),
                    (16, CALL_OPEN),
                    (17, END_OF_TEXT),
                    (17, USER),
                ] {
                    let mut changed = good[..end].to_vec();
                    changed[start + offset] = replacement;
                    fails(&changed);
                }
            }

            let name = GRAPHICS.decode_span(&good[2..3], 1).unwrap();
            let ticket = GRAPHICS.decode_span(&good[7..15], 8).unwrap();
            let unlisted = built_state(job)
                .edges
                .iter()
                .position(Option::is_none)
                .unwrap();
            let unlisted = char::from(b'a' + unlisted as u8).to_string();
            fails(&frame(&unlisted, &[("x", &ticket)]));
            for wrong_fields in [
                &[][..],
                &[("x", ticket.as_str()), ("x", ticket.as_str())],
                &[("x", ticket.as_str()), ("y", "1")],
                &[("x", "true")],
                &[("x", "2147483648")],
                &[("x", "-2147483649")],
                &[("x", "-0")],
                &[("x", "0")],
            ] {
                fails(&frame(&name, wrong_fields));
            }
            for bad_ticket in [
                format!("0{ticket}"),
                format!("+{ticket}"),
                format!("{ticket}.0"),
                format!("{ticket}e0"),
                format!("{ticket}\\"),
            ] {
                fails(&frame(&name, &[("x", &bad_ticket)]));
            }

            let duplicate_close: Vec<_> = [THINK_CLOSE]
                .into_iter()
                .chain(good[..CALL_IDS].iter().copied())
                .collect();
            fails(&duplicate_close);
            let extra_call: Vec<_> = good[..CALL_IDS - 1]
                .iter()
                .copied()
                .chain(good[1..CALL_IDS].iter().copied())
                .collect();
            fails(&extra_call);
            let unused_special: Vec<_> = [VOCAB_SIZE - 1]
                .into_iter()
                .chain(good[..CALL_IDS].iter().copied())
                .collect();
            fails(&unused_special);
            let invalid_utf8: Vec<_> = [94]
                .into_iter()
                .chain(good[..CALL_IDS].iter().copied())
                .collect();
            fails(&invalid_utf8);
            fails(&[OBSERVATION]);

            let valid_thinking: Vec<_> = [94, 95].into_iter().chain(good.iter().copied()).collect();
            assert_eq!(
                replay(
                    job,
                    &GRAPHICS,
                    &valid_thinking,
                    Verdict::Pass,
                    &mut Counters::default()
                ),
                Ok(Verdict::Pass)
            );

            let no_close = &good[1..CALL_IDS];
            fails(no_close);
            let mut spaced = good[..CALL_IDS].to_vec();
            spaced.insert(7, 96);
            let one_space = Decoder {
                long_piece: 1,
                enforce_budget: true,
            };
            assert_eq!(
                replay(
                    job,
                    &one_space,
                    &spaced,
                    Verdict::Fail,
                    &mut Counters::default()
                ),
                Ok(Verdict::Fail)
            );
        });
    }

    fn built_state<R: JobSource>(job: &Job<R>) -> State
    where
        R::Refusal: std::fmt::Debug,
    {
        build(
            job,
            &mut Streams::new(job),
            &mut InputSink::new(job.resolved().reservations.input),
            &mut StageUsage::default(),
        )
        .unwrap()
    }

    #[test]
    fn requires_both_source_cells_and_the_complete_final_state() {
        with_call_job(0, |job| {
            let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let check = |state, body| {
                let call = typed::call(&job.context(), &GRAPHICS, body, &mut 8192)
                    .unwrap()
                    .unwrap();
                check_turn(
                    &job.context(),
                    state,
                    TurnInput::Call(&call),
                    &mut StageUsage::default(),
                )
                .unwrap()
            };

            let mut state = built_state(job);
            state.current[0] += 1;
            assert!(matches!(check(state, &good[1..CALL_IDS - 1]), Turn::Fail));

            let mut state = built_state(job);
            state.current[1] += 1;
            assert!(matches!(check(state, &good[1..CALL_IDS - 1]), Turn::Fail));

            let terminal = &good[2 * CALL_IDS..];
            let function = (terminal[2] - u32::from(b'a' - b'!')) as usize;
            for (marker, marker_write) in [(0, None), (0, Some(0)), (1, None)] {
                let mut state = built_state(job);
                let edge = state.edges[function].as_mut().unwrap();
                state.current = [edge.source[0], edge.source[1], marker];
                edge.marker_write = marker_write;
                let result = check(state, &terminal[1..CALL_IDS - 1]);
                if marker == 0 && marker_write.is_none() {
                    assert!(matches!(result, Turn::Pass));
                } else {
                    assert!(matches!(result, Turn::Fail));
                }
            }
        });
    }

    #[test]
    fn path_and_lookup_visit_boundaries() {
        assert_eq!(path_length::<()>(6), Ok(9));
        assert_eq!(path_length::<()>(7), Ok(10));
        assert_eq!(
            path_length::<()>(8),
            Err(Error::InvalidRules("simulated call path length"))
        );
        for level in 0..=7 {
            with_call_job(level, |job| {
                let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let call =
                    typed::call(&job.context(), &GRAPHICS, &good[1..CALL_IDS - 1], &mut 8192)
                        .unwrap()
                        .unwrap();
                let limit = 3 + u32::from(level);
                for visits in limit - 2..=limit + 1 {
                    let mut usage = StageUsage {
                        scalar_visits: visits,
                        ..StageUsage::default()
                    };
                    let result = check_turn(
                        &job.context(),
                        built_state(job),
                        TurnInput::Call(&call),
                        &mut usage,
                    );
                    if visits < limit {
                        assert!(matches!(result, Ok(Turn::Reply { .. })));
                        assert_eq!(usage.scalar_visits, visits + 1);
                    } else {
                        assert!(matches!(
                            result,
                            Err(Error::InvalidRules("simulated call lookup limit"))
                        ));
                        assert_eq!(usage.scalar_visits, visits);
                    }
                }
            });
        }
    }

    #[test]
    fn reservations_cover_the_longest_path_before_the_first_draw() {
        for level in 0..=7 {
            with_jobs(level, |jobs, position| {
                let m = 3 + usize::from(level);
                let picks = [
                    distinct_picks(9_000_000, 0..2 * m as u32 + 1),
                    distinct_picks(26, 0..2 * m as u32),
                    distinct_picks(90_000_000, 0..2 * m as u32 - 1),
                    vec![(2, 0)],
                    distinct_picks(2 * m as u64, 0..2 * m as u32),
                ];
                let reserved = jobs.resolve(position).unwrap().reservations;
                for kind in 0..3 {
                    let limit = [20 + 50 * m, 18 * m, 10 * m][kind];
                    for granted in limit - 1..=limit + 1 {
                        let mut limits = reserved;
                        match kind {
                            0 => limits.input = InputLimit::AtMost(granted),
                            1 => limits.output_ids = granted,
                            _ => limits.decoded_bytes = granted,
                        }
                        let source = Prescribed {
                            jobs,
                            picks: &picks,
                            reservations: Some(limits),
                        };
                        let job = Job::validate(&source, position, GENERATED_KIND, 0).unwrap();
                        let mut usage = BuildUsage::default();
                        let result = crate::families::build(&job, &mut usage);
                        if granted < limit {
                            assert!(matches!(
                                result,
                                Err(Error::InvalidRules("simulated call reservations"))
                            ));
                            assert_eq!(usage, BuildUsage::default());
                        } else {
                            assert!(result.is_ok());
                            assert_eq!(usage.draws.words, 8 * m as u32 + 1);
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn aggregate_output_limit_includes_the_final_observation_stop() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_call_job(level, |job| {
                let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let max_ids = 128 * factor;
                assert_eq!(job.resolved().reservations.output_ids, max_ids);
                let final_turn = good.len() - CALL_IDS;
                for length in max_ids - 1..=max_ids + 1 {
                    let wanted: Vec<_> = good[..final_turn]
                        .iter()
                        .copied()
                        .chain(std::iter::repeat_n(0, length - good.len()))
                        .chain(good[final_turn..].iter().copied())
                        .collect();
                    let mut invoked = 0;
                    let mut counters = Counters::default();
                    let (actual, verdict) = greedy(
                        job,
                        &GRAPHICS,
                        |_| {
                            assert!(invoked < max_ids);
                            let id = wanted[invoked];
                            invoked += 1;
                            Ok(id)
                        },
                        &mut counters,
                    )
                    .unwrap();
                    assert_eq!(
                        actual.len(),
                        length.min(max_ids),
                        "e={level}, output IDs={length}"
                    );
                    assert_eq!(actual, wanted[..length.min(max_ids)]);
                    assert_eq!(invoked, actual.len());
                    assert_eq!(counters.check.output_ids, actual.len());
                    assert_eq!(
                        verdict,
                        if length <= max_ids {
                            Verdict::Pass
                        } else {
                            Verdict::Fail
                        },
                        "e={level}, output IDs={length}"
                    );
                }

                // A valid continuation can consume the last generated ID.
                // Its reply is charged and no next invocation is made.
                let exhausted: Vec<_> = std::iter::repeat_n(0, max_ids - CALL_IDS)
                    .chain(good[..CALL_IDS].iter().copied())
                    .collect();
                let mut counters = Counters::default();
                let mut invoked = 0;
                let (actual, verdict) = greedy(
                    job,
                    &GRAPHICS,
                    |_| {
                        let id = exhausted[invoked];
                        invoked += 1;
                        Ok(id)
                    },
                    &mut counters,
                )
                .unwrap();
                assert_eq!(actual, exhausted);
                assert_eq!(verdict, Verdict::Fail);
                assert_eq!(invoked, max_ids);
                assert_eq!(counters.check.turns, 1);
                assert_eq!(
                    counters.check.input_ids,
                    counters.build.stage.input_ids + REPLY_IDS
                );

                assert_eq!(
                    replay(
                        job,
                        &GRAPHICS,
                        &good[..CALL_IDS],
                        Verdict::Fail,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment("truncated generated history"))
                );
                let extended: Vec<_> = good.iter().copied().chain([OBSERVATION]).collect();
                assert_eq!(
                    replay(
                        job,
                        &GRAPHICS,
                        &extended,
                        Verdict::Pass,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment("extended generated history"))
                );
                assert_eq!(
                    replay(
                        job,
                        &GRAPHICS,
                        &good,
                        Verdict::Fail,
                        &mut Counters::default()
                    ),
                    Err(Error::InvalidCommitment("generated verdict"))
                );
            });
        }
    }

    #[test]
    fn decoded_bytes_include_all_call_spans_across_turns() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_call_job(level, |job| {
                let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let cap = 8192 * factor;
                assert_eq!(job.resolved().reservations.decoded_bytes, cap);
                let final_turn = good.len() - CALL_IDS;
                let across_turns: Vec<_> = good[..final_turn]
                    .iter()
                    .copied()
                    .chain([96])
                    .chain(good[final_turn..].iter().copied())
                    .collect();
                for bytes in cap - 1..=cap + 1 {
                    let verdict = if bytes <= cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let decoder = Decoder {
                        long_piece: bytes - 10 * (3 + usize::from(level)),
                        enforce_budget: true,
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        replay(job, &decoder, &across_turns, verdict, &mut counters),
                        Ok(verdict),
                        "e={level}, decoded bytes={bytes}"
                    );
                    assert_eq!(counters.check.output_ids, across_turns.len());
                    if verdict == Verdict::Pass {
                        assert_eq!(counters.check.decoded_bytes, bytes);
                    }

                    // Exercise the guard on the decoder's return length as
                    // well as enforcement by a decoder honoring its budget.
                    for enforce_budget in [true, false] {
                        let decoder = Decoder {
                            long_piece: bytes,
                            enforce_budget,
                        };
                        let text =
                            notation::decode_span(&job.context(), &decoder, &[96], cap).unwrap();
                        assert_eq!(text.map(|text| text.len()), (bytes <= cap).then_some(bytes));
                    }
                }
            });
        }
    }
}
