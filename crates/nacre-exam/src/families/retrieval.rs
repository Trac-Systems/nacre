//! Generator 1, family 3: long record retrieval.

#[cfg(test)]
use super::{BuildUsage, SpaceId, answer_witness};
use super::{
    Error, InputLimit, InputSink, Job, JobContext, JobSource, Result, StageUsage, Streams, Turn,
    TurnInput, notation, typed,
};
use crate::Value;

const FIELD_BASE: u32 = 1_000_000;
const POPULATION: u64 = 9_000_000;

#[derive(Clone, Copy)]
pub(super) struct State {
    id: i32,
    value: i32,
}

pub(super) fn build<R: JobSource>(
    job: &Job<R>,
    streams: &mut Streams<'_, R>,
    input: &mut InputSink,
    _usage: &mut StageUsage,
) -> Result<State, R> {
    let metadata = job.resolved();
    let factor = usize::from(metadata.factor);
    if !(1..=126).contains(&factor)
        || metadata.level > 7
        || metadata.reservations.input != InputLimit::Exact(8192 * factor)
    {
        return Err(Error::InvalidRules("retrieval layout"));
    }

    // At f=126 the buffers each hold at most 64,511 offsets.
    let count = 512 * factor - 1;
    let mut ids = vec![0; count];
    streams.distinct(0, POPULATION, &mut ids)?;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(streams.pick(1, POPULATION)?);
    }
    let target = streams.pick(2, 64 * u64::from(metadata.factor))? as usize;

    // The target range is inside the record array and the ID draw is unique.
    let query = FIELD_BASE + ids[target];
    let expected = State {
        id: query as i32,
        value: (FIELD_BASE + values[target]) as i32,
    };
    let fields = ids
        .into_iter()
        .zip(values)
        .flat_map(|(id, value)| [i64::from(FIELD_BASE + id), i64::from(FIELD_BASE + value)])
        .chain([i64::from(query)]);
    notation::prompt(job, fields, input)?;
    Ok(expected)
}

pub(super) fn check_turn<R: JobSource>(
    job: &JobContext<'_, R>,
    state: State,
    input: TurnInput<'_>,
    _usage: &mut StageUsage,
) -> Result<Turn<State>, R> {
    let TurnInput::Answer(answer) = input else {
        return Ok(Turn::Fail);
    };
    let Some(fields) = typed::flat_object(job, answer)? else {
        return Ok(Turn::Fail);
    };
    let [id, value] = fields.as_slice() else {
        return Ok(Turn::Fail);
    };
    let matches_record = id.key.as_str() == "id"
        && id.value == Value::Integer(state.id)
        && value.key.as_str() == "value"
        && value.value == Value::Integer(state.value);
    Ok(if matches_record {
        Turn::Pass
    } else {
        Turn::Fail
    })
}

#[cfg(test)]
fn spell_witness<E>(
    state: State,
    space: SpaceId,
    stop: u32,
) -> std::result::Result<Vec<u32>, Error<E>> {
    let State { id, value } = state;
    answer_witness(&format!(r#"{{"id":{id},"value":{value}}}"#), space, stop)
}

#[cfg(test)]
pub(super) fn witness<R: JobSource>(
    job: &Job<R>,
    space: SpaceId,
    usage: &mut BuildUsage,
) -> Result<Vec<u32>, R> {
    let mut streams = Streams::new(job);
    let mut input = InputSink::new(job.resolved().reservations.input);
    let state = build(job, &mut streams, &mut input, &mut usage.stage);
    usage.draws = streams.usage();
    let state = state?;
    usage.stage.input_ids = input.len();
    spell_witness(state, space, nacre_text::END_OF_TEXT)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use nacre_text::{
        ASSISTANT, END_OF_TEXT, GMASK, OBSERVATION, SOP, THINK_CLOSE, THINK_OPEN, USER,
    };

    use super::*;
    use crate::families::{
        Counters, Draw, GENERATED_KIND, SpanDecoder, Verdict, WorkLimits,
        api::test_support::{RuleJobs, shadow_jobs, shadow_registry},
        history,
        notation::fixture_space,
    };

    const FACTORS: [u32; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn with_retrieval_job(level: u8, test: impl FnOnce(&Job<RuleJobs>)) {
        let source = shadow_jobs(&shadow_registry(), 2, level);
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == 3 && band.level() == level)
            .unwrap();
        let job = Job::validate(&source, band.first(), GENERATED_KIND, 0).unwrap();
        test(&job);
    }

    fn check_answer(job: &Job<RuleJobs>, state: State, answer: &str, passes: bool) {
        let turn = check_turn(
            &job.context(),
            state,
            TurnInput::Answer(answer),
            &mut StageUsage::default(),
        )
        .unwrap();
        assert!(
            if passes {
                matches!(turn, Turn::Pass)
            } else {
                matches!(turn, Turn::Fail)
            },
            "unexpected verdict for {answer:?}"
        );
    }

    fn render_fixture(text: &str) -> Vec<u32> {
        [GMASK, SOP, USER]
            .into_iter()
            .chain(text.bytes().map(|b| u32::from(b - 33)))
            .chain([ASSISTANT, THINK_OPEN])
            .collect()
    }

    #[test]
    fn protocol_work_limits_at_every_band() {
        super::super::integration_tests::assert_protocol_work_limits(&[3]);
    }

    #[test]
    fn worked_examples_render_and_check() {
        with_retrieval_job(0, |job| {
            let cases = [
                (
                    0,
                    r#"{"id":1000000,"value":2000000}"#,
                    r#"{"id":1000000,"value":2000001}"#,
                ),
                (
                    63,
                    r#"{"id":9999936,"value":1000063}"#,
                    r#"{"id":9999937,"value":1000063}"#,
                ),
                (
                    17,
                    r#"{"id":3000017,"value":7777777}"#,
                    r#"{"id":3000017,"value":7777777,"id":3000017}"#,
                ),
            ];
            for (case, (target, pass, fail)) in cases.into_iter().enumerate() {
                let mut picks = vec![(2, 0, 64, target)];
                let mut text = String::from("28");
                let mut query = 0;
                for j in 0..511 {
                    // The chosen swap destinations never intersect the earlier slots.
                    let (id_pick, value_pick, id, value) = match case {
                        0 => (0, 1_000_000 + j, 1_000_000 + j, 2_000_000 + j),
                        1 => (8_999_999 - 2 * j, j, 9_999_999 - j, 1_000_000 + j),
                        _ => (2_000_000, 6_777_777, 3_000_000 + j, 7_777_777),
                    };
                    picks.push((0, j, 9_000_000 - u64::from(j), id_pick));
                    picks.push((1, j, 9_000_000, value_pick));
                    write!(text, ",{id},{value}").unwrap();
                    if j == target {
                        query = id;
                    }
                }
                write!(text, ",{query}?").unwrap();
                assert_eq!(text.len(), 8187);

                let mut streams = Streams::prescribed(job, &picks).unwrap();
                let mut input = InputSink::new(job.resolved().reservations.input);
                let state =
                    build(job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                assert_eq!(input.into_ids::<()>().unwrap(), render_fixture(&text));
                assert_eq!(streams.usage().words, 1023);
                assert_eq!(
                    spell_witness::<()>(state, fixture_space(), END_OF_TEXT).unwrap(),
                    answer_witness::<()>(pass, fixture_space(), END_OF_TEXT).unwrap()
                );
                check_answer(job, state, pass, true);
                check_answer(job, state, fail, false);
            }
        });
    }

    #[test]
    fn answer_checks_each_field_and_full_typed_object() {
        with_retrieval_job(0, |job| {
            let state = State {
                id: 1_000_000,
                value: 9_999_999,
            };
            for answer in [
                r#"{"id":1000000,"value":9999999}"#,
                " \t{\r\n \"value\" : 9999999 , \"id\" : 1000000 } \r\n",
            ] {
                check_answer(job, state, answer, true);
            }
            for answer in [
                r#"{"id":1000001,"value":9999999}"#,
                r#"{"id":1000000,"value":9999998}"#,
                r#"{"idx":1000000,"value":9999999}"#,
                r#"{"id":1000000,"val":9999999}"#,
                r#"{"id":9999999,"value":1000000}"#,
                r#"{"id":1000000}"#,
                r#"{"id":1000000,"id":1000000,"value":9999999}"#,
                r#"{"id":1000000,"value":9999999,"extra":0}"#,
                r#"{"\u0069d":1000000,"value":9999999}"#,
                r#"{"id":1000000,"value":"9999999"}"#,
                r#"{"id":1000000,"value":true}"#,
                r#"{"id":1000000,"value":[9999999]}"#,
                r#"{"id":1000000,"value":9999999.0}"#,
                r#"{"id":1000000,"value":9999999e0}"#,
                r#"{"id":1000000,"value":+9999999}"#,
                r#"{"id":1000000,"value":09999999}"#,
                r#"{"id":1000000,"value":-0}"#,
                r#"{"id":1000000,"value":2147483648}"#,
                r#"{"id":1000000,"value":-2147483649}"#,
                r#"{"id":1000000,"value":9999999,}"#,
                r#"{"id":1000000,"value":9999999}{}"#,
                "\u{feff}{\"id\":1000000,\"value\":9999999}",
                "{\"id\":1000000,\"value\":9999999}\u{a0}",
            ] {
                check_answer(job, state, answer, false);
            }
        });
    }

    #[test]
    fn largest_band_accepts_first_and_last_target_with_field_extremes() {
        with_retrieval_job(7, |job| {
            let target_range = 8064;
            let count = 64_511;
            for (target, query, value_pick) in [(0, 1_000_000, 8_999_999), (8063, 9_999_999, 0)] {
                let mut picks = Vec::with_capacity(129_023);
                for j in 0..count {
                    let pick = if j == target {
                        query - 1_000_000 - j
                    } else {
                        8_999_998 - 2 * j
                    };
                    picks.push((0, j, 9_000_000 - u64::from(j), pick));
                    picks.push((1, j, 9_000_000, value_pick));
                }
                picks.push((2, 0, target_range, target));
                let mut streams = Streams::prescribed(job, &picks).unwrap();
                let mut input = InputSink::new(job.resolved().reservations.input);
                let state =
                    build(job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                let ids = input.into_ids::<()>().unwrap();
                assert_eq!(ids.len(), 16 + 16 * count as usize);
                let suffix = render_fixture(&format!(",{query}?"));
                assert_eq!(&ids[ids.len() - 11..], &suffix[3..]);
                check_answer(
                    job,
                    state,
                    &format!(r#"{{"id":{query},"value":{}}}"#, 1_000_000 + value_pick),
                    true,
                );
                let usage = streams.usage();
                assert_eq!(usage.words, 129_023);
                assert!(usage.swap_entries <= 129_022);
                eprintln!("extreme target {target}: {usage:?}");
            }
            assert!(matches!(
                Streams::prescribed(job, &[(2, 0, target_range, 8064)]),
                Err(Error::InvalidRules("invalid prescribed pick"))
            ));
        });
    }

    // ID 100 lets a bounded fixture exercise decoded lengths that real pieces
    // cannot reach within the output ID cap.
    struct Decoder {
        long_piece_bytes: usize,
    }

    impl SpanDecoder for Decoder {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            let mut text = String::new();
            for &id in ids {
                if id == 100 {
                    if self.long_piece_bytes > remaining - text.len() {
                        return Err(nacre_text::Error::Invalid("fixture byte limit"));
                    }
                    text.extend(std::iter::repeat_n(' ', self.long_piece_bytes));
                } else if id <= 93 && text.len() < remaining {
                    text.push(char::from(33 + id as u8));
                } else {
                    return Err(nacre_text::Error::Invalid("fixture piece or byte limit"));
                }
            }
            Ok(text)
        }
    }

    #[test]
    fn every_level_matches_draw_audit_and_replays_its_witness() {
        for (level, factor) in FACTORS.into_iter().enumerate() {
            with_retrieval_job(level as u8, |job| {
                let count = 512 * factor - 1;
                let mut observed = Vec::new();
                let reservations = job.resolved().reservations;
                let mut input = InputSink::new(reservations.input);
                let (state, usage) = {
                    let mut streams = Streams::new(job);
                    streams.observe_draws(|draw| observed.push(draw));
                    let state =
                        build(job, &mut streams, &mut input, &mut StageUsage::default()).unwrap();
                    (state, streams.usage())
                };
                let expected = (0..count)
                    .map(|index| Draw {
                        stream: 0,
                        index,
                        range: Some(9_000_000 - u64::from(index)),
                    })
                    .chain((0..count).map(|index| Draw {
                        stream: 1,
                        index,
                        range: Some(9_000_000),
                    }))
                    .chain([Draw {
                        stream: 2,
                        index: 0,
                        range: Some(64 * u64::from(factor)),
                    }]);
                assert_eq!(observed.len(), (2 * count + 1) as usize, "e={level}");
                for (actual, expected) in observed.into_iter().zip(expected) {
                    assert_eq!(actual, expected, "e={level}");
                }
                assert_eq!(usage.words, 2 * count + 1);
                assert!(usage.swap_entries <= 2 * count as usize);

                assert_eq!(
                    reservations.input,
                    InputLimit::Exact(8192 * factor as usize)
                );
                assert_eq!(reservations.output_ids, 128 * factor as usize);
                assert_eq!(reservations.decoded_bytes, 8192 * factor as usize);
                let work = 134_217_728 * u128::from(factor);
                assert_eq!(reservations.build_work, work);
                assert_eq!(reservations.check_work, work);
                let ids = input.into_ids::<()>().unwrap();
                assert_eq!(ids.len(), reservations.input.ids());
                assert_eq!(
                    &ids[3..5],
                    &render_fixture(&(28 + 4 * level).to_string())[3..5]
                );
                assert_eq!(ids[ids.len() - 3], u32::from(b'?' - 33));

                let space = fixture_space();
                let mut witness_usage = BuildUsage::default();
                let answer = crate::families::witness(job, space, &mut witness_usage).unwrap();
                assert_eq!(
                    answer,
                    spell_witness::<()>(state, space, END_OF_TEXT).unwrap()
                );
                assert!(answer.len() <= 40 && answer.len() <= reservations.output_ids);
                assert_eq!(witness_usage.draws, usage);
                assert_eq!(witness_usage.stage.input_ids, ids.len());

                let mut counters = Counters::default();
                let decoder = Decoder {
                    long_piece_bytes: 0,
                };
                assert_eq!(
                    history::replay(job, &decoder, &answer, Verdict::Pass, &mut counters).unwrap(),
                    Verdict::Pass
                );
                assert_eq!(counters.build, witness_usage);
                assert_eq!(counters.check.turns, 1);
                assert_eq!(counters.check.input_ids, ids.len());
                assert_eq!(counters.check.output_ids, answer.len());
                assert_eq!(counters.check.decoded_bytes, answer.len() - 2);
                assert!(counters.check.decoded_bytes <= reservations.decoded_bytes);
                assert_eq!(counters.check.scalar_visits, 0);
                assert_eq!(counters.check.arithmetic_cells, 0);
                eprintln!(
                    "e={level} draws={} swaps={} input={} output={} bytes={} turns={}",
                    usage.words,
                    usage.swap_entries,
                    ids.len(),
                    counters.check.output_ids,
                    counters.check.decoded_bytes,
                    counters.check.turns
                );
            });
        }
    }

    #[test]
    fn build_enforces_word_limit() {
        with_retrieval_job(0, |job| {
            let limit = WorkLimits::for_family(3).words;
            let reservation = job.resolved().reservations.input;
            for total in limit - 1..=limit + 1 {
                let mut streams = Streams::new(job);
                // Leave room for all draws, or fail on the final target pick.
                for _ in 0..total - 1023 {
                    streams.pick(3, 1).unwrap();
                }
                let mut input = InputSink::new(reservation);
                let result = build(job, &mut streams, &mut input, &mut StageUsage::default());
                assert_eq!(streams.usage().words, total.min(limit));
                if total <= limit {
                    result.unwrap();
                    assert_eq!(input.len(), reservation.ids());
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

    #[test]
    fn rendered_prompt_requires_exact_input_length_at_every_band() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_retrieval_job(level, |job| {
                let exact = 8192 * factor as usize;
                assert_eq!(job.resolved().reservations.input, InputLimit::Exact(exact));
                for available in exact - 1..=exact + 1 {
                    let mut input = InputSink::new(InputLimit::Exact(available));
                    let mut streams = Streams::new(job);
                    let rendered = build(job, &mut streams, &mut input, &mut StageUsage::default());
                    assert_eq!(streams.usage().words, 1024 * factor - 1);
                    if available < exact {
                        assert!(
                            matches!(rendered, Err(Error::InvalidRules("scripted input length"))),
                            "e={level}, input capacity={available}"
                        );
                        assert!(input.is_empty());
                    } else {
                        rendered.unwrap();
                        assert_eq!(input.len(), exact, "e={level}");
                        let expected = if available == exact {
                            Ok(exact)
                        } else {
                            Err(Error::InvalidRules("initial input length"))
                        };
                        assert_eq!(
                            input.into_ids::<()>().map(|ids| ids.len()),
                            expected,
                            "e={level}, input capacity={available}"
                        );
                    }
                }
            });
        }
    }

    #[test]
    fn retrieval_stream_enforces_the_sparse_entry_limit() {
        with_retrieval_job(7, |job| {
            let limit = WorkLimits::for_family(3).swap_entries as u32;
            for entries in limit - 1..=limit + 1 {
                let count = entries.div_ceil(2);
                let picks = (0..count)
                    .map(|j| {
                        // Share one upper slot for an odd entry count.
                        let partner = count + j.saturating_sub(entries % 2);
                        (0, j, POPULATION - u64::from(j), partner - j)
                    })
                    .collect::<Vec<_>>();
                let mut streams = Streams::prescribed(job, &picks).unwrap();
                let mut ids = vec![u32::MAX; count as usize];
                let result = streams.distinct(0, POPULATION, &mut ids);
                assert_eq!(
                    result,
                    if entries <= limit {
                        Ok(())
                    } else {
                        Err(Error::InvalidRules("generated swap entry limit"))
                    }
                );
                assert_eq!(
                    streams.usage().swap_entries,
                    if entries <= limit { entries } else { limit - 1 } as usize
                );
                assert_eq!(ids[count as usize - 1] == u32::MAX, entries > limit);
            }
        });
    }

    #[test]
    fn endpoint_enforces_output_id_and_aggregate_byte_limits_at_every_band() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_retrieval_job(level, |job| {
                let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
                let input_ids = 8192 * factor as usize;
                let cap = 128 * factor as usize;
                assert_eq!(job.resolved().reservations.output_ids, cap);
                for total in cap - 1..=cap + 1 {
                    let mut output = vec![0; total - good.len()];
                    output.extend_from_slice(&good);
                    let mut counters = Counters::default();
                    let mut next = output.iter().copied();
                    let verdict = if total <= cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let (actual, actual_verdict) = history::greedy(
                        job,
                        &Decoder {
                            long_piece_bytes: 0,
                        },
                        |_| Ok(next.next().expect("output cap exceeded")),
                        &mut counters,
                    )
                    .unwrap();
                    assert_eq!(
                        actual.len(),
                        total.min(cap),
                        "e={level}, output IDs={total}"
                    );
                    assert_eq!(actual_verdict, verdict, "e={level}, output IDs={total}");
                    assert_eq!(actual, output[..total.min(cap)]);
                    assert_eq!(counters.check.turns, 1);
                    assert_eq!(counters.check.input_ids, input_ids);
                    assert_eq!(counters.check.output_ids, total.min(cap));
                    assert_eq!(next.next(), (total > cap).then_some(END_OF_TEXT));
                }

                let history = [100].into_iter().chain(good).collect::<Vec<_>>();
                let answer_bytes = history.len() - 3;
                let cap = 8192 * factor as usize;
                assert_eq!(job.resolved().reservations.decoded_bytes, cap);
                for total in cap - 1..=cap + 1 {
                    let thought_bytes = total - answer_bytes;
                    let verdict = if total <= cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    let mut counters = Counters::default();
                    assert_eq!(
                        history::replay(
                            job,
                            &Decoder {
                                long_piece_bytes: thought_bytes
                            },
                            &history,
                            verdict,
                            &mut counters,
                        ),
                        Ok(verdict),
                        "e={level}, decoded bytes={total}"
                    );
                    assert_eq!(counters.check.input_ids, input_ids);
                    assert_eq!(counters.check.output_ids, history.len());
                    assert_eq!(
                        counters.check.decoded_bytes,
                        if total <= cap { total } else { thought_bytes }
                    );
                }
                let mut counters = Counters::default();
                counters.check.decoded_bytes = cap + 1;
                assert_eq!(
                    history::replay(
                        job,
                        &Decoder {
                            long_piece_bytes: 0
                        },
                        &history,
                        Verdict::Pass,
                        &mut counters,
                    ),
                    Err(Error::InvalidRules("generated counters must be fresh"))
                );
            });
        }
    }

    #[test]
    fn endpoint_distinguishes_model_failures_from_invalid_history_claims() {
        with_retrieval_job(0, |job| {
            let good = witness(job, fixture_space(), &mut BuildUsage::default()).unwrap();
            let decoder = Decoder {
                long_piece_bytes: 0,
            };
            let replay = |ids: &[u32], verdict| {
                history::replay(job, &decoder, ids, verdict, &mut Counters::default())
            };
            assert_eq!(replay(&good, Verdict::Pass), Ok(Verdict::Pass));
            let mut other_stop = good.clone();
            *other_stop.last_mut().unwrap() = USER;
            assert_eq!(replay(&other_stop, Verdict::Pass), Ok(Verdict::Pass));
            *other_stop.last_mut().unwrap() = OBSERVATION;
            assert_eq!(replay(&other_stop, Verdict::Fail), Ok(Verdict::Fail));

            assert_eq!(replay(&[END_OF_TEXT], Verdict::Fail), Ok(Verdict::Fail));
            assert_eq!(replay(&good[1..], Verdict::Fail), Ok(Verdict::Fail));
            let mut two_closes = vec![THINK_CLOSE];
            two_closes.extend_from_slice(&good);
            assert_eq!(replay(&two_closes, Verdict::Fail), Ok(Verdict::Fail));
            assert_eq!(
                replay(&good, Verdict::Fail),
                Err(Error::InvalidCommitment("generated verdict"))
            );
            assert_eq!(
                replay(&good[..good.len() - 1], Verdict::Fail),
                Err(Error::InvalidCommitment("truncated generated history"))
            );
            let mut extra = good;
            extra.push(0);
            assert_eq!(
                replay(&extra, Verdict::Pass),
                Err(Error::InvalidCommitment("extended generated history"))
            );
        });
    }
}
