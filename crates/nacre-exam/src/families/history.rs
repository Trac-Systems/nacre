//! Turn boundaries, causal generation and committed history validation.

use nacre_text::{
    ASSISTANT, OBSERVATION, RESPONSE_CLOSE, RESPONSE_OPEN, THINK_CLOSE, THINK_OPEN, VOCAB_SIZE,
    is_stop,
};

use super::{
    BuildUsage, Counters, Error, Job, JobContext, JobSource, Result, SpanDecoder, StageUsage, Turn,
    TurnInput, Verdict, notation, typed,
};

const CALL_TICKET_IDS: usize = 8;
const CALL_REPLY_IDS: usize = CALL_TICKET_IDS + 4;

/// Verify a complete committed history and its terminal verdict.
/// Supply fresh counters for each attempt.
pub fn replay<R: JobSource>(
    job: &Job<R>,
    decoder: &dyn SpanDecoder,
    history: &[u32],
    claimed: Verdict,
    counters: &mut Counters,
) -> Result<Verdict, R> {
    let source = Source::Claimed { history, claimed };
    run_attempt(job, decoder, source, counters).map(|(_, verdict)| verdict)
}

/// Drive Greedy one ID at a time on the causal prefix.
///
/// The callback must select over the entire vocabulary using raw logits and
/// resolve maximum ties in favor of the lowest ID. Propagate scorer errors
/// through the callback result. Supply fresh counters for each attempt.
pub fn greedy<R: JobSource>(
    job: &Job<R>,
    decoder: &dyn SpanDecoder,
    mut next: impl FnMut(&[u32]) -> Result<u32, R>,
    counters: &mut Counters,
) -> Result<(Vec<u32>, Verdict), R> {
    run_attempt(job, decoder, Source::Greedy(&mut next), counters)
}

enum Source<'a, R: JobSource> {
    Claimed {
        history: &'a [u32],
        claimed: Verdict,
    },
    Greedy(&'a mut dyn FnMut(&[u32]) -> Result<u32, R>),
}

fn run_attempt<R: JobSource>(
    job: &Job<R>,
    decoder: &dyn SpanDecoder,
    source: Source<'_, R>,
    counters: &mut Counters,
) -> Result<(Vec<u32>, Verdict), R> {
    drive(
        job,
        source,
        counters,
        |usage| super::build(job, usage),
        |attempt, ids, usage| {
            check_turn(&job.context(), decoder, ids, usage, |input, usage| {
                attempt.check_turn(input, usage)
            })
        },
    )
}

fn drive<R: JobSource, S>(
    job: &Job<R>,
    mut source: Source<'_, R>,
    counters: &mut Counters,
    build: impl FnOnce(&mut BuildUsage) -> Result<(Vec<u32>, S), R>,
    mut check: impl FnMut(S, &[u32], &mut StageUsage) -> Result<Turn<S>, R>,
) -> Result<(Vec<u32>, Verdict), R> {
    if *counters != Counters::default() {
        return Err(Error::InvalidRules("generated counters must be fresh"));
    }
    let metadata = job.resolved();
    let limits = metadata.reservations;
    if let Source::Claimed { history, .. } = &source
        && (history.is_empty()
            || history.len() > limits.output_ids
            || history.iter().any(|&id| id >= VOCAB_SIZE))
    {
        return Err(Error::InvalidCommitment("generated history shape"));
    }

    let (mut prefix, mut state) = build(&mut counters.build)?;
    let usage = &mut counters.check;
    usage.input_ids = prefix.len();
    if metadata.family == 2 {
        let reply_ids = CALL_REPLY_IDS * (2 + usize::from(metadata.level));
        if limits
            .input
            .ids()
            .checked_sub(reply_ids)
            .is_none_or(|initial_limit| prefix.len() > initial_limit)
        {
            return Err(Error::InvalidRules("scripted input length"));
        }
    }
    let mut output = Vec::new();
    let verdict = loop {
        let start = output.len();
        usage.turns += 1;
        let stop = loop {
            let id = match &mut source {
                Source::Claimed { history, .. } => *history
                    .get(output.len())
                    .ok_or(Error::InvalidCommitment("truncated generated history"))?,
                Source::Greedy(next) => next(&prefix)?,
            };
            if id >= VOCAB_SIZE {
                return Err(Error::InvalidRules("generated Greedy ID"));
            }
            output.push(id);
            prefix.push(id);
            usage.output_ids = output.len();
            if is_stop(id) {
                break true;
            }
            if output.len() == limits.output_ids {
                break false;
            }
        };
        if !stop {
            break Verdict::Fail;
        }

        match check(state, &output[start..], usage)? {
            Turn::Fail => break Verdict::Fail,
            Turn::Pass => break Verdict::Pass,
            Turn::Reply { ids, state: next } => {
                if metadata.family != 2 || usage.turns >= 3 + usize::from(metadata.level) {
                    return Err(Error::InvalidRules("generated continuation turn"));
                }
                check_reply::<R>(&ids, limits.input.ids() - usage.input_ids)?;
                usage.input_ids += ids.len();
                prefix.extend_from_slice(&ids);
                if output.len() == limits.output_ids {
                    break Verdict::Fail;
                }
                state = next;
            }
        }
    };

    if let Source::Claimed { history, claimed } = source {
        if output.len() != history.len() {
            return Err(Error::InvalidCommitment("extended generated history"));
        }
        if verdict != claimed {
            return Err(Error::InvalidCommitment("generated verdict"));
        }
    }
    Ok((output, verdict))
}

fn check_reply<R: JobSource>(ids: &[u32], remaining: usize) -> Result<(), R> {
    if ids.len() > remaining {
        return Err(Error::InvalidRules("scripted input length"));
    }
    let [
        RESPONSE_OPEN,
        ticket @ ..,
        RESPONSE_CLOSE,
        ASSISTANT,
        THINK_OPEN,
    ] = ids
    else {
        return Err(Error::InvalidRules("generated reply frame"));
    };
    // IDs 15 through 24 spell ASCII decimal digits.
    if ticket.len() != CALL_TICKET_IDS
        || ticket[0] == 15
        || ticket.iter().any(|id| !(15..=24).contains(id))
    {
        return Err(Error::InvalidRules("generated reply frame"));
    }
    Ok(())
}

fn check_turn<R: JobSource, S>(
    job: &JobContext<'_, R>,
    decoder: &dyn SpanDecoder,
    ids: &[u32],
    usage: &mut StageUsage,
    check: impl FnOnce(TurnInput<'_>, &mut StageUsage) -> Result<Turn<S>, R>,
) -> Result<Turn<S>, R> {
    let call_turn = job.family() == 2;
    let (&stop, body) = ids.split_last().expect("completed turn contains its stop");
    if (stop == OBSERVATION) != call_turn {
        return Ok(Turn::Fail);
    }
    let Some(close) = body.iter().position(|&id| id == THINK_CLOSE) else {
        return Ok(Turn::Fail);
    };
    let (thinking, answer) = (&body[..close], &body[close + 1..]);
    if !call_turn && answer.is_empty() {
        return Ok(Turn::Fail);
    }
    let cap = job.reservations().decoded_bytes;
    let Some(thought) = notation::decode_span(job, decoder, thinking, cap - usage.decoded_bytes)?
    else {
        return Ok(Turn::Fail);
    };
    usage.decoded_bytes += thought.len();
    drop(thought);
    let remaining = cap - usage.decoded_bytes;

    if call_turn {
        let mut left = remaining;
        let parsed = typed::call(job, decoder, answer, &mut left);
        usage.decoded_bytes += remaining - left;
        let Some(call) = parsed? else {
            return Ok(Turn::Fail);
        };
        check(TurnInput::Call(&call), usage)
    } else {
        let Some(answer) = notation::decode_span(job, decoder, answer, remaining)? else {
            return Ok(Turn::Fail);
        };
        usage.decoded_bytes += answer.len();
        check(TurnInput::Answer(&answer), usage)
    }
}

#[cfg(test)]
mod tests {
    use nacre_text::{
        CALL_CLOSE, CALL_OPEN, END_OF_TEXT, KEY_CLOSE, KEY_OPEN, USER, VALUE_CLOSE, VALUE_OPEN,
    };

    use super::*;
    use crate::families::{
        GENERATED_KIND, InputLimit, Reservations, ResolvedJob,
        api::test_support::{NoDecoder, RuleJobs, shadow_jobs, shadow_registry, with_job},
    };

    const INITIAL: [u32; 6] = [154822, 154824, USER, 0, ASSISTANT, THINK_OPEN];
    const ANSWER: [u32; 3] = [THINK_CLOSE, 16, END_OF_TEXT];
    const CALL: [u32; 18] = [
        THINK_CLOSE,
        CALL_OPEN,
        64,
        KEY_OPEN,
        87,
        KEY_CLOSE,
        VALUE_OPEN,
        16,
        15,
        15,
        15,
        15,
        15,
        15,
        15,
        VALUE_CLOSE,
        CALL_CLOSE,
        OBSERVATION,
    ];
    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];

    fn with_band(family: u64, level: u8, test: impl FnOnce(&Job<RuleJobs>)) {
        let registry = shadow_registry();
        let jobs = shadow_jobs(&registry, 2, level);
        let band = jobs
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        test(&Job::validate(&jobs, band.first(), GENERATED_KIND, 0).unwrap());
    }

    struct Decoder<F>(F);

    impl<F: Fn(&[u32], usize) -> nacre_text::Result<String>> SpanDecoder for Decoder<F> {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            (self.0)(ids, remaining)
        }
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
                95 => Ok(0xa9),
                _ => Err(nacre_text::Error::UndecodableId(id)),
            })
            .collect::<nacre_text::Result<Vec<_>>>()?;
        String::from_utf8(bytes).map_err(|error| nacre_text::Error::Utf8(error.utf8_error()))
    }

    fn text_run(
        job: &Job<RuleJobs>,
        source: Source<'_, RuleJobs>,
        decoder: &dyn SpanDecoder,
        counters: &mut Counters,
    ) -> Result<(Vec<u32>, Verdict), RuleJobs> {
        drive(
            job,
            source,
            counters,
            |usage| {
                usage.stage.input_ids = INITIAL.len();
                Ok((INITIAL.to_vec(), ()))
            },
            |(), ids, usage| {
                check_turn(&job.context(), decoder, ids, usage, |input, _| {
                    let TurnInput::Answer(answer) = input else {
                        panic!("ordinary checker received a call");
                    };
                    let mut fields = [0];
                    let valid = notation::integer_list(&job.context(), answer, &mut fields)?;
                    Ok(if valid && fields == [1] {
                        Turn::Pass
                    } else {
                        Turn::Fail
                    })
                })
            },
        )
    }

    struct Unsupported;

    impl JobSource for Unsupported {
        type Key = ();
        type Refusal = (u64, u16);

        fn resolve(&self, _: u64) -> Result<ResolvedJob<()>, Self> {
            Ok(ResolvedJob {
                key: (),
                seed: [0; 32],
                family: 0,
                generator: 2,
                level: 0,
                factor: 1,
                ordinal: 0,
                reservations: Reservations {
                    input: InputLimit::AtMost(512),
                    output_ids: 128,
                    decoded_bytes: 8192,
                    build_work: 134_217_728,
                    check_work: 134_217_728,
                },
            })
        }

        fn family_not_implemented(family: u64, generator: u16) -> Self::Refusal {
            (family, generator)
        }

        fn word(_: &(), _: u8, _: u32) -> nacre_codec::Hash {
            panic!("unsupported generator drew a word")
        }

        fn pick(_: &(), _: u8, _: u32, _: u64) -> std::result::Result<u32, nacre_codec::Error> {
            panic!("unsupported generator made a pick")
        }
    }

    #[test]
    fn public_entry_points_preserve_refusal_and_reject_history_shape() {
        let job = Job::validate(&Unsupported, 1544, GENERATED_KIND, 0).unwrap();
        let mut counters = Counters::default();
        for bad in [&[][..], &[VOCAB_SIZE][..]] {
            assert_eq!(
                replay(&job, &NoDecoder, bad, Verdict::Fail, &mut counters),
                Err(Error::InvalidCommitment("generated history shape"))
            );
        }
        assert_eq!(
            replay(&job, &NoDecoder, &ANSWER, Verdict::Pass, &mut counters),
            Err(Error::FamilyNotImplemented((0, 2)))
        );
        assert_eq!(
            greedy(
                &job,
                &NoDecoder,
                |_| panic!("unsupported generator invoked Greedy"),
                &mut counters
            ),
            Err(Error::FamilyNotImplemented((0, 2)))
        );
        assert_eq!(counters, Counters::default());
    }

    #[test]
    fn greedy_passes_both_answer_stops_and_keeps_causal_prefix() {
        with_job(|job| {
            for stop in [END_OF_TEXT, USER] {
                let expected = [94, 95, THINK_CLOSE, 16, stop];
                let mut generated = 0;
                let mut counters = Counters::default();
                let mut next = |prefix: &[u32]| {
                    assert_eq!(&prefix[..INITIAL.len()], INITIAL);
                    assert_eq!(&prefix[INITIAL.len()..], &expected[..generated]);
                    let id = expected[generated];
                    generated += 1;
                    // The callback owns selection. Make the answer row tie with
                    // the last vocabulary row and select the lower ID.
                    let mut logits = vec![-1; VOCAB_SIZE as usize];
                    logits[id as usize] = 4;
                    logits[VOCAB_SIZE as usize - 1] = 4;
                    Ok(logits
                        .iter()
                        .enumerate()
                        .rev()
                        .max_by_key(|(_, logit)| *logit)
                        .unwrap()
                        .0 as u32)
                };
                assert_eq!(
                    text_run(
                        job,
                        Source::Greedy(&mut next),
                        &Decoder(graphic),
                        &mut counters
                    ),
                    Ok((expected.to_vec(), Verdict::Pass))
                );
                assert_eq!(generated, expected.len());
                assert_eq!(counters.build.stage.input_ids, INITIAL.len());
                assert_eq!(counters.check.input_ids, INITIAL.len());
                assert_eq!(counters.check.output_ids, 5);
                assert_eq!(counters.check.decoded_bytes, 3);
                assert_eq!(counters.check.turns, 1);
            }
        });
    }

    #[test]
    fn syntax_failures_keep_ids_through_the_first_stop() {
        with_job(|job| {
            let cases: &[&[u32]] = &[
                &[END_OF_TEXT],
                &[USER],
                &[OBSERVATION],
                &[THINK_CLOSE, 16, OBSERVATION],
                &[16, 16, END_OF_TEXT],
                &[THINK_CLOSE, THINK_CLOSE, 16, END_OF_TEXT],
                &[THINK_OPEN, THINK_CLOSE, 16, END_OF_TEXT],
                &[VOCAB_SIZE - 1, 16, THINK_CLOSE, 16, END_OF_TEXT],
                &[THINK_CLOSE, VOCAB_SIZE - 1, 16, END_OF_TEXT],
                &[THINK_CLOSE, 16, CALL_CLOSE, END_OF_TEXT],
                &[94, THINK_CLOSE, 16, END_OF_TEXT],
                &[THINK_CLOSE, 16, 95, END_OF_TEXT],
                &[THINK_CLOSE, END_OF_TEXT],
                &[THINK_CLOSE, 16, 16, END_OF_TEXT],
            ];
            for &expected in cases {
                let mut ids = expected.iter().copied();
                let mut next = |_: &[u32]| Ok(ids.next().expect("Greedy read after the stop"));
                let mut counters = Counters::default();
                assert_eq!(
                    text_run(
                        job,
                        Source::Greedy(&mut next),
                        &Decoder(graphic),
                        &mut counters
                    ),
                    Ok((expected.to_vec(), Verdict::Fail)),
                    "history {expected:?}"
                );
                assert_eq!(ids.next(), None);
                assert_eq!(counters.check.output_ids, expected.len());
                assert_eq!(counters.check.turns, 1);
            }

            let mut overflow = vec![THINK_CLOSE];
            overflow.extend(
                b"9223372036854775808"
                    .iter()
                    .map(|&byte| u32::from(byte - b'!')),
            );
            overflow.push(END_OF_TEXT);
            assert_eq!(
                text_run(
                    job,
                    Source::Claimed {
                        history: &overflow,
                        claimed: Verdict::Fail
                    },
                    &Decoder(graphic),
                    &mut Counters::default(),
                ),
                Ok((overflow, Verdict::Fail))
            );
        });
    }

    #[test]
    fn replay_checks_exact_consumption_and_the_verdict_even_on_failure() {
        with_job(|job| {
            let cases = [
                (&ANSWER[..], Verdict::Pass, Ok(Verdict::Pass)),
                (
                    &ANSWER[..],
                    Verdict::Fail,
                    Err(Error::InvalidCommitment("generated verdict")),
                ),
                (
                    &ANSWER[..2],
                    Verdict::Fail,
                    Err(Error::InvalidCommitment("truncated generated history")),
                ),
                (&[THINK_CLOSE, 17, USER], Verdict::Fail, Ok(Verdict::Fail)),
                (
                    &[THINK_CLOSE, 17, USER],
                    Verdict::Pass,
                    Err(Error::InvalidCommitment("generated verdict")),
                ),
                (
                    &[THINK_CLOSE, 16, END_OF_TEXT, 0],
                    Verdict::Pass,
                    Err(Error::InvalidCommitment("extended generated history")),
                ),
                (
                    &[OBSERVATION, 0],
                    Verdict::Fail,
                    Err(Error::InvalidCommitment("extended generated history")),
                ),
            ];
            for (history, claimed, expected) in cases {
                assert_eq!(
                    text_run(
                        job,
                        Source::Claimed { history, claimed },
                        &Decoder(graphic),
                        &mut Counters::default(),
                    )
                    .map(|(_, verdict)| verdict),
                    expected
                );
            }
        });
    }

    #[test]
    fn a_completed_attempt_cannot_reuse_its_counters() {
        with_job(|job| {
            let cap = job.resolved().reservations.decoded_bytes;
            let history = [0, THINK_CLOSE, 16, END_OF_TEXT];
            let decoder = Decoder(|ids: &[u32], remaining| match ids {
                [0] if remaining >= cap - 1 => Ok(" ".repeat(cap - 1)),
                _ => graphic(ids, remaining),
            });
            let mut counters = Counters::default();
            let source = || Source::Claimed {
                history: &history,
                claimed: Verdict::Pass,
            };
            assert_eq!(
                text_run(job, source(), &decoder, &mut counters).map(|(_, verdict)| verdict),
                Ok(Verdict::Pass)
            );
            assert_eq!(counters.check.decoded_bytes, cap);
            let completed = counters;
            assert_eq!(
                text_run(job, source(), &decoder, &mut counters),
                Err(Error::InvalidRules("generated counters must be fresh"))
            );
            assert_eq!(counters, completed);
            assert_eq!(
                text_run(job, source(), &decoder, &mut Counters::default())
                    .map(|(_, verdict)| verdict),
                Ok(Verdict::Pass)
            );
        });
    }

    #[test]
    fn rejects_check_counters_from_a_larger_band_before_decoding() {
        let history = [0, THINK_CLOSE, 16, END_OF_TEXT];
        let source = || Source::Claimed {
            history: &history,
            claimed: Verdict::Pass,
        };
        let mut counters = Counters::default();
        with_band(0, 1, |job| {
            let decoder = Decoder(|ids: &[u32], remaining| match ids {
                [0] => Ok(" ".repeat(8192)),
                _ => graphic(ids, remaining),
            });
            assert_eq!(
                text_run(job, source(), &decoder, &mut counters).map(|(_, verdict)| verdict),
                Ok(Verdict::Pass)
            );
        });
        assert_eq!(counters.check.decoded_bytes, 8193);
        let completed = counters;
        with_band(0, 0, |job| {
            assert_eq!(
                text_run(job, source(), &NoDecoder, &mut counters),
                Err(Error::InvalidRules("generated counters must be fresh"))
            );
        });
        assert_eq!(counters, completed);
    }

    #[test]
    fn rejects_used_build_counters_before_building_or_generating() {
        with_job(|job| {
            let mut counters = Counters::default();
            counters.build.draws.words = 1;
            let before = counters;
            assert_eq!(
                drive::<_, ()>(
                    job,
                    Source::Greedy(&mut |_| panic!("used counters reached Greedy")),
                    &mut counters,
                    |_| panic!("used counters reached build"),
                    |(), _, _| panic!("used counters reached check"),
                ),
                Err(Error::InvalidRules("generated counters must be fresh"))
            );
            assert_eq!(counters, before);
        });
    }

    #[test]
    fn ordinary_turn_requires_an_answer_even_with_a_permissive_checker() {
        with_job(|job| {
            let decoder = Decoder(graphic);
            for stop in [END_OF_TEXT, USER] {
                for (ids, expected) in [
                    (vec![THINK_CLOSE, stop], Verdict::Fail),
                    (vec![THINK_CLOSE, 16, stop], Verdict::Pass),
                ] {
                    let mut checked = false;
                    let turn = check_turn(
                        &job.context(),
                        &decoder,
                        &ids,
                        &mut StageUsage::default(),
                        |_, _| {
                            checked = true;
                            Ok(Turn::<()>::Pass)
                        },
                    )
                    .unwrap();
                    assert_eq!(matches!(turn, Turn::Pass), expected == Verdict::Pass);
                    assert_eq!(checked, expected == Verdict::Pass);
                }
            }
        });
    }

    #[test]
    fn decoder_and_callback_errors_remain_distinct_from_failed_answers() {
        with_job(|job| {
            let unavailable = Decoder(|_: &[u32], _: usize| Err(nacre_text::Error::Pin("fixture")));
            let source = Source::Claimed {
                history: &ANSWER,
                claimed: Verdict::Fail,
            };
            assert_eq!(
                text_run(job, source, &unavailable, &mut Counters::default()),
                Err(Error::PendingDependency("generated span decoder"))
            );
            let mut next = |_: &[u32]| Err(Error::PendingDependency("fixture Greedy"));
            assert_eq!(
                text_run(
                    job,
                    Source::Greedy(&mut next),
                    &NoDecoder,
                    &mut Counters::default()
                ),
                Err(Error::PendingDependency("fixture Greedy"))
            );
            let mut next = |_: &[u32]| Ok(VOCAB_SIZE);
            assert_eq!(
                text_run(
                    job,
                    Source::Greedy(&mut next),
                    &NoDecoder,
                    &mut Counters::default()
                ),
                Err(Error::InvalidRules("generated Greedy ID"))
            );
        });
    }

    #[test]
    fn output_limit_includes_final_stop_at_every_band() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_band(0, level, |job| {
                let cap = 128 * factor;
                assert_eq!(job.resolved().reservations.output_ids, cap);
                for len in cap - 1..=cap + 1 {
                    let mut history = vec![0; len - ANSWER.len()];
                    history.extend_from_slice(&ANSWER);
                    let mut counters = Counters::default();
                    let mut ids = history.iter().copied();
                    let mut next = |_: &[u32]| Ok(ids.next().expect("Greedy exceeded script"));
                    let want = if len <= cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    assert_eq!(
                        text_run(
                            job,
                            Source::Greedy(&mut next),
                            &Decoder(graphic),
                            &mut counters
                        ),
                        Ok((history[..len.min(cap)].to_vec(), want))
                    );
                    assert_eq!(counters.check.output_ids, len.min(cap));
                    assert_eq!(counters.check.turns, 1);
                    assert_eq!(ids.next(), (len > cap).then_some(END_OF_TEXT));
                    let expected = if len <= cap {
                        Ok((history.clone(), Verdict::Pass))
                    } else {
                        Err(Error::InvalidCommitment("generated history shape"))
                    };
                    assert_eq!(
                        text_run(
                            job,
                            Source::Claimed {
                                history: &history,
                                claimed: Verdict::Pass
                            },
                            &Decoder(graphic),
                            &mut Counters::default(),
                        ),
                        expected
                    );
                    if len > cap {
                        for actual_len in [cap - 1, cap] {
                            assert_eq!(
                                text_run(
                                    job,
                                    Source::Claimed {
                                        history: &history[..actual_len],
                                        claimed: Verdict::Fail
                                    },
                                    &NoDecoder,
                                    &mut Counters::default(),
                                )
                                .map(|(_, verdict)| verdict),
                                if actual_len < cap {
                                    Err(Error::InvalidCommitment("truncated generated history"))
                                } else {
                                    Ok(Verdict::Fail)
                                }
                            );
                        }
                    }
                }
            });
        }
    }

    #[test]
    fn ordinary_byte_limit_includes_thinking_and_answer_at_every_band() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_band(0, level, |job| {
                let cap = 8192 * factor;
                assert_eq!(job.resolved().reservations.decoded_bytes, cap);
                let history = [0, THINK_CLOSE, 16, USER];
                for total in cap - 1..=cap + 1 {
                    let decoder = Decoder(|ids: &[u32], remaining| match ids {
                        [0] => {
                            assert_eq!(remaining, cap);
                            Ok(" ".repeat(total - 1))
                        }
                        [16] => {
                            assert_eq!(remaining, cap + 1 - total);
                            graphic(ids, remaining)
                        }
                        _ => panic!("unexpected ordinary span {ids:?}"),
                    });
                    let mut counters = Counters::default();
                    let claimed = if total <= cap {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    };
                    assert_eq!(
                        text_run(
                            job,
                            Source::Claimed {
                                history: &history,
                                claimed
                            },
                            &decoder,
                            &mut counters
                        ),
                        Ok((history.to_vec(), claimed))
                    );
                    assert_eq!(counters.check.decoded_bytes, total.min(cap));
                    assert_eq!(counters.check.output_ids, history.len());
                }
            });
        }
    }

    fn reply(completed: usize) -> Vec<u32> {
        vec![
            RESPONSE_OPEN,
            16,
            15,
            15,
            15,
            15,
            15,
            15,
            15 + completed as u32,
            RESPONSE_CLOSE,
            ASSISTANT,
            THINK_OPEN,
        ]
    }

    fn call_run(
        job: &Job<RuleJobs>,
        source: Source<'_, RuleJobs>,
        initial: Vec<u32>,
        decoder: &dyn SpanDecoder,
        counters: &mut Counters,
    ) -> Result<(Vec<u32>, Verdict), RuleJobs> {
        drive(
            job,
            source,
            counters,
            |usage| {
                usage.stage.input_ids = initial.len();
                Ok((initial, 0))
            },
            |state, ids, usage| {
                check_turn(&job.context(), decoder, ids, usage, |input, _| {
                    let TurnInput::Call(call) = input else {
                        panic!("call checker received an ordinary answer");
                    };
                    assert_eq!(call.name(), "a");
                    assert_eq!(call.fields()[0].value, crate::Value::Integer(10_000_000));
                    let completed = state + 1;
                    Ok(if completed == 3 + usize::from(job.resolved().level) {
                        Turn::Pass
                    } else {
                        Turn::Reply {
                            ids: reply(completed),
                            state: completed,
                        }
                    })
                })
            },
        )
    }

    #[test]
    fn continuations_insert_exact_replies_once_and_replay_only_generated_ids() {
        with_band(2, 7, |job| {
            let mut prefix = INITIAL.to_vec();
            let mut expected = Vec::new();
            for turn in 1..=10 {
                for id in CALL {
                    expected.push((prefix.len(), id));
                    prefix.push(id);
                }
                if turn < 10 {
                    prefix.extend(reply(turn));
                }
            }
            let mut events = expected.iter().copied();
            let mut next = |actual: &[u32]| {
                let (offset, id) = events.next().expect("Greedy read after final call");
                assert_eq!(actual, &prefix[..offset]);
                Ok(id)
            };
            let mut counters = Counters::default();
            let output = CALL.repeat(10);
            assert_eq!(
                call_run(
                    job,
                    Source::Greedy(&mut next),
                    INITIAL.to_vec(),
                    &Decoder(graphic),
                    &mut counters
                ),
                Ok((output.clone(), Verdict::Pass))
            );
            assert_eq!(events.next(), None);
            assert_eq!(
                counters.check,
                StageUsage {
                    input_ids: 114,
                    output_ids: 180,
                    decoded_bytes: 100,
                    turns: 10,
                    ..StageUsage::default()
                }
            );

            for (history, expected) in [
                (output.clone(), Ok((output.clone(), Verdict::Pass))),
                (
                    output[..output.len() - 1].to_vec(),
                    Err(Error::InvalidCommitment("truncated generated history")),
                ),
                (
                    [output.as_slice(), &[0]].concat(),
                    Err(Error::InvalidCommitment("extended generated history")),
                ),
                (
                    [&output[..CALL.len()], &reply(1), &output[CALL.len()..]].concat(),
                    Err(Error::InvalidCommitment("extended generated history")),
                ),
            ] {
                assert_eq!(
                    call_run(
                        job,
                        Source::Claimed {
                            history: &history,
                            claimed: Verdict::Pass
                        },
                        INITIAL.to_vec(),
                        &Decoder(graphic),
                        &mut Counters::default(),
                    ),
                    expected
                );
            }
        });
    }

    #[test]
    fn longest_scripted_path_must_fit_even_when_greedy_stops_early() {
        with_band(2, 0, |job| {
            for initial_len in [487, 488, 489] {
                let expected = if initial_len <= 488 {
                    Ok((vec![END_OF_TEXT], Verdict::Fail))
                } else {
                    Err(Error::InvalidRules("scripted input length"))
                };
                let mut callbacks = 0;
                let mut next = |_: &[u32]| {
                    callbacks += 1;
                    Ok(END_OF_TEXT)
                };
                let mut counters = Counters::default();
                assert_eq!(
                    call_run(
                        job,
                        Source::Greedy(&mut next),
                        vec![0; initial_len],
                        &Decoder(graphic),
                        &mut counters,
                    ),
                    expected,
                    "initial length {initial_len}"
                );
                assert_eq!(callbacks, usize::from(initial_len <= 488));

                let mut counters = Counters::default();
                assert_eq!(
                    call_run(
                        job,
                        Source::Claimed {
                            history: &[END_OF_TEXT],
                            claimed: Verdict::Fail,
                        },
                        vec![0; initial_len],
                        &Decoder(graphic),
                        &mut counters,
                    ),
                    expected,
                    "replay initial length {initial_len}"
                );
                assert_eq!(counters.check.output_ids, usize::from(initial_len <= 488));
            }
        });
    }

    #[test]
    fn scripted_input_limit_covers_the_longest_call_path_at_every_band() {
        for (level, factor) in (0..=7).zip(FACTORS) {
            with_band(2, level, |job| {
                let cap = 512 * factor;
                assert_eq!(job.resolved().reservations.input.ids(), cap);
                let turns = usize::from(level) + 3;
                let output = super::super::witness(
                    job,
                    notation::fixture_space(),
                    &mut BuildUsage::default(),
                )
                .unwrap();
                assert_eq!(output.len(), 18 * turns);
                let scripted = 12 * (turns - 1);
                let decoder = Decoder(graphic);
                for size in cap - 1..=cap + 1 {
                    let mut counters = Counters::default();
                    assert_eq!(
                        drive(
                            job,
                            Source::Claimed {
                                history: &output,
                                claimed: Verdict::Pass
                            },
                            &mut counters,
                            |usage| {
                                let (mut prompt, attempt) = super::super::build(job, usage)?;
                                // Pad the initial context to place the real prompt and
                                // every reply at the band's input boundary.
                                let padding = size - scripted - prompt.len();
                                prompt.splice(..0, std::iter::repeat_n(0, padding));
                                usage.stage.input_ids = prompt.len();
                                Ok((prompt, attempt))
                            },
                            |attempt, ids, usage| {
                                check_turn(&job.context(), &decoder, ids, usage, |input, usage| {
                                    attempt.check_turn(input, usage)
                                })
                            },
                        ),
                        if size <= cap {
                            Ok((output.clone(), Verdict::Pass))
                        } else {
                            Err(Error::InvalidRules("scripted input length"))
                        },
                        "e={level}, total input IDs={size}"
                    );
                    assert_eq!(
                        counters.check.input_ids,
                        if size <= cap { size } else { size - scripted }
                    );
                    assert_eq!(counters.check.turns, if size <= cap { turns } else { 0 });
                }
            });
        }
    }

    #[test]
    fn byte_limit_accumulates_call_spans_across_turns() {
        with_band(2, 0, |job| {
            let cap = job.resolved().reservations.decoded_bytes;
            let history = [&[0][..], &CALL.repeat(3)].concat();
            for total in cap - 1..=cap + 1 {
                let decoder = Decoder(|ids: &[u32], remaining| match ids {
                    [0] => {
                        assert_eq!(remaining, cap);
                        Ok(" ".repeat(total - 30))
                    }
                    _ => graphic(ids, remaining),
                });
                let mut counters = Counters::default();
                let claimed = if total <= cap {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                };
                assert_eq!(
                    call_run(
                        job,
                        Source::Claimed {
                            history: &history,
                            claimed
                        },
                        INITIAL.to_vec(),
                        &decoder,
                        &mut counters,
                    ),
                    Ok((history.clone(), claimed))
                );
                let charged = if claimed == Verdict::Pass {
                    total
                } else {
                    cap - 7
                };
                assert_eq!(counters.check.decoded_bytes, charged);
                assert_eq!(counters.check.input_ids, INITIAL.len() + 24);
                assert_eq!(counters.check.turns, 3);
            }
        });
    }

    #[test]
    fn failed_calls_keep_bytes_of_spans_already_decoded() {
        with_band(2, 7, |job| {
            let cap = job.resolved().reservations.decoded_bytes;
            let mut duplicate = CALL[..CALL.len() - 2].to_vec();
            duplicate.extend_from_slice(&CALL[3..]);
            let mut over_budget = vec![0];
            over_budget.extend_from_slice(&CALL);
            for (ids, expected_bytes) in [(duplicate, 19), (over_budget, cap - 7)] {
                let decoder = Decoder(|ids: &[u32], remaining| match ids {
                    [0] => {
                        assert_eq!(remaining, cap);
                        Ok(" ".repeat(cap - 9))
                    }
                    _ => graphic(ids, remaining),
                });
                let mut usage = StageUsage::default();
                let turn = check_turn(
                    &job.context(),
                    &decoder,
                    &ids,
                    &mut usage,
                    |_, _| -> Result<Turn<()>, RuleJobs> { panic!("rejected call reached family") },
                )
                .unwrap();
                assert!(matches!(turn, Turn::Fail));
                assert_eq!(usage.decoded_bytes, expected_bytes);
            }
        });
    }

    #[test]
    fn observation_at_output_limit_can_pass_or_exhaust_a_continuation() {
        with_band(2, 7, |job| {
            let limits = job.resolved().reservations;
            let cap = limits.output_ids;
            for (calls, late_failure, verdict, scripted) in [
                (1, false, Verdict::Fail, 12),
                (10, false, Verdict::Pass, 108),
                (10, true, Verdict::Fail, 108),
            ] {
                let mut history = vec![0; cap - CALL.len() * calls];
                history.extend(CALL.repeat(calls));
                if late_failure {
                    history[cap - 2] = CALL_OPEN;
                }
                let decoder = Decoder(|ids: &[u32], remaining| {
                    if ids.len() > 1 && ids[0] == 0 {
                        assert_eq!(remaining, limits.decoded_bytes);
                        Ok(" ".repeat(remaining - 10 * calls))
                    } else {
                        graphic(ids, remaining)
                    }
                });
                let mut seen = 0;
                let mut next = |_: &[u32]| {
                    let id = history[seen];
                    seen += 1;
                    Ok(id)
                };
                let mut counters = Counters::default();
                assert_eq!(
                    call_run(
                        job,
                        Source::Greedy(&mut next),
                        INITIAL.to_vec(),
                        &decoder,
                        &mut counters,
                    ),
                    Ok((history.clone(), verdict))
                );
                assert_eq!(seen, cap);
                assert_eq!(counters.check.input_ids, INITIAL.len() + scripted);
                assert_eq!(counters.check.output_ids, cap);
                assert_eq!(counters.check.turns, calls);
                assert_eq!(
                    counters.check.decoded_bytes,
                    limits.decoded_bytes - if late_failure { 10 } else { 0 }
                );
            }
        });
    }

    #[test]
    fn call_turn_rejects_bad_stops_and_non_call_payloads() {
        with_band(2, 0, |job| {
            let mut wrong_stop = CALL.to_vec();
            *wrong_stop.last_mut().unwrap() = USER;
            let malformed = [
                wrong_stop,
                vec![THINK_CLOSE, 16, OBSERVATION],
                vec![THINK_CLOSE, CALL_OPEN, THINK_CLOSE, CALL_CLOSE, OBSERVATION],
                vec![
                    THINK_CLOSE,
                    CALL_OPEN,
                    CALL_CLOSE,
                    CALL_OPEN,
                    CALL_CLOSE,
                    OBSERVATION,
                ],
            ];
            for history in malformed {
                let claimed = Verdict::Fail;
                assert_eq!(
                    call_run(
                        job,
                        Source::Claimed {
                            history: &history,
                            claimed
                        },
                        INITIAL.to_vec(),
                        &Decoder(graphic),
                        &mut Counters::default(),
                    ),
                    Ok((history, claimed))
                );
            }
        });
    }

    #[test]
    fn validates_reply_length_and_markers_even_at_output_exhaustion() {
        with_band(2, 0, |job| {
            let valid = reply(1);
            let mut short = valid.clone();
            short.remove(2);
            let mut long = valid.clone();
            long.insert(2, 16);
            let mut cases = vec![(short, false), (valid.clone(), true), (long, false)];
            for (index, replacement) in [
                (0, 0),
                (1, 15),
                (4, VOCAB_SIZE),
                (5, OBSERVATION),
                (11, THINK_CLOSE),
            ] {
                let mut malformed = valid.clone();
                malformed[index] = replacement;
                cases.push((malformed, false));
            }

            for exhausted in [false, true] {
                let padding = if exhausted {
                    job.resolved().reservations.output_ids - CALL.len()
                } else {
                    0
                };
                let mut history = vec![0; padding];
                history.extend(CALL);
                let first_stop = history.len();
                if !exhausted {
                    history.extend(CALL);
                }

                for (ids, valid_frame) in &cases {
                    let mut seen = 0;
                    let mut next = |prefix: &[u32]| {
                        if seen == first_stop {
                            assert!(*valid_frame && !exhausted);
                            assert_eq!(&prefix[INITIAL.len() + first_stop..], valid);
                        }
                        let id = history[seen];
                        seen += 1;
                        Ok(id)
                    };
                    let mut counters = Counters::default();
                    let result = drive(
                        job,
                        Source::Greedy(&mut next),
                        &mut counters,
                        |_| Ok((INITIAL.to_vec(), true)),
                        |first, _, _| {
                            Ok(if first {
                                Turn::Reply {
                                    ids: ids.clone(),
                                    state: false,
                                }
                            } else {
                                Turn::Pass
                            })
                        },
                    );
                    assert_eq!(
                        result,
                        if !valid_frame {
                            Err(Error::InvalidRules("generated reply frame"))
                        } else {
                            let verdict = if exhausted {
                                Verdict::Fail
                            } else {
                                Verdict::Pass
                            };
                            Ok((history.clone(), verdict))
                        },
                        "reply {ids:?}, exhausted {exhausted}"
                    );
                    assert_eq!(
                        seen,
                        if *valid_frame && !exhausted {
                            history.len()
                        } else {
                            first_stop
                        }
                    );
                    assert_eq!(
                        counters.check.input_ids,
                        INITIAL.len() + if *valid_frame { CALL_REPLY_IDS } else { 0 }
                    );
                }
            }
        });
    }

    #[test]
    fn rejects_continuation_past_path_length() {
        for (family, max_turns) in [(0, 1), (2, 10)] {
            with_band(family, 7, |job| {
                let history = CALL.repeat(max_turns + 1);
                for terminal in max_turns.saturating_sub(1)..=max_turns + 1 {
                    if terminal == 0 {
                        continue;
                    }
                    let mut counters = Counters::default();
                    assert_eq!(
                        drive(
                            job,
                            Source::Claimed {
                                history: &history[..terminal * CALL.len()],
                                claimed: Verdict::Pass
                            },
                            &mut counters,
                            |_| Ok((INITIAL.to_vec(), 1)),
                            |turn, _, _| Ok(if turn == terminal {
                                Turn::Pass
                            } else {
                                Turn::Reply {
                                    ids: reply(turn),
                                    state: turn + 1,
                                }
                            }),
                        )
                        .map(|(_, verdict)| verdict),
                        if terminal <= max_turns {
                            Ok(Verdict::Pass)
                        } else {
                            Err(Error::InvalidRules("generated continuation turn"))
                        }
                    );
                    assert_eq!(counters.check.turns, terminal.min(max_turns));
                }
            });
        }
    }
}
