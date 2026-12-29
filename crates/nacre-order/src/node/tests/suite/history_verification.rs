use std::{collections::BTreeMap, path::PathBuf, sync::OnceLock};

use nacre_codec::{List, SortedSet, exam::QUOTAS};
use nacre_exam::{Check, Guard};
use nacre_rules::outcome::{GenerationKey, Plan, Registry, Schedule};
use nacre_scorer::{F, Mode, Sequence};
use nacre_text::{
    CALL_CLOSE, CALL_OPEN, END_OF_TEXT, KEY_CLOSE, KEY_OPEN, OBSERVATION, RESPONSE_CLOSE,
    RESPONSE_OPEN, THINK_CLOSE, THINK_OPEN, Tokenizer, VALUE_CLOSE, VALUE_OPEN, VOCAB_SIZE,
};

use crate::node::{
    Failure,
    capacity::MemoryAllowance,
    policy1::{
        history::HistoryVerifier,
        row::{ItemWriter, RowLayout},
    },
    scoring::Job,
};
use crate::{BlockVersion, ComparisonShape};

const STORED: u64 = nacre_exam::DRAW_ROWS as u64;
const FIRST_GUARD: u64 = STORED - 32;
const ORDINALS: [u32; STORED as usize] = [0; STORED as usize];
const SEED: [u8; 32] = [0; 32];

fn tokenizer() -> &'static Tokenizer {
    static TOKENIZER: OnceLock<Tokenizer> = OnceLock::new();
    TOKENIZER.get_or_init(|| {
        let path = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .map(PathBuf::from)
            .expect("set NACRE_TEXT_TOKENIZER_DIR");
        Tokenizer::load(path).expect("load pinned tokenizer")
    })
}

fn schedule(family: u64, generator: u16, level: u8, scale: u32) -> Schedule {
    let mut families = Registry::launch().families().to_vec();
    families[family as usize].enabled = true;
    families[family as usize].generator = generator;
    let registry = Registry::new(families).unwrap();
    let mut levels = vec![0; registry.families().len()];
    levels[family as usize] = level;
    Plan::new(&registry, scale, levels)
        .unwrap()
        .schedule(&registry)
        .unwrap()
}

fn jobs() -> Vec<Job> {
    // History-free rows require no forward execution. Use the actual guard
    // evaluator with a closed-thinking exact-match harness on guard rows.
    (0..STORED)
        .map(|pos| {
            if pos < FIRST_GUARD {
                Job::Loss(Sequence {
                    ids: vec![],
                    first: 0,
                })
            } else {
                Job::Generation(
                    Guard {
                        prompt: List::new(nacre_text::GUARD_SUFFIX.to_vec()).unwrap(),
                        minimum: 1,
                        check: Check::Exact(
                            SortedSet::new(vec![List::new(vec![0]).unwrap()]).unwrap(),
                        ),
                    },
                    Box::new([Mode::Greedy; 4]),
                )
            }
        })
        .collect()
}

fn kind(position: u64) -> usize {
    let mut end = 0;
    QUOTAS
        .iter()
        .position(|&n| {
            end += u64::from(n);
            position < end
        })
        .unwrap_or(25)
}

fn panel<'a>(
    layout: RowLayout<'_>,
    shape: ComparisonShape,
    mut endpoint: impl FnMut(u64, u64, usize) -> Option<(u64, &'a [u32])>,
) -> Vec<u8> {
    let mut writer = ItemWriter::new(Vec::new(), shape, Some(layout)).unwrap();
    for flat in 0..shape.item_count() {
        let (comparison, position) = shape.locate(flat).unwrap();
        let kind = kind(position);
        let checks: &[u64] = match kind {
            9 | 15 => &[0],
            16 => &[0, 0],
            _ => &[],
        };
        let ordinary: (u64, &[u32]) = match kind {
            17..=24 => (F, &[0, END_OF_TEXT]),
            25 => (0, &[END_OF_TEXT]),
            _ => (0, &[]),
        };
        let results = [0, 1].map(|side| endpoint(comparison, position, side).unwrap_or(ordinary));
        writer
            .push(
                results.map(|(value, _)| (value, checks)),
                results.map(|(_, ids)| ids),
            )
            .unwrap();
    }
    writer.finish().unwrap()
}

fn ascii(text: &str) -> impl Iterator<Item = u32> + '_ {
    text.bytes().map(|byte| u32::from(byte - b'!'))
}

fn answer(text: &str) -> Vec<u32> {
    std::iter::once(THINK_CLOSE)
        .chain(ascii(text))
        .chain([END_OF_TEXT])
        .collect()
}

fn integer_answer(key: GenerationKey, factor: u16) -> Vec<u32> {
    let draw = |index| {
        let pick = key.pick(0, index, 199_999_998).unwrap();
        i64::from(pick) - 99_999_999 + i64::from(pick >= 99_999_999)
    };
    let total: i64 = (0..4 * u32::from(factor))
        .map(|i| draw(2 * i) * draw(2 * i + 1))
        .sum();
    answer(&total.to_string())
}

fn assert_invalid(result: crate::node::Result<()>, field: &'static str) {
    assert!(
        matches!(result, Err(Failure::Invalid(value)) if value == field),
        "{result:?}"
    );
}

#[test]
fn checks_every_position_and_shared_endpoint_with_no_sample() {
    let schedule = schedule(0, 1, 0, 1);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 2).unwrap();
    let jobs = jobs();
    let verifier = HistoryVerifier::new(
        layout,
        SEED,
        Some(tokenizer()),
        MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap();
    let last = schedule.rows() - 1;
    let correct = integer_answer(schedule.job(SEED, last).unwrap(), 1);
    let raw = panel(layout, shape, |c, p, side| {
        (c == 2 && p == last && side == 1).then_some((F, correct.as_slice()))
    });
    let mut visited = vec![[false; 3]; schedule.rows() as usize];
    verifier
        .verify_panel(
            &raw,
            shape.item_count(),
            shape,
            &jobs,
            |row, side, counters| {
                let endpoint = row.comparison as usize - 1 + side;
                assert!(!std::mem::replace(
                    &mut visited[row.position as usize][endpoint],
                    true
                ));
                if row.kind == 25 {
                    let counters = counters.unwrap();
                    assert_eq!(counters.build.draws.words, 8);
                    assert_eq!(counters.check.turns, 1);
                    assert_eq!(
                        counters.check.output_ids,
                        row.histories[side].tokens().len()
                    );
                } else {
                    assert!(counters.is_none());
                }
            },
        )
        .unwrap();
    assert!(visited.into_iter().all(|row| row == [true; 3]));

    let check_at_capacity = |bytes| {
        HistoryVerifier::new(
            layout,
            SEED,
            Some(tokenizer()),
            MemoryAllowance::new(Some(bytes)),
        )
        .unwrap()
        .verify_panel(&raw, shape.item_count(), shape, &jobs, |_, _, _| {})
    };
    let Failure::CapacityPending(report) = check_at_capacity(1 << 20).unwrap_err() else {
        panic!("expected a generated scratch reservation wait");
    };
    let required = report.additional_memory;
    let Failure::CapacityPending(report) = check_at_capacity(required - 1).unwrap_err() else {
        panic!("expected a one-byte shortage");
    };
    assert_eq!(report.memory_shortfall, Some(1));
    check_at_capacity(required).unwrap();
    check_at_capacity(required + 1).unwrap();

    for (history, value, field) in [
        (correct.as_slice(), 0, "generated verdict"),
        (
            &correct[..correct.len() - 1],
            0,
            "truncated generated history",
        ),
    ] {
        let bad = panel(layout, shape, |c, p, side| {
            (c == 2 && p == last && side == 1).then_some((value, history))
        });
        assert_invalid(
            verifier.verify_panel(&bad, shape.item_count(), shape, &jobs, |_, _, _| {}),
            field,
        );
    }
    let joined = panel(layout, shape, |c, p, side| {
        (c == 2 && p == last && side == 0).then_some((0, &[0, END_OF_TEXT][..]))
    });
    assert_invalid(
        verifier.verify_panel(&joined, shape.item_count(), shape, &jobs, |_, _, _| {
            panic!("preflight")
        }),
        "shared score endpoint",
    );
    for count in [shape.item_count() - 1, shape.item_count() + 1] {
        assert!(
            verifier
                .verify_panel(&raw, count, shape, &jobs, |_, _, _| panic!("preflight"))
                .is_err()
        );
    }
    let mut invalid_id = raw.clone();
    let last_id = invalid_id.len() - 4;
    invalid_id[last_id..].copy_from_slice(&VOCAB_SIZE.to_le_bytes());
    assert!(matches!(
        verifier.verify_panel(
            &invalid_id,
            shape.item_count(),
            shape,
            &jobs,
            |_, _, _| panic!("preflight")
        ),
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "item history ID"
        )))
    ));
}

#[test]
fn complete_invalid_turns_and_last_allowed_stop_are_distinct() {
    let schedule = schedule(0, 1, 7, 2);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap();
    let jobs = jobs();
    let verifier = HistoryVerifier::new(
        layout,
        SEED,
        Some(tokenizer()),
        MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap();
    let band = schedule.bands()[1];
    let position = band.first();
    let answer = integer_answer(schedule.job(SEED, position).unwrap(), band.factor());
    let mut exact = vec![0; band.output_ids() - answer.len()];
    exact.extend_from_slice(&answer);
    let shorter = &exact[1..];
    let mut longer = exact.clone();
    longer.push(0);
    let mut exhausted = exact.clone();
    *exhausted.last_mut().unwrap() = 0;
    let invalid_utf8 = (0..256)
        .find(|&id| {
            matches!(
                tokenizer().decode_ordinary_bounded(&[id], 8),
                Err(nacre_text::Error::Utf8(_))
            )
        })
        .unwrap();
    let mid_span = [invalid_utf8, THINK_CLOSE, 15, END_OF_TEXT];
    let bad_syntax = [THINK_CLOSE, THINK_CLOSE, 17, 18, END_OF_TEXT];
    for (history, value) in [
        (shorter, F),
        (&exact, F),
        (&exhausted, 0),
        (&mid_span, 0),
        (&bad_syntax, 0),
    ] {
        let raw = panel(layout, shape, |_, p, side| {
            (p == position && side == 1).then_some((value, history))
        });
        verifier
            .verify_panel(
                &raw,
                shape.item_count(),
                shape,
                &jobs,
                |row, side, counters| {
                    if row.position == position && side == 1 {
                        let counters = counters.unwrap();
                        assert_eq!(counters.check.output_ids, history.len());
                        assert_eq!(counters.build.draws.words, 8 * u32::from(band.factor()));
                    }
                },
            )
            .unwrap();
    }
    assert!(
        layout
            .write_row(
                &mut Vec::new(),
                1,
                position,
                [(F, &[]); 2],
                [&longer, &exact]
            )
            .is_err()
    );

    let mut extended = bad_syntax.to_vec();
    extended.push(0);
    for (history, field) in [
        (&bad_syntax[..4], "truncated generated history"),
        (extended.as_slice(), "extended generated history"),
    ] {
        let raw = panel(layout, shape, |_, p, side| {
            (p == position && side == 1).then_some((0, history))
        });
        assert_invalid(
            verifier.verify_panel(&raw, shape.item_count(), shape, &jobs, |_, _, _| {}),
            field,
        );
    }
}

fn distinct(key: GenerationKey, stream: u8, population: u32, count: u32) -> Vec<u32> {
    let mut swapped = BTreeMap::new();
    (0..count)
        .map(|i| {
            let j = i + key.pick(stream, i, u64::from(population - i)).unwrap();
            let selected = swapped.remove(&j).unwrap_or(j);
            if j != i {
                let current = swapped.remove(&i).unwrap_or(i);
                swapped.insert(j, current);
            }
            selected
        })
        .collect()
}

fn call(name: u32, ticket: u32) -> Vec<u32> {
    [
        THINK_CLOSE,
        CALL_OPEN,
        name + 64,
        KEY_OPEN,
        87,
        KEY_CLOSE,
        VALUE_OPEN,
    ]
    .into_iter()
    .chain(ascii(&ticket.to_string()))
    .chain([VALUE_CLOSE, CALL_CLOSE, OBSERVATION])
    .collect()
}

#[test]
fn scripted_continuation_rejects_replies_in_output_and_consumes_bad_last_call() {
    let schedule = schedule(2, 1, 0, 1);
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ORDINALS).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap();
    let jobs = jobs();
    let verifier = HistoryVerifier::new(
        layout,
        SEED,
        Some(tokenizer()),
        MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap();
    let key = schedule.job(SEED, STORED).unwrap();
    let functions = distinct(key, 1, 26, 6);
    let tickets = distinct(key, 2, 90_000_000, 5);
    let path = key.pick(3, 0, 2).unwrap() as usize;
    let ticket = |slot| 10_000_000 + tickets[slot];
    let first = call(functions[3 * path], ticket(0));
    let second = call(functions[3 * path + 1], ticket(2 * path + 1));
    let third = call(functions[3 * path + 2], ticket(2 * path + 2));
    let correct = [first.as_slice(), &second, &third].concat();
    let wrong = [first.as_slice(), &second, &call(functions[3 * path + 2], 0)].concat();
    let mut alternate_thinking = correct.clone();
    alternate_thinking.insert(0, 0);

    for (ids, value) in [(&correct, F), (&alternate_thinking, F), (&wrong, 0)] {
        let raw = panel(layout, shape, |_, p, side| {
            (p == STORED && side == 1).then_some((value, ids.as_slice()))
        });
        verifier
            .verify_panel(
                &raw,
                shape.item_count(),
                shape,
                &jobs,
                |row, side, counters| {
                    if row.position == STORED && side == 1 {
                        let counters = counters.unwrap();
                        assert_eq!(counters.check.turns, 3);
                        assert_eq!(
                            counters.check.input_ids,
                            counters.build.stage.input_ids + 24
                        );
                        assert_eq!(counters.check.output_ids, ids.len());
                    }
                },
            )
            .unwrap();
    }

    let reply: Vec<_> = [RESPONSE_OPEN]
        .into_iter()
        .chain(ascii(&ticket(2 * path + 1).to_string()))
        .chain([RESPONSE_CLOSE, nacre_text::ASSISTANT, THINK_OPEN])
        .collect();
    let copied_reply = [first.as_slice(), &reply, &second, &third].concat();
    let extra = [wrong.as_slice(), &[END_OF_TEXT]].concat();
    for (ids, value, field) in [
        (copied_reply.as_slice(), F, "extended generated history"),
        (first.as_slice(), 0, "truncated generated history"),
        (extra.as_slice(), 0, "extended generated history"),
    ] {
        let raw = panel(layout, shape, |_, p, side| {
            (p == STORED && side == 1).then_some((value, ids))
        });
        assert_invalid(
            verifier.verify_panel(&raw, shape.item_count(), shape, &jobs, |_, _, _| {}),
            field,
        );
    }
}

#[test]
fn zero_scale_migration_idle_pending_and_unsupported_are_distinct() {
    let held = schedule(0, 2, 0, 0);
    let layout = RowLayout::new(BlockVersion::Active, Some(&held), &ORDINALS).unwrap();
    let memory = MemoryAllowance::new(Some(u128::MAX));
    let missing = HistoryVerifier::new(layout, SEED, None, memory).unwrap();
    missing
        .verify_panel(&[0], 0, ComparisonShape::ordinary(), &[], |_, _, _| {
            panic!("idle endpoint")
        })
        .unwrap();
    let shape = ComparisonShape::migration();
    let jobs = jobs();
    let raw = panel(layout, shape, |_, _, _| None);
    assert!(matches!(
        missing.verify_panel(&raw, shape.item_count(), shape, &jobs, |_, _, _| {}),
        Err(Failure::Pending)
    ));
    let verifier = HistoryVerifier::new(layout, SEED, Some(tokenizer()), memory).unwrap();
    let mut count = 0;
    verifier
        .verify_panel(
            &raw,
            shape.item_count(),
            shape,
            &jobs,
            |row, _, counters| {
                assert_eq!(row.comparison, 0);
                assert!(counters.is_none());
                count += 1;
            },
        )
        .unwrap();
    assert_eq!(count, 2 * STORED);
    for available in [None, Some(0)] {
        let limited = HistoryVerifier::new(
            layout,
            SEED,
            Some(tokenizer()),
            MemoryAllowance::new(available),
        )
        .unwrap();
        assert!(
            limited
                .verify_panel(&raw, shape.item_count(), shape, &jobs, |row, _, _| assert!(
                    row.position < FIRST_GUARD
                ))
                .unwrap_err()
                .is_pending()
        );
    }

    let enabled = schedule(0, 2, 0, 1);
    let layout = RowLayout::new(BlockVersion::Active, Some(&enabled), &ORDINALS).unwrap();
    let shape = ComparisonShape::regular(BlockVersion::Active, Some(&enabled), 1).unwrap();
    let raw = panel(layout, shape, |_, _, _| None);
    let verifier = HistoryVerifier::new(layout, SEED, Some(tokenizer()), memory).unwrap();
    assert!(matches!(
        verifier.verify_panel(&raw, shape.item_count(), shape, &jobs, |row, _, _| assert!(
            row.position < STORED
        )),
        Err(Failure::Unsupported)
    ));
}
