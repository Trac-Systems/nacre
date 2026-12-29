//! Typed answer and call payloads within a generated job's reservations.

use nacre_codec::BoundedString;
use nacre_text::{
    BASE_VOCAB_SIZE, CALL_CLOSE, CALL_OPEN, KEY_CLOSE, KEY_OPEN, MAX_GUARD_FIELDS, VALUE_CLOSE,
    VALUE_OPEN,
};

use super::{DecodedCall, JobContext, JobSource, Result, SpanDecoder, notation};
use crate::{Field, Value};

const JSON_WHITESPACE: [char; 4] = [' ', '\r', '\n', '\t'];

// The retrieval checker will compare the parsed fields with its expected pair.
#[allow(dead_code)]
pub(super) fn flat_object<R: JobSource>(
    job: &JobContext<'_, R>,
    answer: &str,
) -> Result<Option<Vec<Field>>, R> {
    if answer.len() > job.reservations().decoded_bytes {
        return Ok(None);
    }
    Ok(parse_object(answer))
}

fn parse_object(answer: &str) -> Option<Vec<Field>> {
    let mut rest = answer
        .trim_start_matches(JSON_WHITESPACE)
        .strip_prefix('{')?;
    rest = rest.trim_start_matches(JSON_WHITESPACE);
    let mut fields = Vec::new();
    if let Some(tail) = rest.strip_prefix('}') {
        return tail
            .trim_start_matches(JSON_WHITESPACE)
            .is_empty()
            .then_some(fields);
    }

    loop {
        if fields.len() == MAX_GUARD_FIELDS {
            return None;
        }
        let key = quoted(&mut rest)?;
        if !valid_name(key) {
            return None;
        }
        let key = BoundedString::new(key.to_owned()).ok()?;
        rest = rest.trim_start_matches(JSON_WHITESPACE).strip_prefix(':')?;
        rest = rest.trim_start_matches(JSON_WHITESPACE);
        let value = object_value(&mut rest)?;
        fields.push(Field { key, value });
        rest = rest.trim_start_matches(JSON_WHITESPACE);
        if let Some(tail) = rest.strip_prefix('}') {
            return if tail.trim_start_matches(JSON_WHITESPACE).is_empty() {
                sorted_fields(fields)
            } else {
                None
            };
        }
        rest = rest.strip_prefix(',')?.trim_start_matches(JSON_WHITESPACE);
    }
}

fn quoted<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let (text, tail) = rest.strip_prefix('"')?.split_once('"')?;
    *rest = tail;
    Some(text)
}

fn object_value(rest: &mut &str) -> Option<Value> {
    if rest.starts_with('"') {
        let text = quoted(rest)?;
        if text.len() > 128
            || !text
                .bytes()
                .all(|b| matches!(b, b' '..=b'~') && !matches!(b, b'<' | b'>' | b'"' | b'\\'))
        {
            return None;
        }
        return BoundedString::new(text.to_owned()).ok().map(Value::String);
    }

    let end = rest
        .find([' ', '\r', '\n', '\t', ',', '}'])
        .unwrap_or(rest.len());
    let (word, tail) = rest.split_at(end);
    *rest = tail;
    match word {
        "true" => Some(Value::Boolean(true)),
        "false" => Some(Value::Boolean(false)),
        _ => integer(word).map(Value::Integer),
    }
}

fn integer(text: &str) -> Option<i32> {
    if text == "0" {
        return Some(0);
    }
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text),
    };
    if digits.len() > 10 || !matches!(digits.as_bytes().first(), Some(b'1'..=b'9')) {
        return None;
    }
    let mut magnitude = 0i64;
    for byte in digits.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        magnitude = magnitude * 10 + i64::from(byte - b'0');
    }
    i32::try_from(if negative { -magnitude } else { magnitude }).ok()
}

fn valid_name(name: &str) -> bool {
    if name.len() > 32 {
        return false;
    }
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn sorted_fields(mut fields: Vec<Field>) -> Option<Vec<Field>> {
    fields.sort_unstable_by(|a, b| a.key.as_str().cmp(b.key.as_str()));
    (!fields.windows(2).any(|pair| pair[0].key == pair[1].key)).then_some(fields)
}

/// Return the complete parsed call. Debit each decoded span from the
/// remaining allowance as it is read, even if a later check fails.
/// The family checker compares the name and fields against the listed edge.
pub(super) fn call<'a, R: JobSource>(
    job: &JobContext<'_, R>,
    decoder: &dyn SpanDecoder,
    ids: &'a [u32],
    remaining: &mut usize,
) -> Result<Option<DecodedCall<'a>>, R> {
    let reservations = job.reservations();
    if ids.len() > reservations.output_ids {
        return Ok(None);
    }
    let [CALL_OPEN, body @ .., CALL_CLOSE] = ids else {
        return Ok(None);
    };
    *remaining = (*remaining).min(reservations.decoded_bytes);
    let mut decode = |span| {
        let text = notation::decode_span(job, decoder, span, *remaining)?;
        if let Some(text) = &text {
            *remaining -= text.len();
        }
        Ok(text)
    };

    let (name, mut rest) = ordinary_prefix(body);
    let Some(name) = decode(name)?.filter(|text| valid_name(text)) else {
        return Ok(None);
    };
    let Ok(name) = BoundedString::new(name) else {
        return Ok(None);
    };

    let mut fields = Vec::new();
    while !rest.is_empty() {
        if fields.len() == MAX_GUARD_FIELDS {
            return Ok(None);
        }
        let Some((key_ids, value_ids, tail)) = call_argument(rest) else {
            return Ok(None);
        };
        let Some(key) = decode(key_ids)?.filter(|text| valid_name(text)) else {
            return Ok(None);
        };
        let Ok(key) = BoundedString::new(key) else {
            return Ok(None);
        };
        // Every kind-25 call declares an i32 ticket. Decode its primitive
        // without surrounding whitespace, using the same decimal grammar.
        let Some(value) = decode(value_ids)?.as_deref().and_then(integer) else {
            return Ok(None);
        };
        fields.push(Field {
            key,
            value: Value::Integer(value),
        });
        rest = tail;
    }
    Ok(sorted_fields(fields).map(|fields| DecodedCall { ids, name, fields }))
}

fn ordinary_prefix(ids: &[u32]) -> (&[u32], &[u32]) {
    let end = ids
        .iter()
        .position(|&id| id >= BASE_VOCAB_SIZE)
        .unwrap_or(ids.len());
    ids.split_at(end)
}

fn call_argument(ids: &[u32]) -> Option<(&[u32], &[u32], &[u32])> {
    let (key, rest) = ordinary_prefix(ids.strip_prefix(&[KEY_OPEN])?);
    let (value, rest) = ordinary_prefix(rest.strip_prefix(&[KEY_CLOSE, VALUE_OPEN])?);
    Some((key, value, rest.strip_prefix(&[VALUE_CLOSE])?))
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io};

    use nacre_text::{END_OF_TEXT, OBSERVATION, THINK_CLOSE, VOCAB_SIZE};

    use super::*;
    use crate::families::{
        Error, GENERATED_KIND, Job, StageUsage, Turn, TurnInput, answer_witness,
        api::test_support::{NoDecoder, RuleJobs, shadow_jobs, shadow_registry, with_job},
    };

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

    fn graphic_span(ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
        if ids.len() > remaining {
            return Err(nacre_text::Error::Invalid("test byte budget"));
        }
        ids.iter()
            .map(|&id| match id {
                0..=93 => Ok(char::from(b'!' + u8::try_from(id).unwrap())),
                id if id == BASE_VOCAB_SIZE - 1 => Ok(' '),
                _ => Err(nacre_text::Error::UndecodableId(id)),
            })
            .collect()
    }

    fn spell(ids: &mut Vec<u32>, text: &str) {
        let witness = answer_witness::<()>(text, notation::fixture_space(), END_OF_TEXT).unwrap();
        ids.extend_from_slice(&witness[1..witness.len() - 1]);
    }

    fn call_ids<'a>(name: &str, args: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<u32> {
        let mut ids = vec![CALL_OPEN];
        spell(&mut ids, name);
        for (key, value) in args {
            ids.push(KEY_OPEN);
            spell(&mut ids, key);
            ids.extend([KEY_CLOSE, VALUE_OPEN]);
            spell(&mut ids, value);
            ids.push(VALUE_CLOSE);
        }
        ids.push(CALL_CLOSE);
        ids
    }

    fn read_call<'a, R: JobSource>(
        job: &JobContext<'_, R>,
        decoder: &dyn SpanDecoder,
        ids: &'a [u32],
        remaining: usize,
    ) -> Result<Option<(DecodedCall<'a>, usize)>, R> {
        let budget = remaining.min(job.reservations().decoded_bytes);
        let mut left = remaining;
        Ok(call(job, decoder, ids, &mut left)?.map(|call| (call, budget - left)))
    }

    fn field(key: &str, value: Value) -> Field {
        Field {
            key: BoundedString::new(key.to_owned()).unwrap(),
            value,
        }
    }

    #[test]
    fn retrieval_checker_reads_object_with_check_context() {
        fn check_turn<R: JobSource>(
            job: &JobContext<'_, R>,
            expected: [Field; 2],
            input: TurnInput<'_>,
            _usage: &mut StageUsage,
        ) -> Result<Turn<[Field; 2]>, R> {
            let TurnInput::Answer(answer) = input else {
                return Ok(Turn::Fail);
            };
            Ok(if flat_object(job, answer)?.as_deref() == Some(&expected) {
                Turn::Pass
            } else {
                Turn::Fail
            })
        }

        with_band(3, 0, |job| {
            let expected = [
                field("id", Value::Integer(1_000_000)),
                field("value", Value::Integer(2_000_000)),
            ];
            let answer = TurnInput::Answer(r#"{"value":2000000,"id":1000000}"#);
            assert!(matches!(
                check_turn(&job.context(), expected, answer, &mut StageUsage::default()),
                Ok(Turn::Pass)
            ));
        });
    }

    #[test]
    fn object_orders_keys_and_preserves_primitive_types() {
        with_job(|job| {
            let job = &job.context();
            let object = " \t{\r\n\"z\": false, \"_id2\" : 1,\"e\":\"\",\"s\":\"1\",\"A\":true,\"b\":\" true \"}\t\r\n";
            let string = |text: &str| Value::String(BoundedString::new(text.to_owned()).unwrap());
            assert_eq!(
                flat_object(job, object).unwrap().unwrap(),
                [
                    field("A", Value::Boolean(true)),
                    field("_id2", Value::Integer(1)),
                    field("b", string(" true ")),
                    field("e", string("")),
                    field("s", string("1")),
                    field("z", Value::Boolean(false)),
                ]
            );
            assert_eq!(flat_object(job, "{ \r\n\t } ").unwrap(), Some(vec![]));
        });
    }

    #[test]
    fn object_rejects_duplicate_fields_invalid_syntax_and_extra_bytes() {
        with_job(|job| {
            let job = &job.context();
            for object in [
                "",
                "{",
                "[]",
                "0",
                "\u{feff}{}",
                "{}{}",
                "{}x",
                "{}\u{a0}",
                "{\u{b}}",
                r#"{"a":1,"b":2,"a":3}"#,
                r#"{"id":3000017,"value":7777777,"id":3000017}"#,
                r#"{"a":1,}"#,
                r#"{a:1}"#,
                r#"{"":1}"#,
                r#"{"1a":1}"#,
                r#"{"a-b":1}"#,
                r#"{"é":1}"#,
                r#"{"\u0061":1}"#,
                r#"{"a"=1}"#,
                r#"{"a":1 "b":2}"#,
                r#"{"a":null}"#,
                r#"{"a":[]}"#,
                r#"{"a":{}}"#,
                r#"{"a":TRUE}"#,
                r#"{"a":truefalse}"#,
                r#"{"a":"\n"}"#,
                r#"{"a":"\""}"#,
                r#"{"a":"a>b"}"#,
                r#"{"a":"<b"}"#,
                r#"{"a":"é"}"#,
                "{\"a\":\"\t\"}",
                "{\"a\":\"\u{7f}\"}",
            ] {
                assert_eq!(flat_object(job, object).unwrap(), None, "{object:?}");
            }
        });
    }

    #[test]
    fn decimal_fields_check_both_i32_bounds_and_canonical_spelling() {
        with_job(|job| {
            let job = &job.context();
            let decoder = Decoder(graphic_span);
            let budget = job.reservations().decoded_bytes;
            for (text, expected) in [
                ("-2147483649", None),
                ("-2147483648", Some(i32::MIN)),
                ("-2147483647", Some(i32::MIN + 1)),
                ("-1", Some(-1)),
                ("0", Some(0)),
                ("1", Some(1)),
                ("2147483646", Some(i32::MAX - 1)),
                ("2147483647", Some(i32::MAX)),
                ("2147483648", None),
                ("9999999999", None),
                ("10000000000", None),
                ("+1", None),
                ("-", None),
                ("-0", None),
                ("01", None),
                ("-01", None),
                ("1.0", None),
                ("1e0", None),
                ("1E0", None),
                ("0x0", None),
                ("1 0", None),
            ] {
                let expected = expected.map(|value| vec![field("x", Value::Integer(value))]);
                let object = format!("{{\"x\":{text}}}");
                assert_eq!(flat_object(job, &object).unwrap(), expected, "{text}");
                let ids = call_ids("a", [("x", text)]);
                assert_eq!(
                    read_call(job, &decoder, &ids, budget)
                        .unwrap()
                        .map(|(call, _)| call.fields),
                    expected,
                    "{text}"
                );
            }
            assert_eq!(flat_object(job, "{\"x\":１}").unwrap(), None);
        });
    }

    #[test]
    fn name_string_and_field_count_limits() {
        with_job(|job| {
            let job = &job.context();
            let decoder = Decoder(graphic_span);
            let budget = job.reservations().decoded_bytes;
            for size in 31..=33 {
                let name = "a".repeat(size);
                let object = format!("{{\"{name}\":0}}");
                assert_eq!(flat_object(job, &object).unwrap().is_some(), size <= 32);
                let function = call_ids(&name, [("x", "0")]);
                assert_eq!(
                    read_call(job, &decoder, &function, budget)
                        .unwrap()
                        .is_some(),
                    size <= 32
                );
                let key = call_ids("a", [(name.as_str(), "0")]);
                assert_eq!(
                    read_call(job, &decoder, &key, budget).unwrap().is_some(),
                    size <= 32
                );
            }
            for size in 127..=129 {
                let string = "x".repeat(size);
                let object = format!("{{\"x\":\"{string}\"}}");
                let expected = (size <= 128).then(|| {
                    vec![field(
                        "x",
                        Value::String(BoundedString::new(string).unwrap()),
                    )]
                });
                assert_eq!(flat_object(job, &object).unwrap(), expected);
            }
            for count in 15..=17 {
                let keys: Vec<_> = (0..count).rev().map(|i| format!("k{i}")).collect();
                let members: Vec<_> = keys.iter().map(|key| format!("\"{key}\":0")).collect();
                let object = format!("{{{}}}", members.join(","));
                let expected = (count <= 16).then_some(count);
                assert_eq!(
                    flat_object(job, &object).unwrap().as_ref().map(Vec::len),
                    expected
                );
                let ids = call_ids("a", keys.iter().map(|key| (key.as_str(), "0")));
                assert_eq!(
                    read_call(job, &decoder, &ids, budget)
                        .unwrap()
                        .map(|(call, _)| call.fields().len()),
                    expected
                );
            }
            let string = "~".repeat(128);
            let members: Vec<_> = (0..16)
                .map(|i| format!("\"a{i:031}\":\"{string}\""))
                .collect();
            let object = format!("{{{}}}", members.join(","));
            let fields = flat_object(job, &object).unwrap().unwrap();
            let retained_bytes: usize = fields
                .iter()
                .map(|field| match &field.value {
                    Value::String(value) => field.key.as_str().len() + value.as_str().len(),
                    _ => panic!("expected a string"),
                })
                .sum();
            assert_eq!(retained_bytes, 16 * (32 + 128));
        });
    }

    #[test]
    fn call_keeps_the_body_sorts_keys_and_checks_the_kind_25_type() {
        with_band(2, 0, |job| {
            let job = &job.context();
            let decoder = Decoder(graphic_span);
            let budget = job.reservations().decoded_bytes;
            let ids = call_ids("A_1", [("z", "10000000"), ("_x", "-1")]);
            let (decoded, bytes) = read_call(job, &decoder, &ids, budget).unwrap().unwrap();
            assert_eq!(decoded.ids(), ids);
            assert_eq!(decoded.name(), "A_1");
            assert_eq!(
                decoded.fields(),
                [
                    field("_x", Value::Integer(-1)),
                    field("z", Value::Integer(10_000_000))
                ]
            );
            assert_eq!(bytes, 16);
            let ids = call_ids("a", []);
            let (decoded, bytes) = read_call(job, &decoder, &ids, budget).unwrap().unwrap();
            assert!(decoded.fields().is_empty());
            assert_eq!(bytes, 1);

            for value in [
                "",
                "true",
                "false",
                "null",
                "\"1\"",
                " 1",
                "1 ",
                "<tool_call>",
            ] {
                let ids = call_ids("a", [("x", value)]);
                assert!(
                    read_call(job, &decoder, &ids, budget).unwrap().is_none(),
                    "{value:?}"
                );
            }
            for (name, key) in [
                ("", "x"),
                ("1a", "x"),
                ("a ", "x"),
                ("a", ""),
                ("a", "x-y"),
                ("a", " x"),
                ("<tool_call>", "x"),
            ] {
                let ids = call_ids(name, [(key, "1")]);
                assert!(
                    read_call(job, &decoder, &ids, budget).unwrap().is_none(),
                    "{name:?}, {key:?}"
                );
            }
            let ids = call_ids("a", [("x", "1"), ("y", "2"), ("x", "3")]);
            assert!(read_call(job, &decoder, &ids, budget).unwrap().is_none());
            let ids = call_ids("a", [("x", "10000000"), ("x", "10000000")]);
            assert!(read_call(job, &decoder, &ids, budget).unwrap().is_none());
        });
    }

    #[test]
    fn call_requires_exact_delimiters_and_complete_consumption() {
        with_band(2, 0, |job| {
            let job = &job.context();
            let decoder = Decoder(graphic_span);
            let budget = job.reservations().decoded_bytes;
            let ids = call_ids("a", [("x", "1")]);
            for end in 0..ids.len() {
                assert!(
                    read_call(job, &decoder, &ids[..end], budget)
                        .unwrap()
                        .is_none()
                );
            }
            for (&original, index) in ids.iter().zip(0..) {
                for replacement in [
                    CALL_OPEN,
                    CALL_CLOSE,
                    KEY_OPEN,
                    KEY_CLOSE,
                    VALUE_OPEN,
                    VALUE_CLOSE,
                    THINK_CLOSE,
                    OBSERVATION,
                    VOCAB_SIZE,
                ] {
                    if original != replacement {
                        let mut wrong = ids.clone();
                        wrong[index] = replacement;
                        assert!(
                            read_call(job, &decoder, &wrong, budget).unwrap().is_none(),
                            "ID {index} replaced by {replacement}"
                        );
                    }
                }
            }
            for tail in [&[OBSERVATION][..], &[0], ids.as_slice()] {
                let extra = [ids.as_slice(), tail].concat();
                assert!(read_call(job, &decoder, &extra, budget).unwrap().is_none());
            }
            let mut stray = ids.clone();
            stray.insert(ids.len() - 1, 0);
            assert!(read_call(job, &decoder, &stray, budget).unwrap().is_none());
        });
    }

    #[test]
    fn object_byte_limit_and_call_id_limit_at_every_band() {
        for (level, factor) in (0..).zip(FACTORS) {
            with_band(3, level, |job| {
                let job = &job.context();
                let cap = 8192 * factor;
                let object = "{\"id\":1000000,\"value\":2000000}";
                for size in cap - 1..=cap + 1 {
                    let answer = format!("{}{}", " ".repeat(size - object.len()), object);
                    assert_eq!(flat_object(job, &answer).unwrap().is_some(), size <= cap);
                }
            });
            with_band(2, level, |job| {
                let job = &job.context();
                let cap = 128 * factor;
                let seen = Cell::new(0);
                let decoder = Decoder(|ids: &[u32], budget| {
                    seen.set(ids.len());
                    assert_eq!(budget, 8192 * factor);
                    assert!(ids.iter().all(|&id| id == 0));
                    // A synthetic complete-span decoder isolates the ID check.
                    Ok("a".to_owned())
                });
                for size in cap - 1..=cap + 1 {
                    seen.set(0);
                    let mut ids = vec![0; size];
                    ids[0] = CALL_OPEN;
                    ids[size - 1] = CALL_CLOSE;
                    let result = read_call(job, &decoder, &ids, 8192 * factor).unwrap();
                    assert_eq!(
                        result.map(|(parsed, _)| parsed.ids().len()),
                        (size <= cap).then_some(size)
                    );
                    assert_eq!(seen.get(), if size <= cap { size - 2 } else { 0 });
                }
            });
        }
    }

    #[test]
    fn call_byte_limit_charges_every_span_against_the_remaining_allowance() {
        let name = "a".repeat(32);
        let keys: Vec<_> = (0..16).map(|i| format!("k{i:031}")).collect();
        let bytes = 32 + 16 * (32 + 11);
        // Fit the maximum retained syntax into the level-zero ID reservation
        // by using a single ordinary ID for each of its 33 complete spans.
        let mut compact = vec![CALL_OPEN, 0];
        for i in 1..=16 {
            compact.extend([KEY_OPEN, i, KEY_CLOSE, VALUE_OPEN, 17, VALUE_CLOSE]);
        }
        compact.push(CALL_CLOSE);
        for (level, factor) in (0..).zip(FACTORS) {
            with_band(2, level, |job| {
                let job = &job.context();
                let cap = 8192 * factor;
                let used = Cell::new(0);
                let initial_budget = Cell::new(0);
                let decoder = Decoder(|span: &[u32], budget| {
                    assert_eq!(budget, initial_budget.get() - used.get());
                    let text = match span {
                        [0] => name.as_str(),
                        [i @ 1..=16] => &keys[*i as usize - 1],
                        [17] => "-2147483648",
                        _ => panic!("unexpected span"),
                    };
                    if text.len() > budget {
                        return Err(nacre_text::Error::Invalid("test byte budget"));
                    }
                    used.set(used.get() + text.len());
                    Ok(text.to_owned())
                });
                for remaining in [bytes + 1, bytes, bytes - 1, cap + 1] {
                    used.set(0);
                    initial_budget.set(remaining.min(cap));
                    let result = read_call(job, &decoder, &compact, remaining).unwrap();
                    assert_eq!(
                        result.as_ref().map(|(_, charged)| *charged),
                        (remaining >= bytes).then_some(bytes)
                    );
                    assert_eq!(
                        used.get(),
                        if remaining >= bytes {
                            bytes
                        } else {
                            bytes - 11
                        }
                    );
                }
            });
        }
    }

    #[test]
    fn call_span_decoder_enforces_the_band_byte_limit() {
        for (level, factor) in (0..).zip(FACTORS) {
            with_band(2, level, |job| {
                let job = &job.context();
                let cap = 8192 * factor;
                for size in cap - 1..=cap + 1 {
                    let copied = Cell::new(0);
                    let decoder = Decoder(|ids: &[u32], budget| {
                        assert_eq!(ids, &[0]);
                        assert_eq!(budget, cap);
                        if size > budget {
                            return Err(nacre_text::Error::Invalid("test byte budget"));
                        }
                        copied.set(size);
                        Ok("a".repeat(size))
                    });
                    let ids = [CALL_OPEN, 0, CALL_CLOSE];
                    assert!(read_call(job, &decoder, &ids, cap + 1).unwrap().is_none());
                    assert_eq!(copied.get(), if size <= cap { size } else { 0 });
                }
            });
        }
    }

    #[test]
    fn call_propagates_decoder_dependency_errors_and_rejects_malformed_spans() {
        with_band(2, 0, |job| {
            let job = &job.context();
            let ids = call_ids("a", [("x", "1")]);
            let bad_utf8 = Decoder(|_: &[u32], _| {
                let bytes = [0xc3];
                Err(nacre_text::Error::Utf8(
                    std::str::from_utf8(std::hint::black_box(&bytes)).unwrap_err(),
                ))
            });
            assert!(read_call(job, &bad_utf8, &ids, 3).unwrap().is_none());
            let missing = Decoder(|_: &[u32], _| {
                Err(nacre_text::Error::Io(io::Error::from(
                    io::ErrorKind::NotFound,
                )))
            });
            assert!(matches!(
                read_call(job, &missing, &ids, 3),
                Err(Error::PendingDependency("generated span decoder"))
            ));
            let overproducing = Decoder(|_: &[u32], _| Ok("ab".to_owned()));
            assert!(read_call(job, &overproducing, &ids, 1).unwrap().is_none());
            let empty = Decoder(|_: &[u32], remaining| {
                assert_eq!(remaining, 0);
                Err(nacre_text::Error::Invalid("test byte budget"))
            });
            assert!(read_call(job, &empty, &ids, 0).unwrap().is_none());
            assert!(
                read_call(job, &NoDecoder, &[CALL_OPEN], 3)
                    .unwrap()
                    .is_none()
            );
        });
    }
}
