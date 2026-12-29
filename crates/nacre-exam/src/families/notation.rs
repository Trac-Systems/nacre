//! Canonical notation and ordinary-text boundaries for generated exams.
#![allow(dead_code)] // Not every helper has a family, history or staging caller.

use nacre_text::{BASE_VOCAB_SIZE, GENERATION_SUFFIX, GMASK, SOP, USER};

use super::{Error, InputSink, Job, JobContext, JobSource, Result, SpanDecoder};

const MAX_DECIMAL_DIGITS: usize = 19;
const MAX_DECIMAL_IDS: usize = 1 + MAX_DECIMAL_DIGITS;

const fn graphic_id(byte: u8) -> u32 {
    (byte - b'!') as u32
}

/// Append canonical decimal IDs to a prompt, reply or witness.
pub(super) fn decimal<R: JobSource>(
    _job: &Job<R>,
    value: i64,
    input: &mut InputSink,
) -> Result<(), R> {
    let mut ids = [0; MAX_DECIMAL_IDS];
    let mut start = ids.len();
    let mut magnitude = value.unsigned_abs();
    loop {
        start -= 1;
        ids[start] = graphic_id(b'0' + (magnitude % 10) as u8);
        magnitude /= 10;
        if magnitude == 0 {
            break;
        }
    }
    if value < 0 {
        start -= 1;
        ids[start] = graphic_id(b'-');
    }
    input.extend(&ids[start..])
}

/// Write the complete initial frame. `fields` contains only the family's
/// public fields in specification order. The job supplies the opcode.
pub(super) fn prompt<R: JobSource>(
    job: &Job<R>,
    fields: impl IntoIterator<Item = i64>,
    input: &mut InputSink,
) -> Result<(), R> {
    let metadata = job.resolved();
    let family = metadata.family;
    if family > 31 || metadata.level > 7 || !input.is_empty() {
        return Err(Error::InvalidRules("generated prompt"));
    }
    let level = u64::from(metadata.level);
    let opcode = if family < 4 {
        25 + 4 * level + family
    } else {
        100 + 8 * (family - 4) + level
    };

    // Bound the frame as it grows and publish it only once it fits in full.
    let mut frame = InputSink::new(metadata.reservations.input);
    frame.extend(&[GMASK, SOP, USER])?;
    decimal(job, opcode as i64, &mut frame)?;
    for value in fields {
        frame.extend(&[graphic_id(b',')])?;
        decimal(job, value, &mut frame)?;
    }
    if family == 3 {
        frame.extend(&[graphic_id(b'?')])?;
    }
    frame.extend(&GENERATION_SUFFIX)?;
    input.extend(&frame.into_ids()?)
}

fn integer(bytes: &[u8]) -> Option<i64> {
    if bytes == b"0" {
        return Some(0);
    }
    let (negative, digits) = match bytes.strip_prefix(b"-") {
        Some(digits) => (true, digits),
        None => (false, bytes),
    };
    if digits.len() > MAX_DECIMAL_DIGITS || !matches!(digits.first(), Some(b'1'..=b'9')) {
        return None;
    }
    // Nineteen decimal digits fit in u64, including the magnitude of i64::MIN.
    let mut magnitude = 0u64;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        magnitude = magnitude * 10 + u64::from(byte - b'0');
    }
    if negative && magnitude == i64::MIN.unsigned_abs() {
        return Some(i64::MIN);
    }
    let value = i64::try_from(magnitude).ok()?;
    Some(if negative { -value } else { value })
}

/// Read exactly the expected number of fields into caller-owned scratch.
/// The caller may use the parsed values only on success.
pub(super) fn integer_list<R: JobSource>(
    job: &JobContext<'_, R>,
    answer: &str,
    fields: &mut [i64],
) -> Result<bool, R> {
    if answer.len() > job.reservations().decoded_bytes {
        return Ok(false);
    }
    let mut parts = answer.as_bytes().split(|&byte| byte == b',');
    for field in fields {
        let Some(value) = parts.next().and_then(integer) else {
            return Ok(false);
        };
        *field = value;
    }
    Ok(parts.next().is_none())
}

/// Decode a complete ordinary span, charging bytes against the remaining
/// allowance supplied by the history driver.
pub(super) fn decode_span<R: JobSource>(
    job: &JobContext<'_, R>,
    decoder: &dyn SpanDecoder,
    ids: &[u32],
    remaining: usize,
) -> Result<Option<String>, R> {
    let reservations = job.reservations();
    if ids.len() > reservations.output_ids || ids.iter().any(|&id| id >= BASE_VOCAB_SIZE) {
        return Ok(None);
    }
    let budget = remaining.min(reservations.decoded_bytes);
    match decoder.decode_span(ids, budget) {
        Ok(text) => Ok((text.len() <= budget).then_some(text)),
        Err(
            nacre_text::Error::Invalid(_)
            | nacre_text::Error::UndecodableId(_)
            | nacre_text::Error::Utf8(_),
        ) => Ok(None),
        Err(_) => Err(Error::PendingDependency("generated span decoder")),
    }
}

/// The ordinary single ID verified to spell ASCII space at staging.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpaceId(u32);

impl SpaceId {
    pub fn id(self) -> u32 {
        self.0
    }
}

/// Check the pinned decoder's graphic ASCII mapping and ordinary space ID.
/// Decode each piece independently with a one-byte budget.
pub fn check_tokenizer_mapping(
    decoder: &dyn SpanDecoder,
    space_id: u32,
) -> nacre_text::Result<SpaceId> {
    if space_id >= BASE_VOCAB_SIZE {
        return Err(nacre_text::Error::Invalid("generated tokenizer space ID"));
    }
    for (id, expected) in (b'!'..=b'~')
        .map(|byte| (graphic_id(byte), byte))
        .chain([(space_id, b' ')])
    {
        let text = decoder.decode_span(&[id], 1)?;
        if text.as_bytes() != [expected] {
            return Err(nacre_text::Error::Invalid("generated tokenizer mapping"));
        }
    }
    Ok(SpaceId(space_id))
}

/// Spell a non-call answer with empty thinking and the chosen answer stop.
#[cfg(test)]
pub fn answer_witness<E>(
    answer: &str,
    space: SpaceId,
    stop: u32,
) -> std::result::Result<Vec<u32>, Error<E>> {
    if !matches!(stop, nacre_text::END_OF_TEXT | USER) {
        return Err(Error::InvalidRules("answer witness stop"));
    }
    let mut ids = Vec::with_capacity(answer.len() + 2);
    ids.push(nacre_text::THINK_CLOSE);
    for byte in answer.bytes() {
        ids.push(match byte {
            b'!'..=b'~' => graphic_id(byte),
            b' ' => space.id(),
            _ => return Err(Error::InvalidRules("answer witness character")),
        });
    }
    ids.push(stop);
    Ok(ids)
}

#[cfg(test)]
const FIXTURE_SPACE_ID: u32 = BASE_VOCAB_SIZE - 1;

#[cfg(test)]
struct GraphicDecoder;

#[cfg(test)]
impl SpanDecoder for GraphicDecoder {
    fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
        assert_eq!(ids.len(), 1);
        assert_eq!(remaining, 1);
        let glyph = match ids[0] {
            0..=93 => char::from(b'!' + ids[0] as u8),
            FIXTURE_SPACE_ID => ' ',
            _ => panic!("staging tried a non-ordinary ID"),
        };
        Ok(glyph.to_string())
    }
}

#[cfg(test)]
pub(super) fn fixture_space() -> SpaceId {
    check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::families::{
        GENERATED_KIND, InputLimit,
        api::test_support::{NoDecoder, RuleJobs, shadow_jobs, shadow_registry, with_job},
    };
    use nacre_text::{DECODED_VOCAB_SIZE, RESPONSE_CLOSE, RESPONSE_OPEN, THINK_CLOSE, VOCAB_SIZE};

    const FACTORS: [usize; 8] = [1, 2, 4, 8, 16, 32, 64, 126];
    fn band_job(source: &RuleJobs, family: u64, level: u8) -> Job<RuleJobs> {
        let band = source
            .schedule()
            .bands()
            .iter()
            .find(|band| band.family().id == family && band.level() == level)
            .unwrap();
        Job::validate(source, band.first(), GENERATED_KIND, 0).unwrap()
    }

    fn assert_frame(ids: &[u32], payload: &str) {
        assert_eq!(&ids[..3], &[154822, 154824, 154827]);
        assert_eq!(&ids[ids.len() - 2..], &[154828, 154841]);
        assert!(
            ids[3..ids.len() - 2]
                .iter()
                .copied()
                .eq(payload.bytes().map(|byte| u32::from(byte) - 33))
        );
    }

    struct TestDecoder<F>(F);

    impl<F> SpanDecoder for TestDecoder<F>
    where
        F: Fn(&[u32], usize) -> nacre_text::Result<String>,
    {
        fn decode_span(&self, ids: &[u32], remaining: usize) -> nacre_text::Result<String> {
            (self.0)(ids, remaining)
        }
    }

    fn decoder(decode: impl Fn(&[u32], usize) -> nacre_text::Result<String>) -> impl SpanDecoder {
        TestDecoder(decode)
    }

    #[test]
    fn decimal_renders_signed_extremes_and_checks_space_in_sink() {
        with_job(|job| {
            for (value, spelling) in [
                (0, "0"),
                (-1, "-1"),
                (9, "9"),
                (10, "10"),
                (i64::MAX, "9223372036854775807"),
                (i64::MIN + 1, "-9223372036854775807"),
                (i64::MIN, "-9223372036854775808"),
            ] {
                for cap in spelling.len() - 1..=spelling.len() + 1 {
                    let mut input = InputSink::new(InputLimit::AtMost(cap));
                    if cap < spelling.len() {
                        assert_eq!(
                            decimal(job, value, &mut input),
                            Err(Error::InvalidRules("scripted input length"))
                        );
                        assert!(input.is_empty());
                    } else {
                        decimal(job, value, &mut input).unwrap();
                        let expected: Vec<_> =
                            spelling.bytes().map(|b| u32::from(b) - 33).collect();
                        assert_eq!(input.into_ids::<()>().unwrap(), expected);
                    }
                }
            }
        });
    }

    #[test]
    fn decimal_composes_with_the_scripted_reply_frame() {
        with_job(|job| {
            let mut input = InputSink::new(InputLimit::AtMost(12));
            input.extend::<()>(&[RESPONSE_OPEN]).unwrap();
            decimal(job, 10_000_001, &mut input).unwrap();
            input
                .extend::<()>(&[RESPONSE_CLOSE, 154828, 154841])
                .unwrap();
            assert_eq!(
                input.into_ids::<()>().unwrap(),
                [
                    154845, 16, 15, 15, 15, 15, 15, 15, 16, 154846, 154828, 154841
                ]
            );
        });
    }

    #[test]
    fn prompt_frames_every_short_family_opcode_at_every_level() {
        let registry = shadow_registry();
        let short_opcodes = [
            [25, 26, 27],
            [29, 30, 31],
            [33, 34, 35],
            [37, 38, 39],
            [41, 42, 43],
            [45, 46, 47],
            [49, 50, 51],
            [53, 54, 55],
        ];
        let field_opcodes: Vec<_> = (100..=323).collect();
        for (level, opcodes) in (0..=7).zip(short_opcodes) {
            let source = shadow_jobs(&registry, 2, level);
            let exact = opcodes.into_iter().chain(
                field_opcodes
                    .iter()
                    .skip(usize::from(level))
                    .step_by(8)
                    .copied(),
            );
            for (family, opcode) in (0..=31).filter(|&family| family != 3).zip(exact) {
                let job = band_job(&source, family, level);
                let mut input = InputSink::new(job.resolved().reservations.input);
                prompt(&job, [0, -7, 42], &mut input).unwrap();
                assert_frame(
                    &input.into_ids::<()>().unwrap(),
                    &format!("{opcode},0,-7,42"),
                );
            }
        }
    }

    #[test]
    fn short_prompt_reservation_checks_below_at_and_above_each_level() {
        let registry = shadow_registry();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&registry, 2, level);
            let job = band_job(&source, 0, level);
            let limit = 512 * factor;
            assert_eq!(job.resolved().reservations.input, InputLimit::AtMost(limit));
            for length in limit - 1..=limit + 1 {
                // The initial frame and opcode take seven IDs. Each zero
                // adds two, and changing the first to ten adds one more.
                let extra = length - 7;
                let fields = (0..extra / 2).map(|i| if i == 0 && extra % 2 == 1 { 10 } else { 0 });
                let mut input = InputSink::new(job.resolved().reservations.input);
                let result = prompt(&job, fields, &mut input);
                if length <= limit {
                    result.unwrap();
                    assert_eq!(input.len(), length);
                } else {
                    assert_eq!(result, Err(Error::InvalidRules("scripted input length")));
                    assert!(input.is_empty());
                }
            }
        }
    }

    #[test]
    fn retrieval_prompt_requires_exact_size_and_final_question_mark() {
        let registry = shadow_registry();
        let opcodes = ["28,", "32,", "36,", "40,", "44,", "48,", "52,", "56,"];
        for ((level, factor), opcode) in (0..=7).zip(FACTORS).zip(opcodes) {
            let source = shadow_jobs(&registry, 2, level);
            let job = band_job(&source, 3, level);
            let records = 512 * factor - 1;
            let limit = 8192 * factor;
            assert_eq!(job.resolved().reservations.input, InputLimit::Exact(limit));
            let create_fields = |first_value| {
                (0..records)
                    .flat_map(move |i| {
                        [
                            1_000_000 + i as i64,
                            if i == 0 { first_value } else { 2_000_000 },
                        ]
                    })
                    .chain([1_000_000])
            };
            for (delta, first_value) in [(-1, 999_999), (0, 2_000_000), (1, 10_000_000)] {
                let mut input = InputSink::new(job.resolved().reservations.input);
                let result = prompt(&job, create_fields(first_value), &mut input);
                match delta {
                    -1 => assert_eq!(result, Err(Error::InvalidRules("initial input length"))),
                    1 => assert_eq!(result, Err(Error::InvalidRules("scripted input length"))),
                    _ => {
                        result.unwrap();
                        let ids = input.into_ids::<()>().unwrap();
                        assert_eq!(ids.len(), limit);
                        let mut payload = opcode.to_owned();
                        for (i, value) in create_fields(first_value).enumerate() {
                            if i != 0 {
                                payload.push(',');
                            }
                            payload.push_str(&value.to_string());
                        }
                        payload.push('?');
                        assert_frame(&ids, &payload);
                        continue;
                    }
                }
                assert!(input.is_empty());
            }
        }
    }

    #[test]
    fn integer_lists_check_arity_spelling_and_both_signed_limits() {
        with_job(|job| {
            let mut fields = [0; 7];
            assert!(integer_list(
                &job.context(),
                "-9223372036854775808,-9223372036854775807,-1,0,1,9223372036854775806,9223372036854775807",
                &mut fields,
            ).unwrap());
            assert_eq!(
                fields,
                [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX]
            );

            for invalid in [
                "",
                "-",
                "+1",
                "-0",
                "00",
                "01",
                "-01",
                " 1",
                "1 ",
                "1\n",
                "\t1",
                "1,",
                ",1",
                "1,,2",
                "1,2",
                "−1",
                "１",
                "١",
                "1\0",
                "1.0",
                "1e0",
                "9223372036854775808",
                "-9223372036854775809",
                "99999999999999999999",
            ] {
                assert!(
                    !integer_list(&job.context(), invalid, &mut [0]).unwrap(),
                    "accepted {invalid:?}"
                );
            }
            for invalid in ["1", "1,2,", "1,2,3", "1,,2", "1, 2"] {
                assert!(!integer_list(&job.context(), invalid, &mut [0; 2]).unwrap());
            }
            assert!(!integer_list(&job.context(), "", &mut []).unwrap());
        });
    }

    #[test]
    fn integer_lists_check_the_band_byte_limit_before_parsing() {
        let registry = shadow_registry();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&registry, 2, level);
            let job = band_job(&source, 0, level);
            let limit = 8192 * factor;
            for length in limit - 1..=limit + 1 {
                let mut answer = "0,".repeat((length - 1) / 2);
                answer.push_str(if length % 2 == 1 { "0" } else { "10" });
                let mut fields = vec![-1; length.div_ceil(2)];
                assert_eq!(answer.len(), length);
                assert_eq!(
                    integer_list(&job.context(), &answer, &mut fields).unwrap(),
                    length <= limit
                );
                if length <= limit {
                    let (last, zeros) = fields.split_last().unwrap();
                    assert!(zeros.iter().all(|&value| value == 0));
                    assert_eq!(*last, if length % 2 == 1 { 0 } else { 10 });
                } else {
                    assert!(fields.iter().all(|&value| value == -1));
                }
            }
        }
    }

    #[test]
    fn span_decoder_checks_ordinary_ids_and_complete_strict_utf8() {
        with_job(|job| {
            let job = &job.context();
            let utf8 = decoder(|ids, budget| {
                let raw: Vec<_> = ids
                    .iter()
                    .map(|&id| match id {
                        0 => 0xc3,
                        1 => 0xa9,
                        2 => b' ',
                        3 => b'\n',
                        id if id == BASE_VOCAB_SIZE - 1 => b'~',
                        _ => panic!("unexpected ID"),
                    })
                    .collect();
                assert!(raw.len() <= budget);
                Ok(std::str::from_utf8(&raw)?.to_owned())
            });
            assert_eq!(
                decode_span(job, &utf8, &[], 0).unwrap().as_deref(),
                Some("")
            );
            assert_eq!(
                decode_span(job, &utf8, &[0, 1, 2, 3, BASE_VOCAB_SIZE - 1], 5)
                    .unwrap()
                    .as_deref(),
                Some("é \n~")
            );
            assert_eq!(decode_span(job, &utf8, &[0], 1).unwrap(), None);
            assert_eq!(decode_span(job, &utf8, &[1, 0], 2).unwrap(), None);
            for special in [
                BASE_VOCAB_SIZE,
                THINK_CLOSE,
                DECODED_VOCAB_SIZE - 1,
                DECODED_VOCAB_SIZE,
                VOCAB_SIZE - 1,
                VOCAB_SIZE,
                u32::MAX,
            ] {
                assert_eq!(decode_span(job, &NoDecoder, &[special], 1).unwrap(), None);
            }
            let missing_piece = decoder(|_, _| Err(nacre_text::Error::UndecodableId(0)));
            assert_eq!(decode_span(job, &missing_piece, &[0], 1).unwrap(), None);
            let missing_decoder = decoder(|_, _| Err(nacre_text::Error::Pin("test pin")));
            assert_eq!(
                decode_span(job, &missing_decoder, &[0], 1),
                Err(Error::PendingDependency("generated span decoder"))
            );
        });
    }

    #[test]
    fn span_decoder_checks_id_and_byte_budgets_independently_at_each_level() {
        let registry = shadow_registry();
        for (level, factor) in (0..=7).zip(FACTORS) {
            let source = shadow_jobs(&registry, 2, level);
            let job = band_job(&source, 0, level);
            let job = &job.context();
            let id_limit = 128 * factor;
            let byte_limit = 8192 * factor;
            let reservations = job.reservations();
            assert_eq!(reservations.output_ids, id_limit);
            assert_eq!(reservations.decoded_bytes, byte_limit);

            let one_byte_per_id = decoder(|ids, budget| {
                assert!(ids.len() <= id_limit);
                assert_eq!(budget, byte_limit);
                Ok("x".repeat(ids.len()))
            });
            for length in id_limit - 1..=id_limit + 1 {
                let ids = vec![0; length];
                let decoded = decode_span(job, &one_byte_per_id, &ids, byte_limit).unwrap();
                assert_eq!(
                    decoded.as_ref().map(String::len),
                    (length <= id_limit).then_some(length)
                );
            }

            // Cover the band ceiling and a smaller allowance after earlier spans.
            for remaining in [byte_limit - 8, byte_limit + 1] {
                let expected_budget = remaining.min(byte_limit);
                for bytes in expected_budget - 1..=expected_budget + 1 {
                    let bounded = decoder(|ids, budget| {
                        assert_eq!(ids, &[0]);
                        assert_eq!(budget, expected_budget);
                        if bytes > budget {
                            return Err(nacre_text::Error::Invalid("test byte budget"));
                        }
                        Ok("x".repeat(bytes))
                    });
                    let decoded = decode_span(job, &bounded, &[0], remaining).unwrap();
                    assert_eq!(
                        decoded.as_ref().map(String::len),
                        (bytes <= expected_budget).then_some(bytes)
                    );
                }
            }
        }
        with_job(|job| {
            let job = &job.context();
            let overproducing = decoder(|_, _| Ok("é".to_owned()));
            assert_eq!(decode_span(job, &overproducing, &[0], 1).unwrap(), None);
            let full = decoder(|_, budget| {
                assert_eq!(budget, 0);
                Err(nacre_text::Error::Invalid("test byte budget"))
            });
            assert_eq!(decode_span(job, &full, &[0], 0).unwrap(), None);
        });
    }

    #[test]
    fn staging_checks_each_graphic_id_and_an_ordinary_space_id() {
        assert_eq!(
            crate::families::check_tokenizer_mapping(&GraphicDecoder, FIXTURE_SPACE_ID)
                .unwrap()
                .id(),
            FIXTURE_SPACE_ID
        );
        let assert_mismatch = |result| {
            assert!(matches!(
                result,
                Err(nacre_text::Error::Invalid("generated tokenizer mapping"))
            ))
        };
        assert_mismatch(check_tokenizer_mapping(&GraphicDecoder, 0));
        assert!(matches!(
            check_tokenizer_mapping(&NoDecoder, BASE_VOCAB_SIZE),
            Err(nacre_text::Error::Invalid("generated tokenizer space ID"))
        ));
        for changed in 0..94 {
            let wrong = decoder(|ids, remaining| {
                if ids == [changed] {
                    return Ok("\t".to_owned());
                }
                GraphicDecoder.decode_span(ids, remaining)
            });
            assert_mismatch(check_tokenizer_mapping(&wrong, FIXTURE_SPACE_ID));
        }
        for value in ["", "  ", "\u{a0}"] {
            let wrong_space = decoder(|ids, remaining| {
                if ids == [FIXTURE_SPACE_ID] {
                    return Ok(value.to_owned());
                }
                GraphicDecoder.decode_span(ids, remaining)
            });
            assert_mismatch(check_tokenizer_mapping(&wrong_space, FIXTURE_SPACE_ID));
        }
    }

    fn pinned_tokenizer() -> Option<nacre_text::Tokenizer> {
        let directory = std::env::var_os("NACRE_NOTATION_TOKENIZER").map_or_else(
            || {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.local/inputs/tokenizer")
            },
            std::path::PathBuf::from,
        );
        directory
            .join("tokenizer.json")
            .is_file()
            .then(|| nacre_text::Tokenizer::load(directory).unwrap())
    }

    #[test]
    fn pinned_tokenizer_matches_generated_notation_when_available() {
        let Some(tokenizer) = pinned_tokenizer() else {
            return;
        };
        let space = tokenizer.encode(" ").unwrap();
        let &[space_id] = space.as_slice() else {
            panic!("one space ID expected")
        };
        let space = check_tokenizer_mapping(&tokenizer, space_id).unwrap();
        let witness = answer_witness::<()>("a -7,42", space, USER).unwrap();
        assert_eq!(
            SpanDecoder::decode_span(&tokenizer, &witness[1..witness.len() - 1], 7).unwrap(),
            "a -7,42"
        );
        with_job(|job| {
            let job = &job.context();
            let ids = tokenizer.encode("é\n  -7,42").unwrap();
            assert_eq!(
                decode_span(job, &tokenizer, &ids, 10).unwrap().as_deref(),
                Some("é\n  -7,42")
            );
            assert_eq!(decode_span(job, &tokenizer, &ids, 9).unwrap(), None);
        });
    }

    #[test]
    fn witness_spells_graphic_answers_with_verified_spaces_and_answer_stops() {
        let space = fixture_space();
        let answer: String = (' '..='~').collect();
        for stop in [nacre_text::END_OF_TEXT, USER] {
            let ids = crate::families::answer_witness::<()>(&answer, space, stop).unwrap();
            assert_eq!(ids[0], THINK_CLOSE);
            assert_eq!(*ids.last().unwrap(), stop);
            let spelled: String = ids[1..ids.len() - 1]
                .iter()
                .map(|&id| GraphicDecoder.decode_span(&[id], 1).unwrap())
                .collect();
            assert_eq!(spelled, answer);
        }
        for answer in ["a\tb", "a\nb", "é"] {
            assert_eq!(
                answer_witness::<()>(answer, space, USER),
                Err(Error::InvalidRules("answer witness character"))
            );
        }
        assert_eq!(
            answer_witness::<()>("!", space, nacre_text::OBSERVATION),
            Err(Error::InvalidRules("answer witness stop"))
        );
    }

    #[test]
    fn direct_decoder_checks_token_count_before_ordinary_ids() {
        let Some(tokenizer) = pinned_tokenizer() else {
            return;
        };
        let mut ids = vec![0; nacre_text::MAX_TOKENS + 1];
        assert!(matches!(
            SpanDecoder::decode_span(&tokenizer, &ids, 1),
            Err(nacre_text::Error::Invalid("token count"))
        ));
        *ids.last_mut().unwrap() = nacre_text::END_OF_TEXT;
        assert!(matches!(
            SpanDecoder::decode_span(&tokenizer, &ids, 1),
            Err(nacre_text::Error::Invalid("token count"))
        ));
        for len in [nacre_text::MAX_TOKENS - 1, nacre_text::MAX_TOKENS] {
            let start = ids.len() - len;
            let in_limit = &mut ids[start..];
            assert!(matches!(
                SpanDecoder::decode_span(&tokenizer, in_limit, len),
                Err(nacre_text::Error::Invalid("non-ordinary generated span"))
            ));
            *in_limit.last_mut().unwrap() = 0;
            assert!(matches!(
                SpanDecoder::decode_span(&tokenizer, in_limit, 1),
                Err(nacre_text::Error::Invalid("decoded span byte budget"))
            ));
            assert_eq!(
                SpanDecoder::decode_span(&tokenizer, in_limit, len)
                    .unwrap()
                    .len(),
                len
            );
            *in_limit.last_mut().unwrap() = nacre_text::END_OF_TEXT;
        }
    }
}
