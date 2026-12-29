use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

use nacre_text::*;

// Construct small typed values with serde_json's ordinary literal macro.
// Exact numeric fixtures enter directly through parse_json.
macro_rules! json {
    ($($tokens:tt)+) => {
        parse_json(&serde_json::to_vec(&serde_json::json!($($tokens)+)).unwrap()).unwrap()
    };
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn artifacts() -> Option<PathBuf> {
    if let Some(directory) = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR") {
        return Some(PathBuf::from(directory));
    }
    let directory = root().join(".local/inputs/tokenizer");
    match fs::metadata(&directory) {
        Ok(_) => Some(directory),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping artifact-dependent test: default artifact directory is absent");
            None
        }
        Err(error) => panic!("checking {}: {error}", directory.display()),
    }
}

fn tokenizer() -> Option<&'static Tokenizer> {
    static TOKENIZER: OnceLock<Option<Tokenizer>> = OnceLock::new();
    TOKENIZER
        .get_or_init(|| artifacts().map(|directory| Tokenizer::load(directory).unwrap()))
        .as_ref()
}

fn golden() -> Vec<JsonValue> {
    parse_json(include_bytes!("../reference/golden.json"))
        .unwrap()
        .as_array()
        .unwrap()
        .clone()
}

fn render(tokenizer: &Tokenizer, case: &JsonValue) -> String {
    if let Some(text) = case.get("text") {
        text.as_str().unwrap().to_owned()
    } else {
        tokenizer
            .render_chat(
                case["messages"].as_array().unwrap(),
                case["tools"].as_array().unwrap(),
                case["add_generation_prompt"].as_bool().unwrap(),
            )
            .unwrap()
    }
}

#[test]
fn exact_identity_preimage() {
    let mut expected = vec![1, 0, 0];
    for (length, sha) in [
        (
            20_217_442u64,
            "19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d",
        ),
        (
            761,
            "98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc",
        ),
        (
            10_950,
            "0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5",
        ),
    ] {
        expected.extend(length.to_le_bytes());
        expected.extend(
            (0..64)
                .step_by(2)
                .map(|i| u8::from_str_radix(&sha[i..i + 2], 16).unwrap()),
        );
    }
    assert_eq!(tokenizer_preimage().as_slice(), expected);
    assert_eq!(expected.len(), 123);
    assert_eq!(
        nacre_codec::h(nacre_codec::HashContext::Tokenizer, &expected),
        TOKENIZER_ID
    );
    assert_eq!(
        TOKENIZER_ID
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd"
    );
    if let Some(tokenizer) = tokenizer() {
        assert_eq!(tokenizer.id(), TOKENIZER_ID);
    }
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("nacre-text-{}-{stamp}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn missing_wrong_length_and_wrong_hash_are_rejected() {
    let scratch = Scratch::new();
    let bundle = TokenizerBundle::pinned().unwrap();
    assert!(matches!(bundle.verify_files(&scratch.0), Err(Error::Io(_))));
    assert!(matches!(Tokenizer::load(&scratch.0), Err(Error::Io(_))));
    let path = scratch.0.join(ARTIFACTS[0].name);
    fs::write(&path, b"wrong").unwrap();
    assert!(matches!(
        bundle.verify_files(&scratch.0),
        Err(Error::Pin("tokenizer.json"))
    ));
    assert!(matches!(
        Tokenizer::load(&scratch.0),
        Err(Error::Pin("tokenizer.json"))
    ));
    File::create(&path)
        .unwrap()
        .set_len(ARTIFACTS[0].length)
        .unwrap();
    assert!(matches!(
        bundle.verify_files(&scratch.0),
        Err(Error::Pin("tokenizer.json"))
    ));
    assert!(matches!(
        Tokenizer::load(&scratch.0),
        Err(Error::Pin("tokenizer.json"))
    ));
}

#[test]
fn each_file_is_required_and_individually_pinned() {
    let Some(directory) = artifacts() else {
        return;
    };
    let bundle = TokenizerBundle::pinned().unwrap();
    bundle.verify_files(&directory).unwrap();
    let scratch = Scratch::new();
    for pin in ARTIFACTS {
        fs::copy(directory.join(pin.name), scratch.0.join(pin.name)).unwrap();
    }
    for pin in ARTIFACTS {
        let dest = scratch.0.join(pin.name);
        fs::remove_file(&dest).unwrap();
        assert!(
            matches!(Tokenizer::load(&scratch.0), Err(Error::Io(_))),
            "missing {}",
            pin.name
        );
        fs::write(&dest, b"incorrect byte length").unwrap();
        assert!(
            matches!(bundle.verify_files(&scratch.0), Err(Error::Pin(name)) if name == pin.name)
        );
        assert!(matches!(Tokenizer::load(&scratch.0), Err(Error::Pin(name)) if name == pin.name));
        fs::copy(directory.join(pin.name), &dest).unwrap();
        let mut file = fs::OpenOptions::new().write(true).open(&dest).unwrap();
        file.seek(SeekFrom::Start(pin.length - 1)).unwrap();
        file.write_all(&[0xff]).unwrap();
        drop(file);
        assert!(
            matches!(bundle.verify_files(&scratch.0), Err(Error::Pin(name)) if name == pin.name)
        );
        assert!(matches!(Tokenizer::load(&scratch.0), Err(Error::Pin(name)) if name == pin.name));
        fs::copy(directory.join(pin.name), &dest).unwrap();
    }
}

#[test]
fn template_newline_changes_fail_raw_pins() {
    let Some(directory) = artifacts() else {
        return;
    };
    let scratch = Scratch::new();
    for pin in ARTIFACTS {
        fs::copy(directory.join(pin.name), scratch.0.join(pin.name)).unwrap();
    }
    let bundle = TokenizerBundle::pinned().unwrap();
    let template = scratch.0.join("chat_template.jinja");
    let original = fs::read_to_string(&template).unwrap();
    for altered in [
        original.replace('\n', "\r\n"),
        original.replacen('\n', "\r", 1),
    ] {
        assert_ne!(altered, original);
        fs::write(&template, altered).unwrap();
        assert!(matches!(
            bundle.verify_files(&scratch.0),
            Err(Error::Pin("chat_template.jinja"))
        ));
        assert!(matches!(
            Tokenizer::load(&scratch.0),
            Err(Error::Pin("chat_template.jinja"))
        ));
    }
}

#[test]
fn special_tokens_stops_reserved_and_frame_ids() {
    assert_eq!(PREFIX, [154822, 154824]);
    assert_eq!(GENERATION_SUFFIX, [154828, 154841]);
    assert_eq!(GUARD_SUFFIX, [154828, 154841, 154842]);
    assert_eq!(STOP_IDS, [154820, 154827, 154829]);
    assert_eq!(PAD, 154820);
    assert_eq!(
        [SYSTEM, USER, ASSISTANT, OBSERVATION],
        [154826, 154827, 154828, 154829]
    );
    assert_eq!(
        [
            THINK_OPEN,
            THINK_CLOSE,
            CALL_OPEN,
            CALL_CLOSE,
            RESPONSE_OPEN,
            RESPONSE_CLOSE,
            KEY_OPEN,
            KEY_CLOSE,
            VALUE_OPEN,
            VALUE_CLOSE
        ],
        [
            154841, 154842, 154843, 154844, 154845, 154846, 154847, 154848, 154849, 154850
        ]
    );
    for id in 0..VOCAB_SIZE {
        assert_eq!(is_stop(id), STOP_IDS.contains(&id));
        assert!(is_vocab_id(id));
    }
    assert!(!is_vocab_id(VOCAB_SIZE));
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for (offset, text) in ADDED_TOKENS.iter().enumerate() {
        let id = BASE_VOCAB_SIZE + offset as u32;
        assert_eq!(tokenizer.encode(text).unwrap(), [id], "{text}");
        assert_eq!(tokenizer.decode(&[id]).unwrap(), *text);
    }
    assert_eq!(
        tokenizer.encode(&ADDED_TOKENS.concat()).unwrap(),
        (BASE_VOCAB_SIZE..DECODED_VOCAB_SIZE).collect::<Vec<_>>()
    );
    for id in DECODED_VOCAB_SIZE..=VOCAB_SIZE {
        assert!(matches!(tokenizer.decode(&[id]), Err(Error::UndecodableId(x)) if x == id));
    }
    assert!(tokenizer.decode(&[u32::MAX]).is_err());
    for (text, ids) in [
        (
            "<tool_call>A</tool_call><|observation|>",
            [154843, 32, 154844, 154829].as_slice(),
        ),
        (
            "<tool_response>B</tool_response>",
            [154845, 33, 154846].as_slice(),
        ),
        (
            "<tool_call>B</tool_call><|observation|>",
            [154843, 33, 154844, 154829].as_slice(),
        ),
        (
            "<tool_response>A</tool_response>",
            [154845, 32, 154846].as_slice(),
        ),
    ] {
        assert_eq!(tokenizer.encode(text).unwrap(), ids);
        assert_eq!(tokenizer.decode(ids).unwrap(), text);
    }
}

#[test]
fn strict_utf8_and_limits() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for text in [
        "",
        "e\u{301}",
        "é",
        "\u{301}",
        "👩🏽‍💻",
        "\u{fffd}",
        "\u{feff}\0\r\n\t",
        "你好 🌍",
        "[gMASK]  <|endoftext|> ",
    ] {
        assert_eq!(
            tokenizer.decode(&tokenizer.encode(text).unwrap()).unwrap(),
            text
        );
    }
    assert_ne!(
        tokenizer.encode("e\u{301}").unwrap(),
        tokenizer.encode("é").unwrap()
    );
    // These are the individual byte entries, including incomplete UTF-8 bytes.
    assert_eq!(tokenizer.decode(&[127, 102]).unwrap(), "é");
    assert_eq!(tokenizer.decode(&[172, 253, 246, 222]).unwrap(), "😀");
    for ids in [
        vec![127],
        vec![102],
        vec![187],
        vec![127, 32],
        vec![127, THINK_OPEN, 102],
        vec![124, 107],
        vec![169, 254, 222],
        vec![176, 238, 222, 222],
    ] {
        assert!(
            matches!(tokenizer.decode(&ids), Err(Error::Utf8(_))),
            "{ids:?}"
        );
    }
    for bytes in [b"\xff".as_slice(), b"\xc3", b"\xed\xa0\x80", b"\xc0\xaf"] {
        assert!(matches!(tokenizer.encode_bytes(bytes), Err(Error::Utf8(_))));
    }
    assert!(tokenizer.encode_bytes(&vec![b'a'; MAX_BYTES + 1]).is_err());
    assert!(tokenizer.decode(&vec![32; MAX_TOKENS + 1]).is_err());
    // One pinned token decodes to 512 spaces. Check the aggregate byte cap.
    assert_eq!(tokenizer.decode(&[112972]).unwrap(), " ".repeat(512));
    assert_eq!(
        tokenizer
            .decode(&vec![112972; MAX_BYTES / 512])
            .unwrap()
            .len(),
        MAX_BYTES
    );
    assert!(
        tokenizer
            .decode(&vec![112972; MAX_BYTES / 512 + 1])
            .is_err()
    );
}

#[test]
fn encoding_rejects_an_overlong_token_sequence_without_truncating() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    assert_eq!(tokenizer.encode("0 0 ").unwrap().len(), 4);
    // Digit and whitespace pre-tokenizer segments cannot merge with each
    // other. This input fits the byte limit but exceeds the context limit.
    let text = "0 ".repeat(MAX_TOKENS / 2 + 1);
    assert!(matches!(
        tokenizer.encode(&text),
        Err(Error::Invalid("token count"))
    ));
}

#[test]
fn every_rendering_entry_point_enforces_the_complete_token_limit() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    // Exactly T plain tokens, but each surrounding frame adds special IDs.
    let text = "0 ".repeat(MAX_TOKENS / 2);
    assert_eq!(tokenizer.encode(&text).unwrap().len(), MAX_TOKENS);
    let message = json!({"role":"user","content":text});
    let chat = json!({"messages":[{"role":"user","content":text}]});
    let raw = chat.to_json().unwrap();
    let call = json!({"name":"A","arguments":{"x":text}});
    let messages = &[message];
    for result in [
        tokenizer.render_chat(messages, &[], false).map(|_| ()),
        tokenizer.encode_chat(messages, &[], false).map(|_| ()),
        tokenizer.render_chat_json(raw.as_bytes()).map(|_| ()),
        tokenizer.encode_chat_json(raw.as_bytes()).map(|_| ()),
        tokenizer.render_tool_call(&call).map(|_| ()),
        tokenizer.encode_tool_call(&call).map(|_| ()),
        tokenizer.render_tool_response(&text).map(|_| ()),
        tokenizer.encode_tool_response(&text).map(|_| ()),
    ] {
        assert!(matches!(result, Err(Error::Invalid("token count"))));
    }
}

#[test]
fn golden_renders_with_verified_artifacts() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for case in golden() {
        assert_eq!(
            render(tokenizer, &case),
            case["rendered"].as_str().unwrap(),
            "{}",
            case["name"].as_str().unwrap()
        );
    }
}

#[test]
fn fallible_pre_tokenizer_matches_locked_tokenizers() {
    let Some(directory) = artifacts() else {
        return;
    };
    let tokenizer = tokenizer().unwrap();
    let mut locked = tokenizers::Tokenizer::from_file(directory.join("tokenizer.json")).unwrap();
    locked.with_truncation(None).unwrap();
    locked.with_padding(None);

    let compare = |case: &str, expected: &str, rendered: &str, ids: &[u32]| {
        assert_eq!(rendered.as_bytes(), expected.as_bytes(), "{case} rendering");
        let reference = locked.encode(expected, false).unwrap();
        assert_eq!(ids, reference.get_ids(), "{case} IDs");
        let decoded = locked.decode(reference.get_ids(), false).unwrap();
        assert_eq!(
            tokenizer.decode(ids).unwrap().as_bytes(),
            decoded.as_bytes(),
            "{case} decode"
        );
        assert_eq!(decoded.as_bytes(), expected.as_bytes(), "{case} round trip");
    };

    let vectors = golden();
    for case in &vectors {
        let name = case["name"].as_str().unwrap();
        let expected = case["rendered"].as_str().unwrap();
        let rendered = render(tokenizer, case);
        let ids = tokenizer.encode(&rendered).unwrap();
        compare(name, expected, &rendered, &ids);
    }

    let spaces = " ".repeat(65_536);
    let line_whitespace = " \t\r\n\u{a0}\u{3000}".repeat(4096);
    let mixed = format!("Café{spaces}中文\r\nहिन्दी 👩🏽‍💻 12345العربية");
    let corpus = [
        ("empty", ""),
        (
            "ASCII",
            "We're testing 1234567, can't we?\r\nTabs\tand NUL\0.",
        ),
        ("accents", "Café Cafe\u{301} déjà vu\u{a0}İstanbul"),
        ("CJK", "你好世界。日本語の文章、한글 문장。"),
        ("emoji", "👩🏽‍💻 🏳️‍🌈 🇯🇵 4️⃣ 😀\u{200d}🚀"),
        ("mixed scripts", mixed.as_str()),
        ("long space run", spaces.as_str()),
        ("long mixed whitespace", line_whitespace.as_str()),
    ];
    for (name, text) in corpus {
        let ids = tokenizer.encode(text).unwrap();
        compare(name, text, text, &ids);

        let raw = serde_json::json!({"messages": [{"role": "user", "content": text}],
            "add_generation_prompt": true});
        let (rendered, ids) = tokenizer
            .render_and_encode_chat_json(&serde_json::to_vec(&raw).unwrap())
            .unwrap();
        let expected = format!(
            "[gMASK]<sop><|system|>Reasoning Effort: Max<|user|>{text}<|assistant|><think>"
        );
        compare(name, &expected, &rendered, &ids);
    }

    let markers = format!("Café{}中文", ADDED_TOKENS.concat());
    let ids = tokenizer.encode(&markers).unwrap();
    compare("adjacent added tokens", &markers, &markers, &ids);
    println!(
        "Pinned tokenizer parity: {} vectors, {} plain inputs and {} chat inputs. All IDs and bytes match.",
        vectors.len(),
        corpus.len() + 1,
        corpus.len()
    );
}

#[test]
fn golden_encodes_entire_rendered_string() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let cases = golden();
    assert_eq!(cases.len(), 20);
    for case in cases {
        let rendered = render(tokenizer, &case);
        let ids = if case.get("text").is_some() {
            tokenizer.encode(&rendered).unwrap()
        } else {
            tokenizer
                .encode_chat(
                    case["messages"].as_array().unwrap(),
                    case["tools"].as_array().unwrap(),
                    case["add_generation_prompt"].as_bool().unwrap(),
                )
                .unwrap()
        };
        assert_eq!(
            ids,
            tokenizer.encode(&rendered).unwrap(),
            "{}",
            case["name"].as_str().unwrap()
        );
        assert_eq!(tokenizer.decode(&ids).unwrap(), rendered);
        if case.get("messages").is_some() {
            let input = JsonValue::Object(
                ["messages", "tools", "add_generation_prompt"]
                    .into_iter()
                    .map(|field| (field.to_owned(), case[field].clone()))
                    .collect(),
            )
            .to_json()
            .unwrap();
            assert_eq!(
                tokenizer.render_chat_json(input.as_bytes()).unwrap(),
                rendered
            );
            assert_eq!(tokenizer.encode_chat_json(input.as_bytes()).unwrap(), ids);
            assert!(ids.starts_with(&PREFIX));
            if case["add_generation_prompt"].as_bool() == Some(true) {
                assert!(ids.ends_with(&GENERATION_SUFFIX));
            }
        }
    }
}

#[test]
fn workspace_serde_json_keeps_default_semantics() {
    // Cargo unifies dependency features during a workspace build. A feature
    // flip must not change the numeric equality or bytes of export output.
    let parsed: serde_json::Number = serde_json::from_str("1e-06").unwrap();
    let constructed = serde_json::Number::from_f64(1e-6).unwrap();
    assert_eq!(parsed, constructed);
    assert_eq!(serde_json::to_string(&parsed).unwrap(), "1e-6");
    let object: serde_json::Value = serde_json::from_str(r#"{"z":0,"a":1}"#).unwrap();
    assert_eq!(serde_json::to_string(&object).unwrap(), r#"{"a":1,"z":0}"#);
}

#[test]
fn strict_json_and_bounds() {
    for input in [
        "{\"a\":1,\"a\":2}",
        "{\"a\":[{\"x\":1,\"\\u0078\":2}]}",
        "{\"a\":1,}",
        "[1,]",
        "[1 2]",
        "[01]",
        "[-01]",
        "[+1]",
        "[1.]",
        "[1e]",
        "[1e+]",
        "[1e+-1]",
        "[1.2.3]",
        "[1e2e3]",
        "[-]",
        "[--1]",
        "NaN",
        "Infinity",
        "-Infinity",
        "1e9999",
        "true false",
        "\u{feff}{}",
        "\"\\ud800\"",
        "\"\\udc00\"",
        "\"\\x10\"",
        "\"\u{0}\"",
        "{a:1}",
        "",
    ] {
        assert!(parse_json(input.as_bytes()).is_err(), "accepted {input:?}");
    }
    assert!(parse_json(b"\xff").is_err());
    assert_eq!(
        parse_json(br#"{"$serde_json::private::Number":"literal"}"#).unwrap()["$serde_json::private::Number"].as_str(),
        Some("literal")
    );
    assert_eq!(parse_json(b"-0").unwrap(), json!(0));
    assert_eq!(parse_json(b"1e-5").unwrap(), json!(0.00001));
    assert_eq!(parse_json(b"1e0").unwrap(), parse_json(b"1.0").unwrap());
    assert_eq!(
        parse_json(br#""\ud83d\ude00""#).unwrap().as_str(),
        Some("😀")
    );
    for count in [MAX_DEPTH, MAX_DEPTH + 1] {
        let input = format!("{}null{}", "[".repeat(count), "]".repeat(count));
        assert_eq!(parse_json(input.as_bytes()).is_ok(), count == MAX_DEPTH);
    }
    for count in [MAX_FANOUT, MAX_FANOUT + 1] {
        let items = vec!["0"; count].join(",");
        let fields = (0..count)
            .map(|i| format!("\"{i}\":0"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_json(format!("[{items}]").as_bytes()).is_ok(),
            count == MAX_FANOUT
        );
        assert_eq!(
            parse_json(format!("{{{fields}}}").as_bytes()).is_ok(),
            count == MAX_FANOUT
        );
    }
    assert!(parse_json(&vec![b' '; MAX_BYTES + 1]).is_err());
    assert!(parse_json("9".repeat(4300).as_bytes()).is_ok());
    assert!(parse_json("9".repeat(4301).as_bytes()).is_err());
}

#[test]
fn exact_json_numbers_preserve_kind_and_python_spelling() {
    for (raw, expected, integer) in [
        ("18446744073709551615", "18446744073709551615", true),
        ("18446744073709551616", "18446744073709551616", true),
        ("-9223372036854775809", "-9223372036854775809", true),
        ("-184467440737095516160", "-184467440737095516160", true),
        ("-0", "0", true),
        ("-0.0", "-0.0", false),
        ("1e0", "1.0", false),
        ("1e-06", "1e-06", false),
        ("1E-005", "1e-05", false),
        ("1e-4", "0.0001", false),
        ("1000000000000000.0", "1000000000000000.0", false),
        ("1e16", "1e+16", false),
        ("2234733434313727.25", "2234733434313727.2", false),
        ("5e-324", "5e-324", false),
        ("-1e-9999", "-0.0", false),
        ("1.7976931348623157e308", "1.7976931348623157e+308", false),
    ] {
        let value = parse_json(raw.as_bytes()).unwrap();
        let number = value.as_number().unwrap();
        assert_eq!(number.as_str(), expected, "{raw}");
        assert_eq!(number.is_integer(), integer, "{raw}");
        assert_eq!(value.to_json().unwrap(), expected, "{raw}");
        assert_eq!(parse_json(expected.as_bytes()).unwrap(), value, "{raw}");
    }
    let huge = "9".repeat(4300);
    let value = parse_json(huge.as_bytes()).unwrap();
    assert_eq!(value.to_json().unwrap(), huge);
    assert_eq!(value.as_u64(), None);
    assert_eq!(value.as_f64(), None);

    // A JSON-as-text history argument and an already parsed argument object
    // must produce the same exact, sorted, Python-spelled numbers.
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let arguments = r#"{"n":184467440737095516160,"nested":[-9223372036854775809,1e-06,-0.0]}"#;
    let typed =
        parse_json(format!(r#"{{"name":"A","arguments":{arguments}}}"#).as_bytes()).unwrap();
    let textual = json!({"name":"A","arguments":arguments});
    let expected = concat!(
        "<tool_call>A<arg_key>n</arg_key><arg_value>184467440737095516160</arg_value>",
        "<arg_key>nested</arg_key><arg_value>[-9223372036854775809, 1e-06, -0.0]</arg_value></tool_call>"
    );
    assert_eq!(tokenizer.render_tool_call(&typed).unwrap(), expected);
    assert_eq!(tokenizer.render_tool_call(&textual).unwrap(), expected);
}

#[test]
fn chat_rejects_malformed_input_and_enforces_caps() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for input in [
        r#"{"messages":[],"messages":[]}"#,
        r#"{"messages":[{"role":"developer","content":"wrong"}]}"#,
        r#"{"messages":[{"role":"observation","content":"wrong"}]}"#,
        r#"{"messages":[{"role":"user","content":[{"type":"image_url","image_url":"x"}]}]}"#,
        r#"{"messages":[{"role":"user","content":{"x":1}}]}"#,
        r#"{"messages":[{"role":"assistant","content":"<think>never closed"}]}"#,
        r#"{"messages":[{"role":"assistant","content":"unopened</think>hello</think>"}]}"#,
        r#"{"messages":[{"role":"assistant","content":"<think><think>x</think></think>"}]}"#,
        r#"{"messages":[{"role":"assistant","content":"<tool_call>A"}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A","arguments":{"a":"</arg_value>"}}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A","arguments":{"a":{"b":"<tool_call>"}}}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A","arguments":"{\"x\":1,\"x\":2}"}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A","arguments":[]}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A"}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"","arguments":{}}]}]}"#,
        r#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A","arguments":{"":1}}]}]}"#,
        r#"{"messages":[{"role":"tool","content":"<tool_response>nested</tool_response>"}]}"#,
        r#"{"messages":[],"tools":{},"add_generation_prompt":true}"#,
        r#"{"messages":[],"add_generation_prompt":"true"}"#,
        r#"{"messages":[],"clear_thinking":true}"#,
    ] {
        assert!(
            tokenizer.render_chat_json(input.as_bytes()).is_err(),
            "accepted {input}"
        );
    }
    assert_eq!(tokenizer.render_chat_json(br#"{"messages":[{"role":"assistant","tool_calls":[{"name":"A","arguments":"{\"z\":1,\"a\":true}"}]}]}"#).unwrap(), "[gMASK]<sop><|system|>Reasoning Effort: Max<|assistant|><think></think><tool_call>A<arg_key>a</arg_key><arg_value>true</arg_value><arg_key>z</arg_key><arg_value>1</arg_value></tool_call>");
    // Depth is measured across the whole typed input, including its envelope.
    let nested = format!("{{\"key\":{}0{}}}", "[".repeat(12), "]".repeat(12));
    let message =
        json!({"role":"assistant","tool_calls":[{"function":{"name":"A","arguments":nested}}]});
    assert!(tokenizer.render_chat(&[message], &[], false).is_err());
    for count in [MAX_MESSAGES, MAX_MESSAGES + 1] {
        let messages = vec![json!({"role":"user","content":""}); count];
        assert_eq!(
            tokenizer.render_chat(&messages, &[], false).is_ok(),
            count == MAX_MESSAGES
        );
    }
    for count in [MAX_TOOLS, MAX_TOOLS + 1] {
        let tools = vec![json!({"name":"A","defer_loading":true}); count];
        assert_eq!(
            tokenizer.render_chat(&[], &tools, false).is_ok(),
            count == MAX_TOOLS
        );
    }
    for count in [MAX_CALLS, MAX_CALLS + 1] {
        let calls = vec![serde_json::json!({"name":"A","arguments":{}}); count];
        let messages = [json!({"role":"assistant","tool_calls":calls})];
        assert_eq!(
            tokenizer.render_chat(&messages, &[], false).is_ok(),
            count == MAX_CALLS
        );
    }
    for count in [MAX_ARGUMENTS, MAX_ARGUMENTS + 1] {
        let arguments = (0..count)
            .map(|i| (format!("k{i}"), serde_json::Value::Null))
            .collect::<serde_json::Map<_, _>>();
        let messages =
            [json!({"role":"assistant","tool_calls":[{"name":"A","arguments":arguments}]})];
        assert_eq!(
            tokenizer.render_chat(&messages, &[], false).is_ok(),
            count == MAX_ARGUMENTS
        );
    }
    // Compact input fits, but repeating the large deferred definition via
    // tool references would exceed the rendered byte cap.
    let tool = json!({"name":"A","defer_loading":true,"description":"x".repeat(MAX_BYTES/3)});
    let refs = vec![serde_json::json!({"type":"tool_reference","name":"A"}); 4];
    assert!(
        tokenizer
            .render_chat(&[json!({"role":"tool","content":refs})], &[tool], false)
            .is_err()
    );
}

#[test]
fn dialogue_checks_call_keys_against_the_named_tool() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let definition = r#"{"type":"function","function":{"name":"A","parameters":{"type":"object","properties":{"a":{"type":"boolean"},"z":{"type":"integer"}},"additionalProperties":false}}}"#;
    let pad = "[gMASK]".repeat(160);
    let dialogue = |definition: &str, arguments: &str| {
        format!(
            r#"{{"tools":[{definition}],"messages":[{{"role":"user","content":"{pad}"}},{{"role":"assistant","tool_calls":[{{"id":"1","function":{{"name":"A","arguments":{arguments}}}}}]}},{{"role":"tool","tool_call_id":"1","content":" ok "}}]}}"#
        )
    };
    let expected = format!(
        "{}{pad}{}",
        concat!(
            "[gMASK]<sop><|system|>Reasoning Effort: Max",
            "<|system|>\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\n",
            "You are provided with function signatures within <tools></tools> XML tags:\n<tools>\n",
            r#"{"name": "A", "parameters": {"additionalProperties": false, "properties": {"a": {"type": "boolean"}, "z": {"type": "integer"}}, "type": "object"}}"#,
            "\n</tools>\n\nFor each function call, output the function name and arguments within the following XML format:\n",
            "<tool_call>{function-name}<arg_key>{arg-key-1}</arg_key><arg_value>{arg-value-1}</arg_value>",
            "<arg_key>{arg-key-2}</arg_key><arg_value>{arg-value-2}</arg_value>...</tool_call><|user|>"
        ),
        concat!(
            "<|assistant|><think></think><tool_call>A<arg_key>a</arg_key><arg_value>true</arg_value>",
            "<arg_key>z</arg_key><arg_value>1</arg_value></tool_call>",
            "<|observation|><tool_response> ok </tool_response>"
        )
    );
    let expected_ids = tokenizer.encode(&expected).unwrap();
    assert_eq!(expected_ids.len(), 332);
    for arguments in [
        r#"{"a":true,"z":1}"#,
        r#"{"z":1,"a":true}"#,
        r#"{"\u0061":true,"z":1}"#,
        r#""{\"z\":1,\"\\u0061\":true}""#,
    ] {
        let input = dialogue(definition, arguments);
        assert_eq!(
            tokenizer
                .render_and_encode_chat_json(input.as_bytes())
                .unwrap(),
            (expected.clone(), expected_ids.clone()),
            "{arguments}"
        );
    }

    for (arguments, error) in [
        (r#"{"b":true,"z":1}"#, "unknown argument key"),
        (r#""{\"b\":true,\"z\":1}""#, "unknown argument key"),
        (r#"{"a":true,"\u0061":false}"#, "duplicate JSON key"),
        (r#""{\"a\":true,\"\\u0061\":false}""#, "duplicate JSON key"),
    ] {
        let input = dialogue(definition, arguments);
        assert!(matches!(
            tokenizer.render_and_encode_chat_json(input.as_bytes()),
            Err(Error::Invalid(message)) if message == error
        ));
    }

    let input = dialogue(definition, r#"{"b":true,"z":1}"#);
    let typed = parse_json(input.as_bytes()).unwrap();
    let messages = typed.get("messages").unwrap().as_array().unwrap();
    let tools = typed.get("tools").unwrap().as_array().unwrap();
    assert!(matches!(
        tokenizer.render_chat(messages, tools, false),
        Err(Error::Invalid("unknown argument key"))
    ));

    let open = r#"{"name":"A","parameters":{"type":"object","properties":{}}}"#;
    let unrelated = r#"{"name":"B","parameters":{"type":"object","additionalProperties":false}}"#;
    let input = dialogue(&format!("{unrelated},{open}"), r#"{"b":true,"z":1}"#);
    assert!(
        tokenizer
            .render_chat_json(input.as_bytes())
            .unwrap()
            .contains("<tool_call>A<arg_key>b</arg_key><arg_value>true</arg_value>")
    );
}

#[test]
fn dialogue_refuses_conflicting_definitions_in_either_order() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let closed =
        json!({"name":"A","parameters":{"properties":{"a":{}},"additionalProperties":false}});
    let open = json!({"name":"A","defer_loading":true,"parameters":{}});
    let call = json!({"role":"assistant","tool_calls":[{"name":"A","arguments":{"b":1}}]});
    for roster in [[open.clone(), closed.clone()], [closed, open.clone()]] {
        assert!(matches!(
            tokenizer.render_chat(std::slice::from_ref(&call), &roster, false),
            Err(Error::Invalid("conflicting function definitions"))
        ));
    }
    let one = tokenizer
        .render_chat(
            std::slice::from_ref(&call),
            std::slice::from_ref(&open),
            false,
        )
        .unwrap();
    assert_eq!(
        tokenizer
            .render_chat(&[call], &[open.clone(), open], false)
            .unwrap(),
        one,
    );
}

#[test]
fn dialogue_mixed_response_follows_the_pinned_template() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let unsorted = json!({"role":"tool","content":[
        {"type":"tool_reference","name":"A","output":"ok"},{"output":"two"}
    ]});
    let tools = [json!({"name":"A"})];
    assert!(matches!(
        tokenizer.render_chat(std::slice::from_ref(&unsorted), &[], false),
        Err(Error::Invalid("tool reference requires tools"))
    ));
    // Pinned Jinja output with recursively ordered keys.
    let expected = concat!(
        "[gMASK]<sop><|system|>Reasoning Effort: Max",
        "<|system|>\n# Tools\n\nYou may call one or more functions to assist with the user query.\n\n",
        "You are provided with function signatures within <tools></tools> XML tags:\n<tools>\n",
        "{\"name\": \"A\"}\n</tools>\n\nFor each function call, output the function name and arguments within the following XML format:\n",
        "<tool_call>{function-name}<arg_key>{arg-key-1}</arg_key><arg_value>{arg-value-1}</arg_value>",
        "<arg_key>{arg-key-2}</arg_key><arg_value>{arg-value-2}</arg_value>...</tool_call>",
        "<|observation|><tool_response><tools>\n{\"name\": \"A\"}\n</tools></tool_response>"
    );
    assert_eq!(
        tokenizer.render_chat(&[unsorted], &tools, false).unwrap(),
        expected
    );

    let grouped = json!({"role":"tool","content":[
        {"output":"one"},{"name":"A","type":"tool_reference"}
    ]});
    let (header, _) = expected.split_once("<|observation|>").unwrap();
    let outputs =
        "<|observation|><tool_response>one</tool_response><tool_response></tool_response>";
    for (tools, prefix) in [
        (&[][..], "[gMASK]<sop><|system|>Reasoning Effort: Max"),
        (&tools[..], header),
    ] {
        assert_eq!(
            tokenizer
                .render_chat(std::slice::from_ref(&grouped), tools, false)
                .unwrap(),
            format!("{prefix}{outputs}")
        );
    }
    let missing_output =
        br#"{"messages":[{"role":"tool","content":[{"id":"1","output":"ok"},{"id":"2"}]}]}"#;
    assert_eq!(
        tokenizer.render_chat_json(missing_output).unwrap(),
        concat!(
            "[gMASK]<sop><|system|>Reasoning Effort: Max<|observation|>",
            "<tool_response>ok</tool_response><tool_response></tool_response>"
        )
    );

    let assistant =
        json!({"role":"assistant","tool_calls":[{"id":"call","name":"A","arguments":{}}]});
    let sorted = json!({"role":"tool","content":[{"id":"call","type":"tool_reference","name":"A","output":"ok"}]});
    assert_eq!(
        tokenizer
            .render_chat(&[assistant.clone(), sorted], &[], false)
            .unwrap(),
        concat!(
            "[gMASK]<sop><|system|>Reasoning Effort: Max",
            "<|assistant|><think></think><tool_call>A</tool_call>",
            "<|observation|><tool_response>ok</tool_response>"
        )
    );
    let unknown = json!({"role":"tool","content":[{"id":"other","type":"tool_reference","name":"A","output":"ok"}]});
    assert!(matches!(
        tokenizer.render_chat(&[assistant, unknown], &[], false),
        Err(Error::Invalid("tool reference requires tools"))
    ));

    let assistant = json!({"role":"assistant","tool_calls":[
        {"id":"first","name":"A","arguments":{}},{"id":"second","name":"A","arguments":{}}
    ]});
    let grouped = json!({"role":"tool","content":[
        {"id":"second","output":"one"},{"id":"first","name":"A","type":"tool_reference"}
    ]});
    assert_eq!(
        tokenizer
            .render_chat(&[assistant, grouped], &[], false)
            .unwrap(),
        concat!(
            "[gMASK]<sop><|system|>Reasoning Effort: Max",
            "<|assistant|><think></think><tool_call>A</tool_call><tool_call>A</tool_call>",
            "<|observation|><tool_response></tool_response><tool_response>one</tool_response>"
        )
    );
}

#[test]
fn dialogue_tool_responses_keep_only_visible_parts_in_text_first_lists() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    use serde_json::json as fixture;

    let tools = [fixture!({"name":"A"})];
    let text = fixture!({"type":"text","text":"X"});
    let reference = fixture!({"type":"tool_reference","name":"A"});
    let output = fixture!({"output":"two"});
    let assistant = fixture!({"role":"assistant","tool_calls":[
        {"id":"first","name":"A","arguments":{}},{"id":"second","name":"A","arguments":{}}
    ]});
    for (messages, tools, suffix) in [
        (
            vec![fixture!({"role":"tool","content":[text,reference]})],
            &tools[..],
            "<tool_response>X</tool_response>",
        ),
        (
            vec![fixture!({"role":"tool","content":[text,output]})],
            &[][..],
            "<tool_response>X</tool_response>",
        ),
        (
            vec![fixture!({"role":"tool","content":[{"output":[text,output]}]})],
            &[][..],
            "<tool_response>X</tool_response>",
        ),
        (
            vec![
                assistant.clone(),
                fixture!({"role":"tool","content":[
                    {"id":"second","output":[text,reference,"Y"]},
                    {"id":"first","output":[text,output]}
                ]}),
            ],
            &[][..],
            "<tool_response>X</tool_response><tool_response>XY</tool_response>",
        ),
    ] {
        let raw = fixture!({"messages":messages,"tools":tools}).to_string();
        let parsed = parse_json(raw.as_bytes()).unwrap();
        let messages = parsed["messages"].as_array().unwrap();
        let tools = parsed["tools"].as_array().unwrap();
        let prefix = tokenizer
            .render_chat(&messages[..messages.len() - 1], tools, false)
            .unwrap();
        let expected = format!("{prefix}<|observation|>{suffix}");
        assert_eq!(
            tokenizer.render_chat(messages, tools, false).unwrap(),
            expected
        );
        let mut work = RenderBudget {
            visits: usize::MAX,
            copied: usize::MAX,
        };
        assert_eq!(
            tokenizer
                .render_chat_json_with_budget(raw.as_bytes(), &mut work)
                .unwrap(),
            expected
        );
    }

    for media in [
        "image",
        "image_url",
        "video",
        "video_url",
        "audio",
        "audio_url",
        "input_audio",
    ] {
        let raw = fixture!({"messages":[{"role":"tool","content":[text,{"type":media}]}]});
        assert!(matches!(
            tokenizer.render_chat_json(raw.to_string().as_bytes()),
            Err(Error::Invalid("non-text content block"))
        ));
    }
}

#[test]
fn reviewed_render_stops_at_the_first_excess_byte() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let input = br#"{"messages":[{"role":"tool","content":[{"type":"tool_reference","name":"A"}]}],"tools":[{"defer_loading":true,"name":"A","description":"qqq\u00e9\nend"}]}"#;
    let rendered = tokenizer.render_chat_json(input).unwrap();
    let accent = rendered.find('é').unwrap();
    let escape = rendered.find("\\nend").unwrap();
    for boundary in [1, accent, accent + 1, escape, escape + 1, rendered.len()] {
        for limit in [boundary - 1, boundary, boundary + 1] {
            let bounded = tokenizer.with_encoding_limits(limit, MAX_TOKENS);
            let mut work = RenderBudget {
                visits: usize::MAX,
                copied: usize::MAX,
            };
            let result = bounded.render_chat_json_with_budget(input, &mut work);
            if limit < rendered.len() {
                assert!(matches!(result, Err(Error::EncodingLimit)), "{limit}");
            } else {
                assert_eq!(result.unwrap(), rendered);
            }
            assert_eq!(bounded.encoding_attempted_bytes(), 0);
            let reached = rendered.floor_char_boundary(limit.min(rendered.len()));
            assert_eq!(usize::MAX - work.copied, reached);
        }
    }

    // The second reference has no name. It emits nothing and lies beyond
    // the cutoff, so adding it cannot change the measured rendering work.
    let with_unnamed = std::str::from_utf8(input)
        .unwrap()
        .replace(r#""name":"A"}]"#, r#""name":"A"},{}]"#);
    let cutoff_work = |input| {
        let mut work = RenderBudget {
            visits: usize::MAX,
            copied: usize::MAX,
        };
        assert!(matches!(
            tokenizer
                .with_encoding_limits(accent, MAX_TOKENS)
                .render_chat_json_with_budget(input, &mut work),
            Err(Error::EncodingLimit)
        ));
        assert_eq!(usize::MAX - work.copied, accent);
        (work.visits, work.copied)
    };
    assert_eq!(cutoff_work(input), cutoff_work(with_unnamed.as_bytes()));
    assert_eq!(
        tokenizer.render_chat_json(with_unnamed.as_bytes()).unwrap(),
        rendered
    );
}

#[test]
fn assistant_text_array_checks_tags_before_copying_parts() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let marker_end = "[gMASK]<sop><|system|>Reasoning Effort: Max<|assistant|>".len();
    let open_end = marker_end + "<think>".len();
    let close_end = open_end + "</think>".len();
    let fresh = RenderBudget {
        visits: usize::MAX,
        copied: usize::MAX,
    };
    for part_len in [1, 8192, 65536] {
        let raw = serde_json::json!({"messages":[{"role":"assistant","content":[
            {"type":"text","text":"q".repeat(part_len)}
        ]}]})
        .to_string();
        for limit in [
            marker_end - 1,
            marker_end,
            marker_end + 1,
            open_end - 1,
            open_end,
            open_end + 1,
            close_end - 1,
        ] {
            let bounded = tokenizer.with_encoding_limits(limit, MAX_TOKENS);
            let mut work = fresh;
            assert!(matches!(
                bounded.render_chat_json_with_budget(raw.as_bytes(), &mut work),
                Err(Error::EncodingLimit)
            ));
            let visits = if limit < marker_end { 3 } else { 4 };
            assert_eq!(fresh.visits - work.visits, visits, "{limit}");
            assert_eq!(fresh.copied - work.copied, limit.min(open_end), "{limit}");
            assert_eq!(bounded.encoding_attempted_bytes(), 0);
        }

        let bounded = tokenizer.with_encoding_limits(marker_end, MAX_TOKENS);
        for visits in [3, 4, 5] {
            let mut work = RenderBudget {
                visits,
                copied: marker_end,
            };
            let result = bounded.render_chat_json_with_budget(raw.as_bytes(), &mut work);
            if visits < 4 {
                assert!(matches!(result, Err(Error::RenderVisitLimit)));
            } else {
                assert!(matches!(result, Err(Error::EncodingLimit)));
                assert_eq!((work.visits, work.copied), (visits - 4, 0));
            }
        }
    }

    let whitespace = br#"{"messages":[{"role":"assistant","content":["    ",{"type":"text","text":"  \n  "}]}]}"#;
    let split_tags = br#"{"messages":[{"role":"assistant","content":["discard<thi",{"type":"text","text":"nk>why</th"},"ink>  answer  "]}]}"#;
    for (raw, suffix) in [
        (whitespace.as_slice(), "<think></think>"),
        (split_tags.as_slice(), "<think>why</think>answer"),
    ] {
        let expected = format!("[gMASK]<sop><|system|>Reasoning Effort: Max<|assistant|>{suffix}");
        for limit in [expected.len() - 1, expected.len(), expected.len() + 1] {
            let mut work = fresh;
            let result = tokenizer
                .with_encoding_limits(limit, MAX_TOKENS)
                .render_chat_json_with_budget(raw, &mut work);
            if limit < expected.len() {
                assert!(matches!(result, Err(Error::EncodingLimit)));
            } else {
                assert_eq!(result.unwrap(), expected);
            }
        }
    }
}

#[test]
fn explicit_reasoning_checks_the_full_overhead_before_copying_content() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let prefix = "[gMASK]<sop><|system|>Reasoning Effort: Max<|assistant|><think>";
    for reasoning in ["x", "雪"] {
        let expected = format!("{prefix}{reasoning}</think>");
        let minimum = expected.len();
        for part_len in [1, 8192, 65536] {
            let raw = serde_json::json!({"messages":[{"role":"assistant",
                "reasoning_content":reasoning,
                "content":[{"type":"text","text":" ".repeat(part_len)}]
            }]})
            .to_string();
            for limit in [minimum - 2, minimum - 1, minimum, minimum + 1] {
                let bounded = tokenizer.with_encoding_limits(limit, MAX_TOKENS);
                let mut work = RenderBudget {
                    visits: usize::MAX,
                    copied: usize::MAX,
                };
                let result = bounded.render_chat_json_with_budget(raw.as_bytes(), &mut work);
                if limit < minimum {
                    assert!(matches!(result, Err(Error::EncodingLimit)));
                    assert_eq!(usize::MAX - work.visits, 4);
                    assert_eq!(usize::MAX - work.copied, prefix.len());
                } else {
                    assert_eq!(result.unwrap(), expected);
                }
                assert_eq!(bounded.encoding_attempted_bytes(), 0);
            }
        }
    }
}

#[test]
fn dialogue_tool_references_require_a_nonempty_tool_roster() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let reference = serde_json::json!({"type": "tool_reference", "name": "A"});
    let direct = json!({"role": "tool", "content": [&reference]});
    let grouped = json!({"role": "tool", "content": [{"id": "1", "output": [&reference]}]});
    let assistant = json!({
        "role": "assistant", "tool_calls": [{"id": "1", "name": "A", "arguments": {}}]
    });
    let tools = [json!({"name": "A"})];
    for messages in [
        vec![direct],
        vec![grouped.clone()],
        vec![assistant, grouped],
    ] {
        assert!(matches!(
            tokenizer.render_chat(&messages, &[], false),
            Err(Error::Invalid("tool reference requires tools"))
        ));
        let rendered = tokenizer.render_chat(&messages, &tools, false).unwrap();
        assert!(rendered.ends_with(
            "<|observation|><tool_response><tools>\n{\"name\": \"A\"}\n</tools></tool_response>"
        ));
    }
}

#[test]
fn chat_input_and_frame_byte_limits_are_independent() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    // Whitespace in assistant history is trimmed by the pinned template. The
    // original JSON must obey its byte cap, even when the result is tiny.
    let empty = r#"{"messages":[{"role":"assistant","content":""}]}"#;
    let expected = tokenizer.render_chat_json(empty.as_bytes()).unwrap();
    let mut raw = format!(
        r#"{{"messages":[{{"role":"assistant","content":"{}"}}]}}"#,
        " ".repeat(MAX_BYTES - empty.len())
    );
    assert_eq!(raw.len(), MAX_BYTES);
    assert_eq!(
        tokenizer.render_chat_json(raw.as_bytes()).unwrap(),
        expected
    );
    raw.push(' ');
    assert!(matches!(
        tokenizer.render_chat_json(raw.as_bytes()),
        Err(Error::Invalid("JSON input bytes"))
    ));

    // The typed entry point has no original wire bytes. Its compact envelope
    // still has a bound and must include content that would be trimmed away.
    let envelope = r#"{"messages":[{"content":"","role":"assistant"}],"tools":[]}"#;
    for extra in [0, 1] {
        let content = " ".repeat(MAX_BYTES - envelope.len() + extra);
        let message = JsonValue::Object(BTreeMap::from([
            ("role".into(), JsonValue::String("assistant".into())),
            ("content".into(), JsonValue::String(content)),
        ]));
        assert_eq!(
            tokenizer.render_chat(&[message], &[], false).is_ok(),
            extra == 0
        );
    }

    let response = " ".repeat(MAX_BYTES);
    assert!(matches!(
        tokenizer.render_tool_response(&response),
        Err(Error::Invalid("rendered bytes"))
    ));
    assert!(matches!(
        tokenizer.encode_tool_response(&response),
        Err(Error::Invalid("rendered bytes"))
    ));
    let call = JsonValue::Object(BTreeMap::from([
        ("name".into(), JsonValue::String("A".into())),
        (
            "arguments".into(),
            JsonValue::Object(BTreeMap::from([("x".into(), JsonValue::String(response))])),
        ),
    ]));
    assert!(tokenizer.render_tool_call(&call).is_err());
    assert!(tokenizer.encode_tool_call(&call).is_err());
}

#[test]
fn embedded_arguments_obey_their_actual_template_depth() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for wrapped in [false, true] {
        // The envelope contributes two levels, the message and calls array
        // two more, and the call (plus optional function wrapper) another one
        // or two. The argument object itself consumes one level.
        let limit = MAX_DEPTH - 6 - usize::from(wrapped);
        for depth in [limit, limit + 1] {
            let arguments = format!("{{\"x\":{}0{}}}", "[".repeat(depth), "]".repeat(depth));
            for value in [
                JsonValue::String(arguments.clone()),
                parse_json(arguments.as_bytes()).unwrap(),
            ] {
                let mut call = JsonValue::Object(BTreeMap::from([
                    ("name".into(), JsonValue::String("A".into())),
                    ("arguments".into(), value),
                ]));
                if wrapped {
                    call = JsonValue::Object(BTreeMap::from([("function".into(), call)]));
                }
                let message = JsonValue::Object(BTreeMap::from([
                    ("role".into(), JsonValue::String("assistant".into())),
                    ("tool_calls".into(), JsonValue::Array(vec![call])),
                ]));
                assert_eq!(
                    tokenizer
                        .render_chat(std::slice::from_ref(&message), &[], false)
                        .is_ok(),
                    depth == limit
                );
                let input = format!(r#"{{"messages":[{}]}}"#, message.to_json().unwrap());
                assert_eq!(
                    tokenizer.render_chat_json(input.as_bytes()).is_ok(),
                    depth == limit
                );
            }
        }
    }
}

#[test]
fn typed_and_textual_input_fanout_is_bounded() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for count in [MAX_FANOUT, MAX_FANOUT + 1] {
        let message = JsonValue::Object(BTreeMap::from([
            ("role".into(), JsonValue::String("user".into())),
            (
                "content".into(),
                JsonValue::Array(vec![JsonValue::String(String::new()); count]),
            ),
        ]));
        assert_eq!(
            tokenizer.render_chat(&[message], &[], false).is_ok(),
            count == MAX_FANOUT
        );

        let parameters = JsonValue::Object(
            (0..count)
                .map(|i| (format!("k{i}"), JsonValue::Null))
                .collect(),
        );
        let tool = JsonValue::Object(BTreeMap::from([
            ("name".into(), JsonValue::String("A".into())),
            ("parameters".into(), parameters),
        ]));
        assert_eq!(
            tokenizer.render_chat(&[], &[tool], false).is_ok(),
            count == MAX_FANOUT
        );

        let items = vec!["0"; count].join(",");
        let arguments = format!(r#"{{"x":[{items}]}}"#);
        let call = json!({"name":"A","arguments":arguments});
        assert_eq!(
            tokenizer.render_tool_call(&call).is_ok(),
            count == MAX_FANOUT
        );
    }
    for count in [MAX_ARGUMENTS, MAX_ARGUMENTS + 1] {
        let fields = (0..count)
            .map(|i| format!("\"k{i}\":0"))
            .collect::<Vec<_>>()
            .join(",");
        let arguments = format!("{{{fields}}}");
        let call = json!({"name":"A","arguments":arguments});
        assert_eq!(
            tokenizer.render_tool_call(&call).is_ok(),
            count == MAX_ARGUMENTS
        );
    }
}

fn function(name: &str, fields: &[(&str, ArgumentKind, bool)]) -> FunctionSpec {
    FunctionSpec {
        name: name.into(),
        arguments: fields
            .iter()
            .map(|&(key, kind, required)| (key.into(), ArgumentSpec { kind, required }))
            .collect(),
    }
}

#[test]
fn simulated_calls_and_continuation_use_exact_ids() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let functions = [function("A", &[]), function("B", &[])];
    assert_eq!(
        tokenizer
            .encode_tool_call(&json!({"name":"A","arguments":{}}))
            .unwrap(),
        [154843, 32, 154844]
    );
    assert_eq!(
        tokenizer.encode_tool_response("B").unwrap(),
        [154845, 33, 154846]
    );
    assert_eq!(
        tokenizer
            .encode_tool_call(&json!({"function":{"name":"B","arguments":{}}}))
            .unwrap(),
        [154843, 33, 154844]
    );
    assert_eq!(
        tokenizer.encode_tool_response("A").unwrap(),
        [154845, 32, 154846]
    );
    let call_a = [154843, 32, 154844, 154829];
    let reply_b = [154845, 33, 154846, 154828, 154841, 154842];
    let call_b = [154843, 33, 154844, 154829];
    let reply_a = [154845, 32, 154846, 154828, 154841, 154842];
    assert_eq!(
        tokenizer.parse_simulated_call(&call_a, &functions).unwrap(),
        ParsedCall {
            name: "A".into(),
            arguments: BTreeMap::new()
        }
    );
    assert_eq!(
        tokenizer
            .parse_simulated_call(&call_b, &functions)
            .unwrap()
            .name,
        "B"
    );
    let prompt = tokenizer
        .encode_chat(&[json!({"role":"user","content":"fixture"})], &[], true)
        .unwrap();
    let mut history = tokenizer.guard_prompt(&prompt).unwrap();
    assert!(history.ends_with(&GUARD_SUFFIX));
    let initial = history.clone();
    append_guard_reply(tokenizer, &mut history, &call_a, &reply_b, &functions).unwrap();
    assert_eq!(history, [initial.as_slice(), &call_a, &reply_b].concat());
    assert_eq!(history.iter().filter(|&&id| id == OBSERVATION).count(), 1);
    append_guard_reply(tokenizer, &mut history, &call_b, &reply_a, &functions).unwrap();
    assert_eq!(
        history,
        [initial.as_slice(), &call_a, &reply_b, &call_b, &reply_a].concat()
    );
    let saved = history.clone();
    for reply in [
        vec![],
        vec![
            OBSERVATION,
            RESPONSE_OPEN,
            32,
            RESPONSE_CLOSE,
            ASSISTANT,
            THINK_OPEN,
            THINK_CLOSE,
        ],
        vec![
            RESPONSE_OPEN,
            RESPONSE_OPEN,
            RESPONSE_CLOSE,
            ASSISTANT,
            THINK_OPEN,
            THINK_CLOSE,
        ],
        vec![RESPONSE_OPEN, 32, RESPONSE_CLOSE, ASSISTANT, THINK_OPEN],
        vec![
            RESPONSE_OPEN,
            127,
            RESPONSE_CLOSE,
            ASSISTANT,
            THINK_OPEN,
            THINK_CLOSE,
        ],
    ] {
        assert!(append_guard_reply(tokenizer, &mut history, &call_a, &reply, &functions).is_err());
        assert_eq!(history, saved);
    }
    assert!(
        append_guard_reply(
            tokenizer,
            &mut history,
            &[32, OBSERVATION],
            &reply_b,
            &functions
        )
        .is_err()
    );
    assert_eq!(history, saved);
    assert!(tokenizer.guard_prompt(&[ASSISTANT]).is_err());
    assert!(
        tokenizer
            .guard_prompt(&[DECODED_VOCAB_SIZE, ASSISTANT, THINK_OPEN])
            .is_err()
    );
}

#[test]
fn unknown_rows_fail_every_id_to_syntax_path() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let functions = [function("A", &[])];
    for id in (DECODED_VOCAB_SIZE..=VOCAB_SIZE).chain([u32::MAX]) {
        assert!(
            matches!(tokenizer.parse_output(&[id, THINK_CLOSE], Thinking::Open, &[]), Err(Error::UndecodableId(x)) if x == id)
        );
        assert!(
            matches!(tokenizer.parse_output(&[id], Thinking::Closed, &[]), Err(Error::UndecodableId(x)) if x == id)
        );
        assert!(
            matches!(tokenizer.parse_simulated_call(&[CALL_OPEN, id, CALL_CLOSE, OBSERVATION], &functions), Err(Error::UndecodableId(x)) if x == id)
        );
        assert!(
            matches!(tokenizer.parse_guard_object_output(&[id, END_OF_TEXT]), Err(Error::UndecodableId(x)) if x == id)
        );
        assert!(
            matches!(tokenizer.guard_prompt(&[id, ASSISTANT, THINK_OPEN]), Err(Error::UndecodableId(x)) if x == id)
        );

        let mut history = GUARD_SUFFIX.to_vec();
        let reply = [
            RESPONSE_OPEN,
            id,
            RESPONSE_CLOSE,
            ASSISTANT,
            THINK_OPEN,
            THINK_CLOSE,
        ];
        assert!(
            matches!(append_guard_reply(tokenizer, &mut history, &[CALL_OPEN, 32, CALL_CLOSE, OBSERVATION], &reply, &functions), Err(Error::UndecodableId(x)) if x == id)
        );
        assert_eq!(history, GUARD_SUFFIX);
    }
}

#[test]
fn guard_prompt_checks_the_complete_extended_span() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let mut prompt = vec![32; MAX_TOKENS - GUARD_SUFFIX.len()];
    prompt.extend(GENERATION_SUFFIX);
    assert_eq!(tokenizer.guard_prompt(&prompt).unwrap().len(), MAX_TOKENS);
    prompt.insert(0, 32);
    assert!(matches!(
        tokenizer.guard_prompt(&prompt),
        Err(Error::Invalid("guard prompt framing"))
    ));
    assert!(matches!(
        tokenizer.guard_prompt(&[127, ASSISTANT, THINK_OPEN]),
        Err(Error::Utf8(_))
    ));

    // ID 112972 decodes to 512 spaces. The closing thinking tag also counts
    // toward the extended prompt's byte budget.
    let content_len = MAX_BYTES - tokenizer.decode(&GUARD_SUFFIX).unwrap().len();
    let mut prompt = vec![112972; content_len / 512];
    prompt.extend(tokenizer.encode(&" ".repeat(content_len % 512)).unwrap());
    prompt.extend(GENERATION_SUFFIX);
    let guard = tokenizer.guard_prompt(&prompt).unwrap();
    assert_eq!(tokenizer.decode(&guard).unwrap().len(), MAX_BYTES);
    prompt.insert(0, 32);
    assert!(matches!(
        tokenizer.guard_prompt(&prompt),
        Err(Error::Invalid("guard prompt decoded bytes"))
    ));
}

#[test]
fn guard_object_output_counts_whitespace_but_not_its_stop() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for stop in [END_OF_TEXT, USER] {
        let content_len = MAX_GUARD_BYTES - 2;
        let mut output = vec![112972; content_len / 512];
        output.extend(tokenizer.encode(&" ".repeat(content_len % 512)).unwrap());
        output.extend(tokenizer.encode("{}").unwrap());
        output.push(stop);
        assert!(output.len() <= MAX_GUARD_OUTPUT_IDS);
        assert_eq!(
            tokenizer
                .decode_guard_answer(&output, output.len())
                .unwrap()
                .len(),
            MAX_GUARD_BYTES
        );
        assert!(
            tokenizer
                .parse_guard_object_output(&output)
                .unwrap()
                .is_empty()
        );
        // The entire non-stop output is counted, including leading whitespace.
        output.insert(0, 220);
        assert!(output.len() <= MAX_GUARD_OUTPUT_IDS);
        assert!(matches!(
            tokenizer.parse_guard_object_output(&output),
            Err(Error::Invalid("decoded span byte budget"))
        ));
        assert!(
            tokenizer
                .decode_guard_answer(&output, output.len())
                .is_err()
        );
        // The general output parser still accepts this byte length.
        assert!(
            tokenizer
                .parse_output(&output, Thinking::Closed, &[])
                .is_ok()
        );
    }
}

#[test]
fn guard_json_ingress_byte_and_field_limits() {
    // Python test_exam.py:124, including either order of the typed fields.
    for object in [r#"{"x":1,"y":"A,B"}"#, " { \"y\":\"A,B\", \"x\" : 1 }\t"] {
        let mut json = object.to_owned();
        json.push_str(&" ".repeat(MAX_GUARD_BYTES - json.len()));
        let result = parse_guard_object(json.as_bytes()).unwrap();
        assert_eq!(result["x"], JsonValue::from(1));
        assert_eq!(result["y"].as_str(), Some("A,B"));
        json.push(' ');
        assert!(parse_guard_object(json.as_bytes()).is_err());
    }
    // Exercise an 8191-space prefix followed by an empty object.
    for spaces in [8190, 8191] {
        let json = format!("{}{{}}", " ".repeat(spaces));
        assert_eq!(parse_guard_object(json.as_bytes()).is_ok(), spaces == 8190);
        assert!(parse_json(json.as_bytes()).is_ok());
    }
    for count in [16, 17] {
        let fields = (0..count)
            .map(|i| format!("\"k{i}\":0"))
            .collect::<Vec<_>>()
            .join(",");
        let json = format!("{{{fields}}}");
        assert_eq!(parse_guard_object(json.as_bytes()).is_ok(), count == 16);
        assert!(parse_json(json.as_bytes()).is_ok());
    }
}

#[test]
fn guard_output_id_caps_include_stop_and_remaining_allowance() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let f = [function("A", &[("x", ArgumentKind::String, true)])];
    for count in [63, 64, 65] {
        let mut object = vec![220; count - 3];
        object.extend([90, 92, END_OF_TEXT]);
        let mut call = vec![CALL_OPEN, 32, KEY_OPEN, 87, KEY_CLOSE, VALUE_OPEN];
        call.extend(std::iter::repeat_n(32, count - 9));
        call.extend([VALUE_CLOSE, CALL_CLOSE, OBSERVATION]);
        assert_eq!(object.len(), count);
        assert_eq!(call.len(), count);
        assert_eq!(
            tokenizer.parse_guard_object_output(&object).is_ok(),
            count <= 64
        );
        assert_eq!(
            tokenizer.parse_simulated_call(&call, &f).is_ok(),
            count <= 64
        );
        assert_eq!(
            tokenizer
                .parse_guard_object_output_bounded(&object, count)
                .is_ok(),
            count <= 64
        );
        assert_eq!(
            tokenizer
                .parse_simulated_call_bounded(&call, &f, count)
                .is_ok(),
            count <= 64
        );
        for remaining in [0, count - 1] {
            assert!(
                tokenizer
                    .parse_guard_object_output_bounded(&object, remaining)
                    .is_err()
            );
            assert!(
                tokenizer
                    .parse_simulated_call_bounded(&call, &f, remaining)
                    .is_err()
            );
            assert!(tokenizer.decode_guard_answer(&object, remaining).is_err());
        }
        assert_eq!(
            tokenizer
                .parse_output(&call, Thinking::Closed, &f)
                .unwrap()
                .calls
                .len(),
            1
        );
    }
    for count in [16, 17] {
        let mut functions = vec![function("A", &[])];
        functions.push(FunctionSpec {
            name: "B".into(),
            arguments: (0..count)
                .map(|i| {
                    (
                        format!("x{i}"),
                        ArgumentSpec {
                            kind: ArgumentKind::String,
                            required: true,
                        },
                    )
                })
                .collect(),
        });
        let call = [CALL_OPEN, 32, CALL_CLOSE, OBSERVATION];
        assert_eq!(
            tokenizer.parse_simulated_call(&call, &functions).is_ok(),
            count == 16
        );
        assert!(
            tokenizer
                .parse_output(&call, Thinking::Closed, &functions)
                .is_ok()
        );
    }
}

#[test]
fn guard_span_decoder_debits_only_decoded_spans() {
    // Counting decoder checks the actual byte allowance passed to each
    // invocation, even when a value consists of several decoded bytes per ID.
    let f = [function(
        "f",
        &[
            ("x", ArgumentKind::String, true),
            ("y", ArgumentKind::Integer, true),
        ],
    )];
    let ids = [
        CALL_OPEN,
        1,
        KEY_OPEN,
        2,
        KEY_CLOSE,
        VALUE_OPEN,
        3,
        VALUE_CLOSE,
        KEY_OPEN,
        4,
        KEY_CLOSE,
        VALUE_OPEN,
        5,
        VALUE_CLOSE,
        CALL_CLOSE,
        OBSERVATION,
    ];
    let mut seen = Vec::new();
    let mut decode = |span: &[u32], budget: usize| {
        seen.push((span.to_vec(), budget));
        let text = match span {
            [1] => "f",
            [2] => "x",
            [3] => "A,B",
            [4] => "y",
            [5] => "1",
            _ => panic!("decoded a delimiter/stop or unexpected span: {span:?}"),
        };
        assert!(budget >= text.len());
        Ok(text.to_owned())
    };
    let parsed = parse_simulated_call_with_decoder(&ids, &f, 64, &mut decode).unwrap();
    assert_eq!(parsed.arguments["x"].as_str(), Some("A,B"));
    // A second turn starts with a fresh byte budget but a smaller output cap.
    parse_simulated_call_with_decoder(&ids, &f, 64 - ids.len(), &mut decode).unwrap();
    assert!(parse_simulated_call_with_decoder(&ids, &f, ids.len() - 1, &mut decode).is_err());
    let one_turn = [
        (vec![1], 8192),
        (vec![2], 8191),
        (vec![3], 8190),
        (vec![4], 8187),
        (vec![5], 8186),
    ];
    assert_eq!(seen, [one_turn.as_slice(), one_turn.as_slice()].concat());

    // When the remaining span would overflow, the decoder sees the depleted
    // budget before returning text or allocating the oversized value.
    let mut calls = 0;
    let result = parse_simulated_call_with_decoder(&ids, &f, 64, |span, budget| {
        calls += 1;
        match span {
            [1] => Ok("f".into()),
            [2] => Ok("x".into()),
            [3] => {
                assert_eq!(budget, 8190);
                Err(Error::Invalid("counting decoder byte budget"))
            }
            _ => panic!("unexpected later span"),
        }
    });
    assert!(matches!(
        result,
        Err(Error::Invalid("counting decoder byte budget"))
    ));
    assert_eq!(calls, 3);

    for bytes in [8192, 8193] {
        let mut calls = 0;
        let result =
            decode_guard_answer_with_decoder(&[220, 90, 92, END_OF_TEXT], 4, |span, budget| {
                calls += 1;
                assert_eq!(span, [220, 90, 92]);
                assert_eq!(budget, 8192);
                if bytes > budget {
                    return Err(Error::Invalid("counting decoder byte budget"));
                }
                Ok(format!("{}{{}}", " ".repeat(bytes - 2)))
            });
        assert_eq!(calls, 1);
        assert_eq!(result.is_ok(), bytes == 8192);
    }
}

#[test]
fn model_output_parses_typed_calls_outside_thinking() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let funcs = [
        function(
            "A",
            &[
                ("raw", ArgumentKind::String, true),
                ("n", ArgumentKind::Integer, true),
                ("obj", ArgumentKind::Object, true),
                ("arr", ArgumentKind::Array, true),
                ("bool", ArgumentKind::Boolean, true),
                ("maybe", ArgumentKind::Null, true),
                ("real", ArgumentKind::Number, true),
                ("other", ArgumentKind::String, false),
            ],
        ),
        function("B", &[]),
    ];
    // The generation prompt opened thinking. A tool-like spelling inside
    // reasoning stays reasoning, even if its function is unknown.
    let text = concat!(
        "Consider <tool_call>unknown</tool_call></think> Answer ",
        "<tool_call>A<arg_key>raw</arg_key><arg_value> true 雪 </arg_value>",
        "<arg_key>n</arg_key><arg_value>184467440737095516160</arg_value>",
        "<arg_key>obj</arg_key><arg_value>{\"z\":true,\"a\":-9223372036854775809}</arg_value>",
        "<arg_key>arr</arg_key><arg_value>[1,\"x\"]</arg_value>",
        "<arg_key>bool</arg_key><arg_value>false</arg_value>",
        "<arg_key>maybe</arg_key><arg_value>null</arg_value>",
        "<arg_key>real</arg_key><arg_value>1e-2</arg_value></tool_call>",
        "<tool_call>B</tool_call><|observation|>"
    );
    let parsed = tokenizer
        .parse_output(&tokenizer.encode(text).unwrap(), Thinking::Open, &funcs)
        .unwrap();
    assert_eq!(parsed.reasoning, "Consider <tool_call>unknown</tool_call>");
    assert_eq!(parsed.content, " Answer ");
    assert_eq!(parsed.stop, Some(OBSERVATION));
    assert_eq!(parsed.calls.len(), 2);
    let args = &parsed.calls[0].arguments;
    assert_eq!(args["raw"].as_str(), Some(" true 雪 "));
    assert_eq!(args["n"].to_json().unwrap(), "184467440737095516160");
    assert_eq!(
        args["obj"].to_json().unwrap(),
        r#"{"a":-9223372036854775809,"z":true}"#
    );
    assert_eq!(args["arr"], json!([1, "x"]));
    assert_eq!(args["bool"].as_bool(), Some(false));
    assert!(args["maybe"].is_null());
    assert_eq!(args["real"], json!(0.01));
    assert_eq!(parsed.calls[1].name, "B");
    for stop in ["", "<|endoftext|>", "<|user|>", "<|observation|>"] {
        let ids = tokenizer
            .encode(&format!("reason</think>hello{stop}"))
            .unwrap();
        let parsed = tokenizer.parse_output(&ids, Thinking::Open, &[]).unwrap();
        assert_eq!(parsed.content, "hello");
        assert!(parsed.calls.is_empty());
        assert_eq!(parsed.stop, ids.last().copied().filter(|&id| is_stop(id)));
    }
}

#[test]
fn malformed_frames_rejected() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let f = [function("A", &[("x", ArgumentKind::String, true)])];
    for text in [
        "<tool_call>A<arg_key>x</arg_key><arg_value>v</arg_value>",
        "<tool_call>A<arg_key>x</arg_key><arg_value>v</arg_value></tool_call>trailing",
        "<tool_call>A<arg_key>x</arg_key><arg_value>v</arg_value></tool_call> <tool_call>A<arg_key>x</arg_key><arg_value>w</arg_value></tool_call>",
        "<tool_call>A<arg_key>x</arg_key><arg_value>v</tool_call>",
        "<tool_call>A<arg_key>x<arg_value>v</arg_value></tool_call>",
        "<tool_call>A<arg_key>x</arg_key>v</arg_value></tool_call>",
        "<tool_call>A<arg_key>x</arg_key><arg_value>v<tool_call>B</tool_call></arg_value></tool_call>",
        "<tool_call>A<arg_key>x</arg_key><arg_value><think>v</think></arg_value></tool_call>",
        "<tool_call>A<arg_key>x</arg_key><arg_value><|assistant|></arg_value></tool_call>",
        "<tool_call>A<arg_key>x</arg_key><arg_value>v</arg_value><arg_key>x</arg_key><arg_value>w</arg_value></tool_call>",
        "<tool_call>A<arg_key>y</arg_key><arg_value>v</arg_value></tool_call>",
        "<tool_call>A</tool_call>",
        "<tool_call>B<arg_key>x</arg_key><arg_value>v</arg_value></tool_call>",
        "<tool_call></tool_call>",
        "</tool_call>",
        "<arg_value>v</arg_value>",
        "<tool_response>v</tool_response>",
        "</think>",
        "<think>v</think>",
        "hello<|endoftext|>after stop",
    ] {
        assert!(
            tokenizer
                .parse_output(&tokenizer.encode(text).unwrap(), Thinking::Closed, &f)
                .is_err(),
            "accepted {text}"
        );
    }
    for text in [
        "reason",
        "<think>reason</think>",
        "reason</think>again</think>",
    ] {
        assert!(
            tokenizer
                .parse_output(&tokenizer.encode(text).unwrap(), Thinking::Open, &f)
                .is_err(),
            "accepted {text}"
        );
    }
    // A delimiter spelled with base-token ASCII pieces is not a delimiter ID.
    let fake_open: Vec<_> = "<tool_call>".bytes().map(|b| u32::from(b - 33)).collect();
    let mut ids = fake_open.clone();
    ids.extend([32, CALL_CLOSE, OBSERVATION]);
    assert!(
        tokenizer
            .parse_simulated_call(&ids, &[function("A", &[])])
            .is_err()
    );
    let mut embedded = tokenizer
        .encode("<tool_call>A<arg_key>x</arg_key><arg_value>")
        .unwrap();
    embedded.extend(fake_open);
    embedded.extend([VALUE_CLOSE, CALL_CLOSE, OBSERVATION]);
    assert!(
        tokenizer
            .parse_output(&embedded, Thinking::Closed, &f)
            .is_err()
    );
    for bad in [VOCAB_SIZE, DECODED_VOCAB_SIZE, 127] {
        let ids = [
            CALL_OPEN,
            32,
            KEY_OPEN,
            87,
            KEY_CLOSE,
            VALUE_OPEN,
            bad,
            VALUE_CLOSE,
            CALL_CLOSE,
            OBSERVATION,
        ];
        assert!(tokenizer.parse_simulated_call(&ids, &f).is_err());
    }
    // In a nested JSON value, escaped spelling of a marker must also fail.
    let obj = [function("A", &[("x", ArgumentKind::Object, true)])];
    for raw in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":{"b":1,"b":2}}"#,
        r#"{"a":"\u003ctool_call\u003e"}"#,
        r#"{"a":1} {}"#,
        "[]",
        "true",
        "NaN",
    ] {
        let text =
            format!("<tool_call>A<arg_key>x</arg_key><arg_value>{raw}</arg_value></tool_call>");
        assert!(
            tokenizer
                .parse_output(&tokenizer.encode(&text).unwrap(), Thinking::Closed, &obj)
                .is_err(),
            "{raw}"
        );
    }
}

#[test]
fn general_call_argument_types_are_strict() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    for (kind, valid, invalid) in [
        (ArgumentKind::String, "true", None),
        (ArgumentKind::Integer, "-2", Some("2.0")),
        (ArgumentKind::Boolean, "false", Some("0")),
        (ArgumentKind::Number, "2e7", Some("\"2\"")),
        (ArgumentKind::Object, "{}", Some("[]")),
        (ArgumentKind::Array, "[]", Some("{}")),
        (ArgumentKind::Null, "null", Some("false")),
        (ArgumentKind::Json, "[null]", Some("\"raw\"")),
    ] {
        let spec = [function("A", &[("x", kind, true)])];
        let ids = |raw: &str| {
            tokenizer.encode(&format!("<tool_call>A<arg_key>x</arg_key><arg_value>{raw}</arg_value></tool_call><|observation|>")).unwrap()
        };
        assert!(
            tokenizer
                .parse_output(&ids(valid), Thinking::Closed, &spec)
                .is_ok(),
            "{kind:?}"
        );
        if let Some(raw) = invalid {
            assert!(
                tokenizer
                    .parse_output(&ids(raw), Thinking::Closed, &spec)
                    .is_err(),
                "{kind:?}"
            );
        }
    }
    assert!(
        tokenizer
            .parse_output(&[127, THINK_CLOSE, 102, END_OF_TEXT], Thinking::Open, &[])
            .is_err()
    );
}

#[test]
fn guard_primitive_grammar_and_stop_rules() {
    let good = parse_guard_object(
        b"\r { \"z\" : -2147483648, \"b\":true, \"x\":\"\",\"n\":2147483647 } \t\n",
    )
    .unwrap();
    assert_eq!(good["z"], json!(i32::MIN));
    assert_eq!(good["n"], json!(i32::MAX));
    assert_eq!(good["b"].as_bool(), Some(true));
    assert_eq!(good["x"].as_str(), Some(""));
    for input in [
        r#"[1]"#,
        r#"{"x":null}"#,
        r#"{"x":[]}"#,
        r#"{"x":{}}"#,
        r#"{"x":-0}"#,
        r#"{"x":01}"#,
        r#"{"x":+1}"#,
        r#"{"x":1e0}"#,
        r#"{"x":1.0}"#,
        r#"{"x":2147483648}"#,
        r#"{"x":-2147483649}"#,
        r#"{"x":"\u0061"}"#,
        r#"{"bad-key":0}"#,
        r#"{"":0}"#,
        r#"{"é":0}"#,
        r#"{"x":"雪"}"#,
        r#"{"x":"<a>"}"#,
        r#"{"x":"\""}"#,
        r#"{"x":"\\"}"#,
        r#"{"x":True}"#,
        r#"{"x":false,"x":true}"#,
        r#"{"x":0,}"#,
        r#"{} {}"#,
        "\u{feff}{}",
        "{}\u{a0}",
    ] {
        assert!(
            parse_guard_object(input.as_bytes()).is_err(),
            "accepted {input}"
        );
    }
    assert!(parse_guard_object(format!("{{\"x\":\"{}\"}}", "a".repeat(129)).as_bytes()).is_err());
    assert!(parse_guard_object(format!("{{\"{}\":0}}", "a".repeat(33)).as_bytes()).is_err());
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let functions = [function(
        "A",
        &[
            ("x", ArgumentKind::Integer, true),
            ("s", ArgumentKind::String, true),
            ("b", ArgumentKind::Boolean, true),
        ],
    )];
    let render_call = |number: &str, string: &str, boolean: &str| {
        format!(
            "<tool_call>A<arg_key>x</arg_key><arg_value>{number}</arg_value><arg_key>s</arg_key><arg_value>{string}</arg_value><arg_key>b</arg_key><arg_value>{boolean}</arg_value></tool_call>"
        )
    };
    let good = render_call("-2147483648", "", "true");
    let ids = tokenizer.encode(&format!("{good}<|observation|>")).unwrap();
    let parsed = tokenizer.parse_simulated_call(&ids, &functions).unwrap();
    assert_eq!(parsed.arguments["x"], json!(i32::MIN));
    assert_eq!(parsed.arguments["s"].as_str(), Some(""));
    assert_eq!(parsed.arguments["b"].as_bool(), Some(true));
    for (n, s, b) in [
        ("-0", "a", "true"),
        ("01", "a", "true"),
        ("1e0", "a", "true"),
        ("1.0", "a", "true"),
        ("2147483648", "a", "true"),
        (" 1", "a", "true"),
        ("1 ", "a", "true"),
        ("1", "é", "true"),
        ("1", "<x>", "true"),
        ("1", "\\", "true"),
        ("1", "\"", "true"),
        ("1", "a", " true"),
        ("1", "a", "True"),
        ("1", "a", "0"),
    ] {
        let text = format!("{}<|observation|>", render_call(n, s, b));
        assert!(
            tokenizer
                .parse_simulated_call(&tokenizer.encode(&text).unwrap(), &functions)
                .is_err(),
            "{text}"
        );
    }
    for text in [
        good.clone(),
        format!("{good}<|endoftext|>"),
        format!("{good}<|user|>"),
        format!(" {good}<|observation|>"),
        format!("{good} <|observation|>"),
        format!("{good}{good}<|observation|>"),
        format!("{good}<|observation|>extra"),
    ] {
        assert!(
            tokenizer
                .parse_simulated_call(&tokenizer.encode(&text).unwrap(), &functions)
                .is_err(),
            "{text}"
        );
    }
    for stop in [END_OF_TEXT, USER, OBSERVATION] {
        let mut output = tokenizer.encode(r#"{"x":1}"#).unwrap();
        output.push(stop);
        assert_eq!(
            tokenizer.parse_guard_object_output(&output).is_ok(),
            stop != OBSERVATION
        );
        output.push(32);
        assert!(tokenizer.parse_guard_object_output(&output).is_err());
    }
    assert!(
        tokenizer
            .parse_guard_object_output(&tokenizer.encode("{}").unwrap())
            .is_err()
    );
}

#[test]
fn rejects_invalid_function_schemas_and_counts() {
    let Some(tokenizer) = tokenizer() else {
        return;
    };
    let ids = [CALL_OPEN, 32, CALL_CLOSE, OBSERVATION];
    let invalid_schemas = [
        vec![function("A", &[]), function("A", &[])],
        vec![function("", &[])],
        vec![function("bad-name", &[])],
        vec![function("A", &[("x", ArgumentKind::String, false)])],
        vec![function("A", &[("x", ArgumentKind::Object, true)])],
        vec![function("A", &[("bad-key", ArgumentKind::String, true)])],
        vec![function("A", &[("x", ArgumentKind::Number, true)])],
        (0..MAX_TOOLS + 1)
            .map(|i| function(&format!("F{i}"), &[]))
            .collect(),
    ];
    for schemas in invalid_schemas {
        assert!(tokenizer.parse_simulated_call(&ids, &schemas).is_err());
    }
    let args = (0..MAX_ARGUMENTS + 1)
        .map(|i| {
            (
                format!("x{i}"),
                ArgumentSpec {
                    kind: ArgumentKind::String,
                    required: false,
                },
            )
        })
        .collect();
    assert!(
        tokenizer
            .parse_output(
                &ids,
                Thinking::Closed,
                &[FunctionSpec {
                    name: "A".into(),
                    arguments: args
                }]
            )
            .is_err()
    );
    let mut calls = [CALL_OPEN, 32, CALL_CLOSE].repeat(MAX_CALLS + 1);
    calls.push(OBSERVATION);
    assert!(
        tokenizer
            .parse_output(&calls, Thinking::Closed, &[function("A", &[])])
            .is_err()
    );
}

#[test]
#[ignore = "requires a fixture generated by reference/oracle.py"]
fn compare_transformers_oracle() {
    let tokenizer = tokenizer().expect("the pinned tokenizer files are required for parity");
    let path = std::env::var_os("NACRE_TEXT_ORACLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| root().join(".local/tokenizer-oracle.json"));
    let fixture =
        parse_json(&fs::read(path).expect("generate the fixture with reference/oracle.py"))
            .unwrap();
    assert_eq!(
        fixture["tokenizer_id"].as_str(),
        Some("f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd")
    );
    let cases = golden();
    let rows = fixture["cases"].as_array().unwrap();
    assert_eq!(rows.len(), cases.len());
    for (row, case) in rows.iter().zip(cases) {
        assert_eq!(row["name"], case["name"]);
        let rendered = render(tokenizer, &case);
        assert_eq!(
            rendered,
            row["rendered"].as_str().unwrap(),
            "{}",
            row["name"].as_str().unwrap()
        );
        let expected = row["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| u32::try_from(id.as_u64().unwrap()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            tokenizer.encode(&rendered).unwrap(),
            expected,
            "{}",
            row["name"].as_str().unwrap()
        );
    }
}
