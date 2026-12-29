fn wait(blocks: u64) -> Wait {
    Wait::new(blocks).unwrap()
}

fn stable(eligible: &Eligible, tip: u64, blocks: u64) -> Result<u64, Unavailable> {
    stable_height(eligible, tip, wait(blocks))
}

use super::*;

#[test]
fn stable_height_follows_the_wait_from_genesis() {
    let waiting = Unavailable {
        reason: Reason::Waiting,
        earliest: Some(2016),
        missing: None,
    };
    assert_eq!(stable(&Eligible::through(2015), 2015, 2016), Err(waiting));
    assert_eq!(stable(&Eligible::through(2016), 2016, 2016), Ok(0));
    assert_eq!(stable(&Eligible::through(4032), 4032, 2016), Ok(2016));
    assert_eq!(stable(&Eligible::through(4032), 4032, 4032), Ok(0));
    assert_eq!(stable(&Eligible::through(4033), 4033, 4032), Ok(1));
    assert_eq!(
        stable(&Eligible::through(4031), 4031, 4032),
        Err(Unavailable {
            reason: Reason::Waiting,
            earliest: Some(4032),
            missing: None,
        })
    );
    assert_eq!(stable(&Eligible::through(6000), 6000, 2016), Ok(3984));
}

#[test]
fn wait_accepts_only_whole_blocks_in_range() {
    assert_eq!(Wait::default(), wait(2016));
    for text in ["2016", "3000", "4032"] {
        assert_eq!(
            Wait::parse(text).unwrap().blocks(),
            text.parse::<u64>().unwrap()
        );
    }
    for text in [
        "2015", "4033", "0", "", "-2016", "+2016", "2016.0", "2016.5", "02016", " 2016", "2e3",
    ] {
        assert_eq!(Wait::parse(text), Err(Code::InvalidArgument), "{text}");
    }
    assert!(Wait::new(2015).is_err());
    assert!(Wait::new(4033).is_err());
}

#[test]
fn eligible_index_truncates_appends_and_finds_predecessors() {
    let mut eligible = Eligible::through(10);
    eligible.truncate(4);
    assert_eq!(eligible.ranges(), [0..=3]);
    eligible.append(7);
    eligible.append(8);
    assert_eq!(eligible.ranges(), [0..=3, 7..=8]);
    assert_eq!(eligible.predecessor(6), Some(3));
    assert_eq!(eligible.predecessor(100), Some(8));
    assert!(!eligible.contains(5));
    assert!(eligible.contains(7));
    // A duplicate append or a truncation above every member does nothing.
    eligible.append(8);
    eligible.truncate(9);
    assert_eq!(eligible.ranges(), [0..=3, 7..=8]);
    eligible.truncate(0);
    assert_eq!(eligible.predecessor(100), None);
}

/// The checked three-edit landing at 200 with its first win at 2216.
fn win(cuts: &[(u64, u64)], outstanding: &[(u64, Option<u64>)]) -> Findings {
    Findings::new(
        cuts.iter()
            .map(|&(at, target)| Cut { at, target })
            .collect(),
        outstanding.to_vec(),
    )
}

#[test]
fn findings_cut_suffixes_and_hold_outstanding_heights() {
    // Live unsafe: remove 200..2215, exclude 2216, fallback 199.
    let unsafe_ = win(&[(2216, 200)], &[(2216, None)]);
    assert_eq!(unsafe_.eligible(2216).ranges(), [0..=199]);
    for blocks in [2016, 4032] {
        assert_eq!(stable(&unsafe_.eligible(9000), 9000, blocks), Ok(199));
    }

    // Same proof with a clean live baseline: 2216 itself is eligible and
    // first serves at 4232.
    let clean = win(&[(2216, 200)], &[]);
    assert_eq!(clean.eligible(2216).ranges(), [0..=199, 2216..=2216]);
    assert_eq!(stable(&clean.eligible(4231), 4231, 2016), Ok(199));
    assert_eq!(stable(&clean.eligible(4232), 4232, 2016), Ok(2216));

    // A persistent episode clearing at 2230.
    let cleared = win(&[(2216, 200)], &[(2216, Some(2230))]);
    assert_eq!(cleared.eligible(2230).ranges(), [0..=199, 2230..=2230]);
    assert_eq!(stable(&cleared.eligible(4245), 4245, 2016), Ok(199));
    assert_eq!(stable(&cleared.eligible(4246), 4246, 2016), Ok(2230));
    assert_eq!(stable(&cleared.eligible(6261), 6261, 4032), Ok(199));
    assert_eq!(stable(&cleared.eligible(6262), 6262, 4032), Ok(2230));

    // Two later clean findings at 2240 (edit at 210) and 2250 (edit at 150).
    let crossing = win(
        &[(2216, 200), (2240, 210), (2250, 150)],
        &[(2216, Some(2230))],
    );
    assert_eq!(crossing.eligible(2239).ranges(), [0..=199, 2230..=2239]);
    assert_eq!(crossing.eligible(2240).ranges(), [0..=199, 2240..=2240]);
    assert_eq!(crossing.eligible(2249).ranges(), [0..=199, 2240..=2249]);
    assert_eq!(crossing.eligible(2250).ranges(), [0..=149, 2250..=2250]);

    // No eligible height at or below the bound.
    let none = win(&[(2100, 0)], &[(2100, None)]);
    assert_eq!(
        stable(&none.eligible(4200), 4200, 2016),
        Err(Unavailable {
            reason: Reason::NoCandidate,
            earliest: None,
            missing: None,
        })
    );
}

#[test]
fn latest_opt_in_is_explicit() {
    let parse = |text: &str| Source::parse(Some(&serde_value(text)));
    assert_eq!(Source::parse(None), Ok(Source::Stable));
    assert_eq!(parse(r#"{"stable":true}"#), Ok(Source::Stable));
    assert_eq!(parse(r#"{"latest":true}"#), Ok(Source::Latest));
    assert_eq!(parse(r#"{"height":"7"}"#), Ok(Source::Height(7)));
    let at = At {
        network: 3,
        fork: 0,
        height: 5,
        block_id: [9; 32],
    };
    assert_eq!(
        Source::parse(Some(&Source::At(at).value())),
        Ok(Source::At(at))
    );
    for text in [
        r#"{"head":true}"#,
        r#"{"stable":false}"#,
        r#"{"latest":false}"#,
        r#"{"stable":true,"latest":true}"#,
        r#"{"latest":true,"height":"1"}"#,
        r#"{}"#,
        r#"null"#,
        r#"true"#,
        r#"{"recent":true}"#,
        r#"{"latest":"true"}"#,
        r#"{"height":7}"#,
    ] {
        assert_eq!(parse(text), Err(Code::InvalidArgument), "{text}");
    }
    for source in [Source::Stable, Source::Latest, Source::Height(3)] {
        assert_eq!(Source::parse(Some(&source.value())), Ok(source));
    }
}

#[test]
fn selection_reports_release_age_wait_and_fingerprint() {
    let release = Release::new(
        3,
        0,
        [4; 32],
        nacre_store::Point {
            height: 3984,
            model: [5; 32],
        },
    )
    .unwrap();
    let selection = Selection {
        checked: At {
            network: 3,
            fork: 0,
            height: 6000,
            block_id: [6; 32],
        },
        release,
        wait: Wait::DEFAULT,
        status: Status::Stable,
        warning: "",
    };
    assert_eq!(selection.age(), 2016);
    assert_eq!(selection.fingerprint(), [5; 32]);
    let value = selection.value();
    assert_eq!(value.get("wait").and_then(Value::as_str), Some("2016"));
    assert_eq!(value.get("age").and_then(Value::as_str), Some("2016"));
    assert_eq!(value.get("status").and_then(Value::as_str), Some("stable"));
    assert_eq!(
        value.get("fingerprint").and_then(Value::as_str),
        Some(blake3::Hash::from_bytes([5; 32]).to_hex().as_str())
    );
    assert_eq!(
        value.get("release").and_then(Value::as_str),
        Some(URL_SAFE_NO_PAD.encode(release.encode()).as_str())
    );
    assert_eq!(value.get("checked"), Some(&at_value(selection.checked)));
    assert_eq!(value.get("warning").and_then(Value::as_str), Some(""));
    let encoded = super::super::codec::encode_document(&value, "Selection").unwrap();
    assert_eq!(
        super::super::codec::decode_document(&encoded, "Selection").unwrap(),
        value
    );
}

fn serde_value(text: &str) -> Value {
    fn convert(json: serde_json::Value) -> Value {
        match json {
            serde_json::Value::Null => Value::Null,
            serde_json::Value::Bool(value) => Value::Bool(value),
            serde_json::Value::Number(number) => Value::Integer(number.as_i64().unwrap()),
            serde_json::Value::String(text) => Value::String(text),
            serde_json::Value::Array(items) => {
                Value::Array(items.into_iter().map(convert).collect())
            }
            serde_json::Value::Object(fields) => Value::Object(
                fields
                    .into_iter()
                    .map(|(key, value)| (key, convert(value)))
                    .collect(),
            ),
        }
    }
    convert(serde_json::from_str(text).unwrap())
}
