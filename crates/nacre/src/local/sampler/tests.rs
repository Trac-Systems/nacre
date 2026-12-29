use serde_json::json;

use super::*;
use crate::local::fixture_daemon::fixture::TempTree;

fn genesis() -> At {
    At {
        network: 1,
        fork: 0,
        height: 0,
        block_id: [1; 32],
    }
}

fn response(request: &Value, boundary: At) -> Value {
    let Value::Object(mut fields) = request.clone() else {
        unreachable!()
    };
    fields.extend([
        ("boundary".into(), at_value(boundary)),
        ("mode".into(), text("all")),
        ("checked".into(), Value::Bool(true)),
        ("custody".into(), Value::Bool(true)),
        ("available".into(), Value::Bool(true)),
    ]);
    Value::Object(fields)
}

#[test]
fn three_archives() {
    let tree = TempTree::new();
    let data = Root::test_approved(&tree.0);
    // An owner-only directory: 0700 on Unix, a private child on Windows.
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700)
        .create(tree.0.join(DIR))
        .unwrap();
    #[cfg(windows)]
    data.private_child(DIR, true).unwrap();
    let dir = data.open_dir(DIR).unwrap();
    let genesis = genesis();
    let hash = |id| hex([id; 32]).as_str().unwrap().to_owned();
    let write = |id, operators: [&str; 3]| {
        let sources = operators.map(|operator| {
            json!({"operator":operator, "minimum":"all", "directory":tree.0.join(operator)})
        });
        private::replace(
            &dir,
            PROFILE,
            json!({
                "version":1,"genesis":hash(1),"split":null,"sources":sources,
                "at":{"network":1,"fork":0,"height":"8","block_id":hash(id)},
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
    };

    write(2, ["a", "a", "c"]);
    let mut sampler = Sampler::open(&data, genesis);
    let first = sampler.begin(&data, genesis).unwrap();
    assert!(first.duplicate(0));
    assert!(first.duplicate(1));
    assert!(!first.duplicate(2));
    assert_eq!(
        sampler.sources().unwrap()[2].get("identity"),
        Some(&text("c"))
    );
    assert!(sampler.warning().contains("share an operator"));

    write(3, ["a", "b", "c"]);
    let second = sampler.begin(&data, genesis).unwrap();
    assert!(!second.duplicate(0));
    assert_ne!(first.candidate.at, second.candidate.at);
    let candidate = &second.candidate;
    let request = candidate.request([8; 32]);
    let valid = response(&request, genesis);
    assert_eq!(candidate.check(&request, &valid, Mode::All), Ok(()));
    for (field, changed, expected) in [
        ("challenge", hex([9; 32]), Code::StaleReference),
        ("genesis", hex([9; 32]), Code::WrongBranch),
        ("split", hex([9; 32]), Code::WrongBranch),
        ("at", at_value(first.candidate.at), Code::WrongBranch),
        ("boundary", at_value(candidate.at), Code::Unverified),
        ("mode", text("sample"), Code::Unverified),
        ("checked", Value::Bool(false), Code::MissingData),
        ("custody", Value::Bool(false), Code::MissingData),
        ("available", Value::Bool(false), Code::MissingData),
    ] {
        let Value::Object(mut fields) = valid.clone() else {
            unreachable!()
        };
        fields.insert(field.into(), changed);
        assert_eq!(
            candidate.check(&request, &Value::Object(fields), Mode::All),
            Err(expected),
            "{field}"
        );
    }

    let reports = std::array::from_fn(|_| Report {
        response: Some(response(&first.candidate.request([8; 32]), genesis)),
        error: Some(Code::MissingData),
    });
    sampler.finish(&data, genesis, first, reports);
    let sources = sampler.sources().unwrap();
    assert!(
        sources
            .iter()
            .all(|value| value.get("response") == Some(&Value::Null))
    );
    assert_eq!(sampler.candidate(genesis), second.candidate.at);
    assert!(sampler.warning().contains("pending"));
}
