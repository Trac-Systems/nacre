//! The shared commands: the opened runner is bound to the reporter's own
//! key and account, its chain root is never the operator node's, and the
//! scan pacing is closed and checked.

mod common;

use common::*;
use nacre_reporter::{
    Error,
    runner::{self, Runner},
    settings::{SETTINGS_FILE, Scan, Settings},
    store,
};

#[test]
fn the_runner_holds_only_the_reporters_own_key() {
    let setup = Setup::new("runner-key");
    let runner = Runner::with_signer(
        &setup.state,
        setup.settings.clone(),
        EXECUTABLE,
        signer(1_000),
    )
    .unwrap();
    assert_eq!(runner.settings(), &setup.settings);
    assert!(!runner.stopped());
    // The debug form names the public account only.
    let shown = format!("{runner:?}");
    assert!(shown.contains(&nacre_reporter::hex(&signer(1_000).account())));

    // A key for another account is refused before anything opens.
    let other =
        nacre_reporter::signer::MasterSigner::from_seeds(&[0x5b; 64], binding(1_000)).unwrap();
    assert!(matches!(
        Runner::with_signer(&setup.state, setup.settings.clone(), EXECUTABLE, other),
        Err(Error::Unauthorized(
            "installed key controls another account"
        ))
    ));

    // The stop command sets the shared service stop control.
    runner::stop(&setup.state).unwrap();
    assert!(runner.stopped());
    assert!(runner::status(&setup.state).unwrap().is_empty());
}

#[test]
fn the_chain_root_is_never_the_operator_nodes() {
    let setup = Setup::new("runner-root");
    store::ensure_private_dir(&setup.settings.data_root).unwrap();
    runner::check_separate_root(&setup.settings).unwrap();

    // A grant read from `<root>/training/policy.json` names the operator
    // node's data root: the reporter may not use it, a root inside it or
    // a root holding it.
    let operator = setup.shared.join("node");
    let training = operator.join("training");
    store::ensure_private_dir(&operator).unwrap();
    store::ensure_private_dir(&training).unwrap();
    store::replace_durable(&training, "policy.json", b"{}").unwrap();
    let policy = training.join("policy.json");
    for root in [
        operator.clone(),
        operator.join("chain"),
        setup.shared.clone(),
    ] {
        store::ensure_private_dir(&root).unwrap();
        let settings = Settings {
            data_root: root.clone(),
            policy: policy.clone(),
            ..setup.settings.clone()
        };
        assert!(
            matches!(
                runner::check_separate_root(&settings),
                Err(Error::Unauthorized(_))
            ),
            "{root:?}"
        );
    }
    let separate = Settings {
        policy,
        ..setup.settings.clone()
    };
    runner::check_separate_root(&separate).unwrap();

    // A missing root is not guessed at.
    let missing = Settings {
        data_root: setup.state.join("absent"),
        ..setup.settings.clone()
    };
    assert!(matches!(
        runner::check_separate_root(&missing),
        Err(Error::Storage(_))
    ));
}

#[test]
fn scan_pacing_is_closed_and_defaults_when_absent() {
    let setup = Setup::new("runner-scan");
    assert_eq!(setup.settings.scan, Scan::default());
    let mut value = serde_json::to_value(&setup.settings).unwrap();
    value.as_object_mut().unwrap().remove("scan");
    let parsed = Settings::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
    assert_eq!(parsed.scan, Scan::default());

    for scan in [
        serde_json::json!({"from": 0, "rounds": 0, "steps": 4}),
        serde_json::json!({"from": 0, "rounds": 1, "steps": 0}),
        serde_json::json!({"from": 0, "rounds": 1, "steps": 4, "extra": 1}),
    ] {
        value["scan"] = scan.clone();
        assert!(
            Settings::parse(&serde_json::to_vec(&value).unwrap()).is_err(),
            "{scan}"
        );
    }
    value["scan"] = serde_json::json!({"from": 7, "rounds": 2, "steps": 1});
    store::replace_durable(
        &setup.state,
        SETTINGS_FILE,
        &serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    assert_eq!(
        Settings::load(&setup.state).unwrap().scan,
        Scan {
            from: 7,
            rounds: 2,
            steps: 1
        }
    );
}
