use super::*;
use crate::local::miner::{check_threads, default_threads, workers};

const PAYOUT: Hash = [7; 32];
const OTHER: Hash = [9; 32];
const GRANT: Hash = [3; 32];
const DATA: Hash = [4; 32];

fn text(hash: Hash) -> String {
    blake3::Hash::from_bytes(hash).to_hex().to_string()
}

fn setup(threads: Option<u32>, start: bool) -> Setup {
    Setup {
        payout: PAYOUT,
        grant: Some(GRANT),
        isolated: true,
        threads,
        start,
        data: Some(DATA),
    }
}

#[test]
fn the_mining_file_reads_back_what_the_page_writes() {
    for written in [setup(Some(2), true), setup(None, false)] {
        let bytes = written.encode().unwrap();
        assert_eq!(Setup::parse(&bytes), Some(written));
    }
    // A file written by hand for `mining run` has no threads and no start.
    let by_hand = format!(r#"{{"version":1,"payout":"{}"}}"#, text(PAYOUT));
    assert_eq!(
        Setup::parse(by_hand.as_bytes()),
        Some(Setup {
            payout: PAYOUT,
            grant: None,
            isolated: false,
            threads: None,
            start: false,
            data: None,
        })
    );
    // Zero threads, another version, a wrong type or another field permit
    // no mining.
    let payout = text(PAYOUT);
    for refused in [
        format!(r#"{{"version":1,"payout":"{payout}","threads":0}}"#),
        format!(r#"{{"version":2,"payout":"{payout}"}}"#),
        format!(r#"{{"version":1,"payout":"{payout}","threads":"2"}}"#),
        format!(r#"{{"version":1,"payout":"{payout}","start":1}}"#),
        format!(r#"{{"version":1,"payout":"{payout}","cores":2}}"#),
        format!(r#"{{"version":1,"payout":"{payout}","data":"00"}}"#),
        r#"{"version":1,"payout":"00"}"#.to_owned(),
    ] {
        assert_eq!(Setup::parse(refused.as_bytes()), None, "{refused}");
    }
}

#[test]
fn a_start_keeps_the_grant_of_its_own_payout_only() {
    let next = |previous, payout, threads, data| {
        let setup = next_setup(previous, payout, threads, data);
        let bytes = file_bytes(&setup).unwrap();
        assert_eq!(Setup::parse(&bytes), Some(setup));
        setup
    };
    let previous = setup(Some(1), false);
    assert_eq!(next(Some(previous), PAYOUT, 3, DATA), setup(Some(3), true));
    assert_eq!(
        next(Some(previous), OTHER, 1, [6; 32]),
        Setup {
            payout: OTHER,
            grant: None,
            isolated: true,
            threads: Some(1),
            start: true,
            data: Some([6; 32]),
        }
    );
    let first = next(None, OTHER, 1, DATA);
    assert_eq!(
        (first.grant, first.isolated, first.start, first.data),
        (None, false, true, Some(DATA))
    );
}

#[test]
fn threads_stay_within_the_cores_this_process_may_use() {
    let cores = u64::try_from(workers().get()).unwrap();
    assert_eq!(check_threads(0), Err(Code::LimitExceeded));
    assert_eq!(check_threads(cores + 1), Err(Code::LimitExceeded));
    assert_eq!(
        check_threads(u64::from(u32::MAX) + 1),
        Err(Code::LimitExceeded)
    );
    assert_eq!(check_threads(1), Ok(1));
    assert_eq!(check_threads(cores).map(u64::from), Ok(cores));
    // The page offers half the cores first, at least one.
    let half = u64::try_from(default_threads().get()).unwrap();
    assert_eq!(half, (cores / 2).max(1));
    // A file asking for more than the cap gets the cap.
    let many = Setup {
        threads: Some(u32::MAX),
        ..setup(None, true)
    };
    assert_eq!(many.workers(), workers());
    assert_eq!(setup(None, true).workers(), workers());
    assert_eq!(setup(Some(1), true).workers().get(), 1);
}

#[test]
fn the_page_terminal_shows_the_phrase_once_and_sets_no_passphrase() {
    let mut terminal = PageTerminal::new("correct horse");
    assert_eq!(
        terminal.secret(Prompt::KeystorePassword).unwrap(),
        "correct horse"
    );
    assert_eq!(terminal.repeat_password().unwrap(), "correct horse");
    assert_eq!(terminal.secret(Prompt::RecoveryPassphrase).unwrap(), "");
    // The phrase is taken once. A second one is refused.
    terminal.show_recovery_phrase("one two three").unwrap();
    assert!(terminal.show_recovery_phrase("four five six").is_err());
    assert_eq!(terminal.phrase, b"one two three");
    // Nothing waits for typed input.
    assert!(terminal.recovery_phrase().is_err());
}

#[test]
fn only_the_page_actions_take_the_page_confirmation() {
    for operation in [NEW_ACCOUNT, MINING_START, MINING_STOP] {
        assert!(is_route(operation) && confirms(operation), "{operation}");
    }
    assert!(is_route(MINING_SETUP) && !confirms(MINING_SETUP));
    for operation in ["work/mining-status", "wallet/watch-add", "node/stop"] {
        assert!(!is_route(operation) && !confirms(operation), "{operation}");
    }
}

#[test]
fn a_password_is_required_and_bounded() {
    let input = |password: Value| Value::Object([("password".to_owned(), password)].into());
    assert_eq!(password(&input(Value::String("x".into()))), Ok("x"));
    for refused in [
        Value::String(String::new()),
        Value::String("x".repeat(MAX_PASSWORD + 1)),
        Value::Integer(1),
    ] {
        assert_eq!(password(&input(refused)), Err(Code::InvalidArgument));
    }
    assert_eq!(
        password(&Value::Object(Default::default())),
        Err(Code::InvalidArgument)
    );
}

/// A new wallet's password must be typeable in the terminal, which cancels
/// on a control byte or DEL. Every other byte is kept.
#[test]
fn a_new_wallet_password_is_one_the_terminal_can_type() {
    for refused in [
        "tab\there",
        "line\nbreak",
        "\r",
        "\u{1b}",
        "\u{1f}",
        "del\u{7f}",
        "\0",
    ] {
        assert!(!terminal_typed(refused), "{refused:?}");
    }
    for kept in [
        "correct horse",
        "pässwörd ✓",
        "~!@#$%^&*()_+{}|:\"<>?",
        "\u{80}\u{a0}",
    ] {
        assert!(terminal_typed(kept), "{kept:?}");
        let input = Value::Object([("password".to_owned(), Value::String(kept.into()))].into());
        assert_eq!(password(&input), Ok(kept));
    }
}

/// The first account binds to the checked head's fork, as later accounts
/// do, and only on the installed network.
#[test]
fn the_first_account_binds_to_the_head_fork() {
    let at = At {
        network: 9,
        fork: 3,
        height: 12,
        block_id: [1; 32],
    };
    let net = first_net(9, &at).unwrap();
    assert_eq!(net, Net::new(9, 3).unwrap());
    assert_ne!(net, Net::new(9, 0).unwrap());
    assert_eq!(first_net(8, &at), Err(Code::Unverified));
}

/// A start that keeps an old file's choice to mine without peers is refused
/// on a public network before anything is written, as the miner refuses it.
#[test]
fn a_public_network_start_keeps_no_isolation() {
    let isolated = next_setup(Some(setup(None, false)), OTHER, 1, DATA);
    assert!(isolated.isolated);
    for public in 0..4 {
        assert_eq!(checked_file(&isolated, public), Err(Code::PermissionDenied));
    }
    let bytes = checked_file(&isolated, 4).unwrap();
    assert_eq!(Setup::parse(&bytes), Some(isolated));
    let peers = Setup {
        isolated: false,
        ..isolated
    };
    assert!(checked_file(&peers, 0).is_ok());
}

/// The setup read names one state: a running miner, a saved start that
/// has not begun, a miner that stopped by itself, a start the page can
/// make, or a node whose only miner is its own foreground `mining run`.
#[test]
fn the_setup_state_says_what_the_page_can_do() {
    use MinerState::{MiningRun, Running, Startable, Starting, Stopped};
    for (control, running, starts, failed, state, label) in [
        (true, true, true, false, Running, "running"),
        (true, true, false, true, Running, "running"),
        (true, false, true, false, Starting, "starting"),
        (true, false, true, true, Stopped, "stopped"),
        (true, false, false, true, Stopped, "stopped"),
        (true, false, false, false, Startable, "startable"),
        (false, false, false, false, MiningRun, "mining-run"),
        (false, false, true, false, MiningRun, "mining-run"),
    ] {
        let seen = MinerState::of(control, running, starts, failed);
        assert_eq!(seen, state, "{control} {running} {starts} {failed}");
        assert_eq!(seen.label(), label);
    }
}

/// Every start keeps the file's isolation, so the setup read checks it
/// against the active network before it offers a start: an isolated file
/// refuses every start on a public network, also for another payout.
#[test]
fn an_isolated_file_refuses_starts_on_a_public_network() {
    let isolated = setup(None, false);
    assert!(isolated.isolated);
    for public in 0..4 {
        assert_eq!(
            inherited_isolation(Some(isolated), || Ok(public)),
            Err(Code::PermissionDenied)
        );
    }
    assert_eq!(inherited_isolation(Some(isolated), || Ok(4)), Ok(()));
    // Without isolation, or without a file, the network is not read.
    let peers = Setup {
        isolated: false,
        ..isolated
    };
    let unread = || -> Result<u32> { panic!("the network was read") };
    assert_eq!(inherited_isolation(Some(peers), unread), Ok(()));
    assert_eq!(inherited_isolation(None, unread), Ok(()));
    // A head that cannot be read refuses the start as a start would.
    assert_eq!(
        inherited_isolation(Some(isolated), || Err(Code::Unavailable)),
        Err(Code::Unavailable)
    );
}
