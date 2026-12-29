use nacre_order::node::At;
use nacre_rules::ProposalState;

use super::*;
use crate::local::fixture_daemon::fixture::TempTree;

fn governance(tree: &TempTree) -> Governance {
    Governance::open(&Root::approve_data(tree.0.to_str().unwrap()).unwrap()).unwrap()
}

fn row(bit: u8, id: Hash, yes: u128, total: u128) -> ProposalState {
    ProposalState {
        id,
        bit,
        status: ProposalStatus::Started,
        window_start: 6049,
        yes,
        total,
        streak: 0,
        lock: None,
        activation: None,
        refunded: false,
    }
}

fn point(height: u64) -> Point {
    Point {
        network: 7,
        fork: 0,
        height,
        block_id: [height as u8; 32],
    }
}

/// Upgrade preferences are bound to proposal IDs and never count as votes.
/// The consensus thresholds govern when the window closes.
#[test]
fn signal_window() {
    let (first, second, reused) = ([1; 32], [2; 32], [3; 32]);
    let chosen = BTreeMap::from([(0, first), (1, second)]);

    // A preference names the ID that held each bit at the chosen point.
    let ids = chosen_ids(0b11, &chosen, &chosen).unwrap();
    assert_eq!(ids, vec![(0, hex(first)), (1, hex(second))]);
    // A bit without a votable proposal there is not a preference.
    assert!(matches!(
        chosen_ids(0b100, &chosen, &chosen),
        Err(Code::InvalidArgument)
    ));
    // Bit 1 was reused by a different ID on the head: refused as stale.
    let current = BTreeMap::from([(0, first), (1, reused)]);
    assert!(matches!(
        chosen_ids(0b10, &chosen, &current),
        Err(Code::StaleReference)
    ));
    assert_eq!(chosen_ids(0b01, &chosen, &current).unwrap().len(), 1);

    // The stored preference survives reopening and keeps only bits whose
    // recorded ID still holds them. Zero clears the row.
    let tree = TempTree::new();
    let store = governance(&tree);
    let account = [9; 32];
    let preference = Preference {
        principal: "operator".into(),
        account: hex(account),
        signals: 0b11,
        at: point(6050),
        ids,
    };
    store.record(preference.clone()).unwrap();
    let reopened = governance(&tree);
    assert_eq!(
        reopened.preference("operator", account).unwrap(),
        Some(preference.clone())
    );
    assert_eq!(reopened.preference("other", account).unwrap(), None);
    assert_eq!(effective_mask(&preference, &chosen), 0b11);
    assert_eq!(effective_mask(&preference, &current), 0b01);
    assert_eq!(effective_mask(&preference, &BTreeMap::new()), 0);
    reopened
        .record(Preference {
            signals: 0,
            ids: Vec::new(),
            ..preference.clone()
        })
        .unwrap();
    assert_eq!(
        governance(&tree).preference("operator", account).unwrap(),
        None
    );

    // Preference only limits what a reveal may sign: bits outside the
    // checked anchor and live map stay unsigned, and no gain is added.
    let at = At {
        network: 7,
        fork: 0,
        height: 6050,
        block_id: [4; 32],
    };
    let signed = crate::training::reveal::Signals::preferred(at, 0b01, 0b11);
    assert_eq!((signed.at, signed.mask), (at, 0b01));
    assert_eq!(
        crate::training::reveal::Signals::preferred(at, 0b11, 0).mask,
        0
    );
    let before = row(0, first, 0, 0);
    assert_eq!((before.yes, before.total), (0, 0));

    // Window close: refund at 10%, lock at 90%, nothing at zero total.
    for (yes, refund, lock) in [
        (9_999, false, false),
        (10_000, true, false),
        (89_999, true, false),
        (90_000, true, true),
        (100_000, true, true),
    ] {
        let state = row(0, first, yes, 100_000);
        assert_eq!(
            (state.refund_qualifies(), state.lock_qualifies()),
            (refund, lock),
            "{yes}/100000"
        );
    }
    let empty = row(0, first, 0, 0);
    assert!(!empty.refund_qualifies() && !empty.lock_qualifies());
    // Small totals keep the exact integer thresholds.
    assert!(row(0, first, 1, 10).refund_qualifies());
    assert!(!row(0, first, 8, 9).lock_qualifies());
    assert!(row(0, first, 9, 10).lock_qualifies());
}

/// Upgrade activation with spec 10 §5's tiny Net, activation 10081 and proposal 01×32.
#[test]
fn activation_10081() {
    let network = u32::from_le_bytes(*b"NT1\0");
    let proposal = [1; 32];
    let status = |unsupported: bool, missing_rules: bool, rejecting_split: bool| UpgradeStatus {
        proposal,
        activation: 10081,
        supported: !unsupported,
        unsupported_parameters: if unsupported {
            vec![(7, "BaseMax".to_owned())]
        } else {
            Vec::new()
        },
        missing_rules,
        rejecting_split,
    };

    // Lock warns at once about missing support, and the node stays writable.
    let locked = status(true, false, false);
    let warning = alert(Some(&locked)).unwrap();
    assert!(
        warning.contains("locked in for activation at 10081"),
        "{warning}"
    );
    assert!(warning.contains("7:BaseMax"), "{warning}");
    assert!(writable(Some(&locked)).is_ok());
    let supported = alert(Some(&status(false, false, false))).unwrap();
    assert!(supported.contains("Activation at 10081"), "{supported}");
    assert!(alert(None).is_none());

    // At the activation parent with support still missing: stop read-only.
    let stopped = status(true, true, false);
    let warning = alert(Some(&stopped)).unwrap();
    assert!(
        warning.starts_with("Stopped before activation 10081"),
        "{warning}"
    );
    assert!(warning.contains("read-only"), "{warning}");
    assert!(warning.contains(&hex(proposal)), "{warning}");
    assert!(matches!(writable(Some(&stopped)), Err(Code::Unsupported)));
    assert!(
        alert(Some(&status(true, false, true)))
            .unwrap()
            .contains("rejected locally")
    );

    // The split digest and new wire Net from spec 10 §5.
    let used = BTreeSet::from([0]);
    let digest = split_digest(network, 0, 10081, proposal, &used).unwrap();
    assert_eq!(
        hex(digest),
        "b6a6182fc1fb0c429fdffff49778f898564ffcfb0f6bb3a84c9ef3b091030a6c"
    );
    let fork = wire_fork(digest);
    let mut wire = network.to_le_bytes().to_vec();
    wire.extend(fork.to_le_bytes());
    assert_eq!(
        wire.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "4e543100b6a6182f"
    );
    // A used fork moves to the next counter.
    let next = split_digest(network, 0, 10081, proposal, &BTreeSet::from([0, fork])).unwrap();
    assert_ne!(wire_fork(next), fork);

    // Only the full lowercase digest confirms the rejection.
    assert!(check_typed_digest(&hex(digest), digest).is_ok());
    assert!(check_typed_digest(&format!("{}\n", hex(digest)), digest).is_ok());
    for typed in [
        hex(digest)[..8].to_owned(),
        hex(digest)[..63].to_owned(),
        hex(digest).to_uppercase(),
        fork.to_string(),
        hex(next),
        String::new(),
    ] {
        assert!(
            matches!(check_typed_digest(&typed, digest), Err(Code::Cancelled)),
            "{typed}"
        );
    }

    // Recording the decision discards queued old-domain submissions.
    let tree = TempTree::new();
    let store = governance(&tree);
    store.queue([5; 32], b"old-domain signed tx").unwrap();
    store.queue([6; 32], b"another").unwrap();
    assert_eq!(store.queued().unwrap().len(), 2);
    let split = Rejection {
        activation: 10081,
        parent: [2; 32],
        proposal,
        artifact: None,
        digest,
    };
    assert_eq!(
        store
            .record_rejection(std::slice::from_ref(&split))
            .unwrap(),
        2
    );
    assert!(store.queued().unwrap().is_empty());
    assert_eq!(governance(&tree).decisions().unwrap(), vec![split.clone()]);
    // Repeating the same decision can finish interrupted queue cleanup.
    assert_eq!(
        store
            .record_rejection(std::slice::from_ref(&split))
            .unwrap(),
        0
    );
    let conflicting = Rejection {
        digest: next,
        ..split.clone()
    };
    assert!(matches!(
        store.record_rejection(&[conflicting]),
        Err(Code::StaleReference)
    ));

    // A new archive adopts the decision. An archive that already selected
    // a different history never resumes its old-domain jobs.
    assert_eq!(
        startup_splits(Vec::new(), vec![split.clone()], false).unwrap(),
        vec![split.clone()]
    );
    assert_eq!(
        startup_splits(vec![split.clone()], vec![split.clone()], true).unwrap(),
        vec![split.clone()]
    );
    assert!(
        startup_splits(Vec::new(), Vec::new(), true)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        startup_splits(Vec::new(), vec![split.clone()], true),
        Err(Failure::StatusRead {
            code: Code::WrongBranch,
            ..
        })
    ));

    // Tab totals signed in the old domain need fresh signatures.
    let old = Net::new(network, 0).unwrap();
    let new = Net::new(network, fork).unwrap();
    assert!(check_total_domain(new, new).is_ok());
    assert!(matches!(
        check_total_domain(new, old),
        Err(Code::StaleReference)
    ));
}

/// The archive already selected a split and
/// this data root has no decisions file. Rejecting the next upgrade pins the
/// complete selection, so a fresh replay, which derives every digest from
/// fork zero, accepts it. A saved file that disagrees is refused, and the
/// same selection again is an identical retry.
#[test]
fn rejection_pins_the_archive_prefix() {
    let network = u32::from_le_bytes(*b"NT1\0");
    let first = Rejection {
        activation: 10081,
        parent: [2; 32],
        proposal: [1; 32],
        artifact: None,
        digest: split_digest(network, 0, 10081, [1; 32], &BTreeSet::from([0])).unwrap(),
    };
    let fork = wire_fork(first.digest);
    // The node's prepare step: the second split's digest continues from the
    // first split's fork and skips every used one.
    let second = Rejection {
        activation: 30241,
        parent: [3; 32],
        proposal: [4; 32],
        artifact: None,
        digest: split_digest(network, fork, 30241, [4; 32], &BTreeSet::from([0, fork])).unwrap(),
    };
    let selection = vec![first.clone(), second.clone()];
    // A fresh replay checks the selection from genesis, fork zero.
    let replay = |splits: Vec<Rejection>| {
        let order = nacre_order::OrderParameters::private_tiny();
        let genesis = nacre_rules::Genesis {
            network: nacre_codec::Network::from_id(network).unwrap(),
            time_ms: 1,
            zero_model: [0; 32],
            initial_state: [0; 32],
            rules: [0; 32],
            parameters: order.hash(),
            reward_table: [0; 32],
            pool: [0; 32],
            guards: [0; 32],
            tokenizer: [0; 32],
        };
        nacre_order::BlockHistory::new(&genesis, &order)
            .unwrap()
            .with_rejections(splits)
            .map(drop)
    };
    // The second split alone is not a selection a replay can check.
    assert!(replay(vec![second.clone()]).is_err());
    assert!(replay(selection.clone()).is_ok());

    let tree = TempTree::new();
    let store = governance(&tree);
    store.queue([5; 32], b"old-domain signed tx").unwrap();
    assert_eq!(store.record_rejection(&selection).unwrap(), 1);
    let decided = governance(&tree).decisions().unwrap();
    assert_eq!(decided, selection, "the archive's earlier split is missing");
    assert!(replay(decided.clone()).is_ok());
    // A fresh archive adopts the whole selection.
    assert_eq!(
        startup_splits(Vec::new(), decided, false).unwrap(),
        selection
    );
    // An identical retry only finishes the cleanup.
    assert_eq!(store.record_rejection(&selection).unwrap(), 0);
    assert_eq!(governance(&tree).decisions().unwrap(), selection);
    // A saved file the archive's prefix disagrees with is refused.
    let other = Rejection {
        proposal: [6; 32],
        ..first.clone()
    };
    assert!(matches!(
        store.record_rejection(&[other, second.clone()]),
        Err(Code::StaleReference)
    ));
    // An earlier decisions file that matches the prefix is extended.
    let tree = TempTree::new();
    let store = governance(&tree);
    store
        .record_rejection(std::slice::from_ref(&first))
        .unwrap();
    store.record_rejection(&selection).unwrap();
    assert_eq!(governance(&tree).decisions().unwrap(), selection);
}
