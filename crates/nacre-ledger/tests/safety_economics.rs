use nacre_codec::{BoundedBytes, Encode, Hash, merkle_root};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_ledger::{
    AcceptedAward, Account, AuthRule, AuthorityContent, BlockContext, BlockKind, ClearingInput,
    ClosedHeight, CoverageTest, HeightClose, HeightJournal, Ledger, LedgerKey, LedgerLeaf,
    Obligation, Proof, SCORE_PREFIX_BYTES, SafetyTarget, ScoreTemplate, SettledLedger,
    SettlementParameters, SettlementState, Signer, TrainingAttempt, WalletKind,
    score_signing_message, verify_pledged_commitment,
};
use nacre_rewards::{
    Collection, MONEY_BOUNDS, MonetaryState, SafetyTerms, bp, check_money, check_self_report_bound,
};
use nacre_rules::{
    MONEY_RANGES, ParameterTable, PledgedCore, SafetyMoney,
    grants::ScoreRows,
    pledged_reveal_wire,
    trials::{RevealCore, TrainingContext},
};

const TERMS: SafetyTerms = SafetyTerms::FOUNDING;
const ZERO: Hash = [0; 32];
const AUTHOR: Hash = *include_bytes!("fixtures/authority/a-account.bin");
const LANDING: u64 = 200;

#[test]
fn fixed_split_collection_and_money_bounds() {
    TERMS.validate(24).unwrap();
    assert_eq!(
        TERMS.money(),
        [100, 2500, 1000000, 2000000, 4000000, 1000000]
    );
    assert_eq!(nacre_rewards::COIN, 100_000_000);
    assert_eq!(
        nacre_rewards::reward(1, MonetaryState::default())
            .unwrap()
            .0,
        385_802
    );
    assert_eq!(
        nacre_rewards::reward(12_960, MonetaryState::default())
            .unwrap()
            .0,
        5_000_000_000
    );
    for (gross, gains, tips, cut, fund, producer, shares) in [
        (
            385_802,
            &[9600, 8000][..],
            11,
            48_225,
            3858,
            25_048_236,
            &[182_029, 151_690][..],
        ),
        (
            385_802,
            &[9600][..],
            0,
            48_225,
            3858,
            25_048_225,
            &[333_719][..],
        ),
        (
            5_000_000_000,
            &[1][..],
            0,
            625_000_000,
            50_000_000,
            650_000_000,
            &[4_325_000_000][..],
        ),
        (0, &[][..], 11, 0, 0, 25_000_011, &[][..]),
    ] {
        let split = TERMS
            .split(gross, tips, gains, gains.iter().sum(), 12)
            .unwrap();
        assert_eq!(
            (
                split.cut,
                split.fund,
                split.producer,
                split.shares.as_slice()
            ),
            (cut, fund, producer, shares)
        );
        assert_eq!(
            split.mint + tips,
            split.producer + split.fund + split.authors
        );
    }
    assert_eq!(
        nacre_rewards::split_reward(5, &[1, 1, 1], 3).unwrap(),
        [2, 2, 1]
    );

    for (unpaid, pledge, seized, direct, burn, topup) in [
        (333_719, 4_000_000, 4_333_719, 1_083_429, 3_250_290, 0),
        (250_290, 0, 250_290, 62_572, 187_718, 937_428),
        (0, 0, 0, 0, 0, 1_000_000),
        (2_333_719, 4_000_000, 6_333_719, 1_583_429, 4_750_290, 0),
    ] {
        assert_eq!(
            TERMS.collection(unpaid, pledge).unwrap(),
            Collection {
                seized,
                direct,
                burn,
                topup
            }
        );
    }
    assert_eq!(
        MONEY_BOUNDS.map(|value| (value.low, value.high)),
        [
            (100, 100),
            (2500, 2500),
            (1_000_000, 1_000_000),
            (2_000_000, 2_000_000),
            (4_000_000, 4_000_000),
            (1_000_000, 1_000_000),
        ]
    );
    for (bound, range) in MONEY_BOUNDS.into_iter().zip(MONEY_RANGES) {
        assert_eq!(
            (bound.name, bound.low, bound.high),
            (range.name, range.low, range.high)
        );
    }
    // The joint constraint alone holds or fails on these amounts; only the
    // bound values pass the money checks.
    for (finder_bps, minimum, payment, joint) in [
        (2500, 1_000_000, 2_000_000, true),
        (2500, 1_999_999, 2_000_000, true),
        (2500, 2_000_000, 2_000_000, false),
        (5000, 100_000, 1_999_999, true),
        (5000, 100_000, 2_000_000, false),
    ] {
        let valid = (finder_bps, minimum, payment) == (2500, 1_000_000, 2_000_000);
        let money = SafetyMoney {
            finder_bps,
            finder_minimum: minimum,
            repair_payment: payment,
            ..SafetyMoney::default()
        };
        let terms = SafetyTerms {
            finder_bps,
            finder_minimum: minimum,
            repair_payment: payment,
            ..TERMS
        };
        assert_eq!(
            minimum.max(bp(4_000_000, finder_bps).unwrap()) + payment < 4_000_000,
            joint
        );
        assert_eq!(check_self_report_bound(terms.money()).is_ok(), joint);
        assert_eq!(money.check().is_ok(), valid);
        assert_eq!(check_money(terms.money()).is_ok(), valid);
        assert_eq!(terms.validate(24).is_ok(), valid);
    }
}

fn master(
    key: &HybridSecretKey,
    net: Net,
    purpose: SigningPurpose,
    core: &[u8],
) -> AuthorityContent {
    let message = SigningMessage::from_core_version(net, purpose, 8, core).unwrap();
    AuthorityContent {
        signer: Signer::Master,
        initial: None,
        proof: Proof::new(vec![key.sign(&message).unwrap()]).unwrap(),
    }
}

fn close(
    journal: HeightJournal<'_>,
    params: &SettlementParameters,
    block: BlockContext,
    accepted: &[AcceptedAward],
    improvements: u64,
) -> ClosedHeight {
    let input = HeightClose {
        accepted,
        gain: accepted.iter().map(|award| award.gain).sum(),
        model: ZERO,
        minimum: 1,
        upgrade: ZERO,
        producer: AUTHOR,
    };
    let roots = journal.transaction_roots();
    let rows = if accepted.is_empty() {
        1544
    } else {
        assert!(journal.score_rows(1544).is_err());
        // Spec 16 uses 1008 rows per comparison under founding Pool policy 3.
        nacre_codec::exam::TEXT_ROWS as u64
    };
    let header = ScoreTemplate {
        version: journal.block_version(),
        network: block.net.network_id(),
        fork: block.net.fork_id(),
        genesis: block.genesis,
        height: journal.height(),
        parent: block.parent,
        time_ms: 1,
        work: 1,
        producer: AUTHOR,
        rules: ZERO,
        parameters: params.hash(),
        pool: block.pool,
        guards: ZERO,
        model: ZERO,
        state: journal.preview_state(input).unwrap().hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: rows * accepted.len() as u64,
        item_root: merkle_root(&[] as &[Hash]),
        gain: input.gain,
        last_target: 1,
        improvements,
        package_bytes: 1,
        part_root: ZERO,
        body_id: ZERO,
        bond: 0,
    };
    journal
        .close_with_rows(input, &header, None, 0, rows)
        .unwrap()
}

fn landing(
    params: &SettlementParameters,
    prior_improvements: u64,
    clearing: bool,
) -> (ClosedHeight, BlockContext, Hash) {
    let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let net = Net::new(1, 0).unwrap();
    let height = LANDING.max(prior_improvements + 1);
    let attempt = TrainingAttempt {
        net,
        anchor: ZERO,
        start: height - 17,
        trial: 0,
    };
    let context = TrainingContext {
        net: (1, 0),
        anchor: ZERO,
        start: attempt.start,
        trial: 0,
    };
    let policy = params.authority_policy();
    let mut ledger = Ledger::new();
    ledger.bind_safety(Some(TERMS)).unwrap();
    let mut account = Account::with_balance(10_000_000);
    account.auth = Some(AuthRule::Single(Box::new(key.public_key().unwrap())));
    ledger
        .insert(
            LedgerKey::Account(AUTHOR),
            LedgerLeaf::Account(Box::new(account)),
        )
        .unwrap();
    let core = PledgedCore {
        context,
        rules: ZERO,
        pool: ZERO,
        author: AUTHOR,
        payer: AUTHOR,
        hidden: ZERO,
        bounty: None,
        expected: None,
        declaration: &[],
        fee: 0,
        deposit: 4_000_000,
        repair_only: false,
        stamp: 0,
    }
    .wire();
    let verified = verify_pledged_commitment(
        &ledger,
        attempt,
        &core,
        &master(&key, net, SigningPurpose::CommitSign, &core),
        None,
        &master(&key, net, SigningPurpose::SafetyPledge, &core),
        policy,
    )
    .unwrap();
    let commit = verified.id();
    let pledge = ledger
        .enroll_pledge(commit, AUTHOR, height, 4_000_000)
        .unwrap();
    assert_eq!(
        (pledge.wallet_events[0].kind, pledge.wallet_events[0].amount),
        (WalletKind::Pledge, 4_000_000)
    );
    let episode = height - 1;
    if clearing {
        ledger
            .fixture_append_test(CoverageTest {
                test: [3; 32],
                proof: BoundedBytes::new(vec![1]).unwrap(),
                filing: [4; 32],
                filed: episode,
                unsafe_on_arrival: true,
            })
            .unwrap();
    }
    let state = SettlementState {
        ledger: ledger.root(),
        minimum: 1,
        supply: ledger.outstanding().unwrap(),
        epoch_supply: 0,
        tail: false,
        base_rate: 1,
        upgrade: ZERO,
    };
    let parent = SettledLedger::from_state(height - 1, prior_improvements, state, ledger).unwrap();
    let block = BlockContext {
        net,
        genesis: ZERO,
        parent: ZERO,
        pool: ZERO,
        kind: BlockKind::Improvement {
            attempt,
            start_root: verified.start_root(),
        },
    };
    let mut journal = parent.begin_height(params, block).unwrap();
    let open = pledged_reveal_wire(RevealCore {
        context,
        commit,
        author: AUTHOR,
        draw: ZERO,
        salt: ZERO,
        payload: ZERO,
        length: 1,
        signals: 0,
    });
    journal
        .verify_enrolled_opening(
            &verified,
            &open,
            &master(&key, net, SigningPurpose::RevealSign, &open),
        )
        .unwrap();
    if clearing {
        journal
            .set_clearing(ClearingInput {
                commit,
                episode,
                before: [1; 32],
                after: ZERO,
                count: 1,
                quality: 0,
            })
            .unwrap();
    }
    let award = AcceptedAward {
        commit,
        author: AUTHOR,
        gain: 9600,
        bounty: None,
    };
    (
        close(journal, params, block, &[award], prior_improvements + 1),
        block,
        commit,
    )
}

fn parameters() -> SettlementParameters {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap()
}

#[test]
fn wallet_obligations_at_each_due_boundary() {
    let (closed, _, commit) = landing(&parameters(), 0, false);
    assert_eq!(
        (closed.subsidy, closed.fund, closed.awards.producer),
        (385_802, 3858, 25_048_225)
    );
    let mut ledger = closed.settled.ledger().clone();
    assert_eq!(
        ledger.immature_credits(AUTHOR).unwrap().get(&300),
        Some(&25_048_225)
    );
    assert!(ledger.roles(AUTHOR).unwrap().blocks_close());
    assert_eq!(ledger.safety_obligations(AUTHOR).unwrap().len(), 2);

    let mut branch = ledger.clone();
    let target = SafetyTarget {
        network: 1,
        fork: 0,
        genesis: ZERO,
        height: LANDING,
        block: [7; 32],
        position: 0,
        commit,
        rules: ZERO,
        draw: ZERO,
        before: [1; 32],
        after: [2; 32],
    };
    let reservation = [8; 32];
    let held = branch
        .reserve(reservation, AUTHOR, target, ZERO, 201)
        .unwrap();
    assert_eq!(held.wallet_events[0].kind, WalletKind::Principal);
    assert_eq!(held.wallet_events[0].amount, 1_000_000);
    assert_eq!(branch.roles(AUTHOR).unwrap().reservations, 1);
    assert_eq!(branch.safety_obligations(AUTHOR).unwrap().len(), 3);
    assert_eq!(branch.spendable(AUTHOR).unwrap(), 5_000_000);
    assert_eq!(branch.outstanding().unwrap(), ledger.outstanding().unwrap());
    assert_eq!(ledger.roles(AUTHOR).unwrap().reservations, 0);
    assert_eq!(ledger.spendable(AUTHOR).unwrap(), 6_000_000);
    ledger.due(300).unwrap();
    let dates = [2217, 6600, 10983, 15366, 19749, 24132, 28515];
    let amounts = [83_429, 41_715, 41_715, 41_715, 41_715, 41_715, 41_715];
    for (i, (height, amount)) in dates.into_iter().zip(amounts).enumerate() {
        let before = ledger.clone();
        let balance = ledger.spendable(AUTHOR).unwrap();
        assert!(ledger.due(height - 1).unwrap().changes.is_empty());
        let delta = ledger.due(height).unwrap();
        let pledge = if i == 0 { 4_000_000 } else { 0 };
        assert_eq!(delta.burned, 0);
        assert_eq!(ledger.spendable(AUTHOR).unwrap() - balance, amount + pledge);
        assert_eq!(ledger.outstanding().unwrap(), before.outstanding().unwrap());
        assert!(
            delta
                .wallet_events
                .iter()
                .any(|e| e.kind == WalletKind::Installment && e.amount == amount)
        );
        let unpaid: u128 = amounts[i + 1..].iter().sum();
        assert_eq!(
            ledger
                .author_lot(commit, 0)
                .unwrap()
                .map_or(0, |lot| lot.unpaid),
            unpaid
        );
        assert_eq!(ledger.roles(AUTHOR).unwrap().blocks_close(), unpaid > 0);
        if i == 0 {
            assert_eq!(before.pledge(commit).unwrap().unwrap().principal, 4_000_000);
            assert!(ledger.pledge(commit).unwrap().is_none());
        }
    }
    let one = TERMS.parts(1, LANDING).unwrap();
    assert_eq!(one.map(|part| part.due), dates);
    assert_eq!(one.map(|part| part.amount), [0, 0, 0, 0, 0, 0, 1]);
}

/// The founding table selects block version 8 for the settlement header,
/// the 574-byte score prefix and the score-attest signing domain, although
/// its training rules are the active (version 7) row arithmetic.
#[test]
fn founding_header_and_score_attestation_use_version_8() {
    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let params = parameters();
    let policy = params.authority_policy();
    assert_eq!(table.value(6, "Version"), Some(8));
    assert_eq!(policy.training_wire_version(), 8);
    assert_eq!(params.block_version(), 8);

    // Height 1 with an empty Body 8: zero items, the empty item root,
    // zero bond and the journal's own preview state.
    let net = Net::new(1, 0).unwrap();
    let mut ledger = Ledger::new();
    ledger.bind_safety(Some(TERMS)).unwrap();
    let state = SettlementState {
        ledger: ledger.root(),
        minimum: 1,
        supply: 0,
        epoch_supply: 0,
        tail: false,
        base_rate: 1,
        upgrade: ZERO,
    };
    let parent = SettledLedger::from_state(0, 0, state, ledger).unwrap();
    let block = BlockContext {
        net,
        genesis: ZERO,
        parent: ZERO,
        pool: ZERO,
        kind: BlockKind::Ordinary(TrainingAttempt {
            net,
            anchor: ZERO,
            start: 1,
            trial: 0,
        }),
    };
    let journal = parent.begin_height(&params, block).unwrap();
    assert_eq!(journal.block_version(), 8);
    let input = HeightClose {
        accepted: &[],
        gain: 0,
        model: ZERO,
        minimum: 1,
        upgrade: ZERO,
        producer: AUTHOR,
    };
    let roots = journal.transaction_roots();
    let header = ScoreTemplate {
        version: 8,
        network: net.network_id(),
        fork: net.fork_id(),
        genesis: ZERO,
        height: 1,
        parent: ZERO,
        time_ms: 1,
        work: 1,
        producer: AUTHOR,
        rules: ZERO,
        parameters: params.hash(),
        pool: ZERO,
        guards: ZERO,
        model: ZERO,
        state: journal.preview_state(input).unwrap().hash(),
        tx_count: roots.count,
        tx_root: roots.transactions,
        witness_root: roots.witnesses,
        receipt_root: roots.receipts,
        item_count: 0,
        item_root: merkle_root(&[] as &[Hash]),
        gain: 0,
        last_target: 1,
        improvements: 0,
        package_bytes: 9,
        part_root: ZERO,
        body_id: ZERO,
        bond: 0,
    };
    let old = ScoreTemplate {
        version: 7,
        ..header.clone()
    };
    assert!(
        journal
            .clone()
            .close_with_rows(input, &old, None, 0, 1544)
            .is_err()
    );
    journal
        .close_with_rows(input, &header, None, 0, 1544)
        .unwrap();

    // A backed version 8 template with 1552 items and a 1,000,000 bond signs
    // its 574-byte prefix and raw grant ID under score-attest version 8.
    let grant: Hash = [12; 32];
    let backed = ScoreTemplate {
        height: LANDING,
        item_count: 1552,
        item_root: [7; 32],
        bond: 1_000_000,
        ..header
    };
    let prefix = backed.encode_to_vec();
    assert_eq!(prefix.len(), SCORE_PREFIX_BYTES);
    let core = [prefix.as_slice(), grant.as_slice()].concat();
    assert_eq!(core.len(), 606);
    let expected =
        SigningMessage::from_core_version(net, SigningPurpose::ScoreAttest, 8, &core).unwrap();
    let migration = ScoreRows {
        migration: true,
        ..ScoreRows::regular(1552, 0)
    };
    for rows in [migration, ScoreRows::regular(1552, 1)] {
        assert_eq!(
            score_signing_message(net, &prefix, &grant, policy, rows).unwrap(),
            expected
        );
        let old = ScoreTemplate {
            version: 7,
            ..backed.clone()
        }
        .encode_to_vec();
        assert!(score_signing_message(net, &old, &grant, policy, rows).is_err());
    }
}

#[test]
fn repair_funds_from_old_money_and_keeps_original_pledge_clock() {
    let params = parameters();
    let (closed, mut block, commit) = landing(&params, 12_959, true);
    let height = closed.settled.height();
    let at_landing = closed.settled.ledger();
    let clearing = at_landing.clearing(commit).unwrap().unwrap();
    assert_eq!((clearing.episode, clearing.count), (height - 1, 1));
    assert_eq!(at_landing.behavior().unwrap().open_since, None);
    assert_eq!(at_landing.safety_fund().unwrap(), 50_000_000);
    assert_eq!(at_landing.order(0).unwrap().unwrap().amount, 2_000_000);
    assert!(at_landing.author_lot(commit, 1).unwrap().is_none());

    block.kind = BlockKind::Ordinary(TrainingAttempt {
        net: block.net,
        anchor: ZERO,
        start: height + 1,
        trial: 0,
    });
    let journal = closed.settled.begin_height(&params, block).unwrap();
    let funded = close(journal, &params, block, &[], 12_960);
    let ledger = funded.settled.ledger();
    assert_eq!(ledger.safety_fund().unwrap(), 48_000_000);
    assert!(ledger.order(0).unwrap().is_none());
    let queue = ledger.order_queue().unwrap().unwrap();
    assert_eq!((queue.head, queue.tail), (1, 1));
    let wallet = ledger.safety_obligations(AUTHOR).unwrap();
    assert!(
        wallet
            .iter()
            .any(|o| matches!(o, Obligation::Pledge { returns, .. } if *returns == height + 2017))
    );
    assert!(wallet.iter().any(|o| matches!(o, Obligation::Lot { kind: 1, lot, parts, paid: 0, .. }
        if lot.landing == height && lot.origin == height + 1 && parts[0].amount == 500_000 && parts[0].due == height + 2018)));
    assert!(at_landing.order(0).unwrap().is_some());
    assert_eq!(at_landing.roles(AUTHOR).unwrap().orders, 1);
    assert_eq!(ledger.roles(AUTHOR).unwrap().orders, 0);

    let mut paid = ledger.clone();
    for due in [height + 100, height + 101, height + 2017] {
        paid.due(due).unwrap();
    }
    let repair = paid.due(height + 2018).unwrap();
    assert!(repair.wallet_events.iter().any(|event| {
        event.kind == WalletKind::RepairInstallment
            && event.id == Some(commit)
            && event.account == AUTHOR
            && event.amount == 500_000
            && event.unlock == Some(height + 2018)
    }));
}
