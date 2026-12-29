use nacre_ledger::Principal;

use super::*;
use crate::local::daemon::tests::payment::funded_with_price;

const OPS: [&str; 5] = [
    "wallet/stream-open",
    "wallet/stream-withdraw",
    "wallet/schedule-open",
    "wallet/schedule-claim",
    "wallet/actions",
];

fn open(tag: u8, to: Hash, amount: u128, heights: [u64; 3]) -> Vec<u8> {
    let mut action = vec![tag];
    Principal {
        asset: NACRE,
        amount,
        to,
    }
    .encode(&mut action);
    for height in heights {
        height.encode(&mut action);
    }
    action
}

fn by_id(tag: u8, id: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    id.encode(&mut action);
    action
}

fn receipt(bindings: &Bindings, payout: Hash) -> nacre_ledger::Receipt {
    let receipts = bindings.node(|node, data| land_queued(node, data, payout));
    assert_eq!(receipts.len(), 1);
    let receipt = receipts.into_iter().next().unwrap();
    assert_eq!(receipt.outcome, Outcome::Success);
    receipt
}

fn request(bindings: &Bindings, agent: &Agent, action: &[u8]) -> serde_json::Value {
    let at = bindings.node(|node, _| head(node));
    json!({
        "submit": submit_input(at, agent, &budget(agent.account, agent.key_id, 10_000)),
        "action": wire_action(action),
    })
}

#[tokio::test]
async fn accrual() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(Some(64));
    let mut creator = Party::from_funded(sender);
    let mut payee = Party::from_funded(sponsor);
    let payout = payee.account;
    let mut create = vec![32];
    AssetKind::Fungible {
        decimals: 0,
        cap: None,
    }
    .encode(&mut create);
    Some(creator.account).encode(&mut create);
    [83u8; 32].encode(&mut create);
    let create = tx(
        net,
        creator.participant(),
        Signer::Master,
        None,
        &[create],
        10_000,
    );
    let asset = nacre_state::object_id(
        &nacre_codec::h(nacre_codec::HashContext::Tx, &create),
        0,
        0,
        10,
    );
    let mut grants = Vec::new();
    for (index, account) in [creator.account, payee.account].into_iter().enumerate() {
        for (role, principal) in ["operator", "assistant"].into_iter().enumerate() {
            let grant = [(index * 2 + role + 1) as u8; 32];
            grants.push(json!({
                "principal":principal, "network":net.network_id(), "fork":net.fork_id(),
                "account":account, "key_id":0, "grant":grant,
                "requests":100, "fees":10_000_000, "spend":10_000_000, "expiry":10_000,
                "assets":[{"asset":asset,"limit":1000}]
            }));
        }
    }
    write_session_file(
        &launcher,
        "policy.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
        true,
    );
    provision_key(&launcher, creator.account, 0, 81);
    provision_key(&launcher, payee.account, 0, 82);
    let mut bindings = Bindings::open(launcher, node, lock, net, &OPS);
    bindings.node(|node, _| {
        fund(node, creator.account, 5_000_000);
        fund(node, payee.account, 5_000_000);
        master_fixture(node, &mut creator, net, payout, &create);
        let mut mint = vec![33];
        asset.encode(&mut mint);
        creator.account.encode(&mut mint);
        1_000u128.encode(&mut mint);
        mint.push(0); // Fungible mint has no item metadata.
        let core = tx(
            net,
            creator.participant(),
            Signer::Master,
            None,
            &[mint],
            10_000,
        );
        master_fixture(node, &mut creator, net, payout, &core);
    });
    let grant = |seed, tags| SessionGrant {
        key: Box::new(key(seed).public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![
            AssetLimit {
                asset: NACRE,
                limit: 6_000_000,
            },
            AssetLimit {
                asset,
                limit: 1_000,
            },
        ])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![payout]).unwrap()),
        actions: tags,
        lane: 1,
        calls: SortedSet::new(Vec::new()).unwrap(),
    };
    let mut payer = install(
        &bindings,
        net,
        &mut creator,
        payout,
        grant(81, (1 << 16) | (1 << 19)),
        key(81),
    );
    let mut beneficiary = install(
        &bindings,
        net,
        &mut payee,
        payout,
        grant(82, 1 | (1 << 17) | (1 << 20)),
        key(82),
    );

    let h = bindings.node(|node, _| head(node).height);
    let stream_open = open(16, payout, 80, [h, h + 8, h + 3]);
    let input = request(&bindings, &payer, &stream_open);
    let mut short = input.clone();
    short["submit"]["budget"]["spend_cap"] = json!("80");
    assert_eq!(code(&bindings.call(OPS[0], short).await), "limit-exceeded");
    let opened = bindings.call(OPS[0], input).await;
    assert_eq!(opened["ok"], true, "{opened}");
    let opened = receipt(&bindings, payout);
    payer.nonce += 1;
    let stream_id = nacre_state::object_id(&opened.tx_id, 0, 0, 6);
    let withdraw = by_id(17, stream_id);

    // One block before the cliff, even though vesting started at h.
    let early = request(&bindings, &beneficiary, &withdraw);
    assert_eq!(
        code(&bindings.call(OPS[1], early).await),
        "invalid-argument"
    );

    let schedule_open = open(19, payout, 70, [h + 4, 3, 2]);
    let opened = bindings
        .call(OPS[2], request(&bindings, &payer, &schedule_open))
        .await;
    assert_eq!(opened["ok"], true, "{opened}");
    let opened = receipt(&bindings, payout);
    payer.nonce += 1;
    let schedule_id = nacre_state::object_id(&opened.tx_id, 0, 0, 18);
    let claim = by_id(20, schedule_id);

    let cliff = request(&bindings, &beneficiary, &withdraw);
    let withdrawn = bindings.call(OPS[1], cliff.clone()).await;
    assert_eq!(withdrawn["ok"], true, "{withdrawn}");
    assert_eq!(bindings.call(OPS[1], cliff).await, withdrawn);
    assert_eq!(
        bindings.node(|node, data| {
            let pin = node.0.read(Select::Head).unwrap();
            crate::local::human_tx::pending(data, &pin)
                .unwrap()
                .payments
                .len()
        }),
        1
    );
    receipt(&bindings, payout);
    beneficiary.nonce += 1;
    bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let Some(LedgerLeaf::Stream(stream)) = pin
            .ledger()
            .ledger()
            .get(&LedgerKey::Stream(stream_id))
            .unwrap()
        else {
            panic!("stream survives a partial withdrawal");
        };
        assert_eq!(stream.body.paid, 30);
    });

    let first = bindings
        .call(OPS[3], request(&bindings, &beneficiary, &claim))
        .await;
    assert_eq!(first["ok"], true, "{first}");
    receipt(&bindings, payout);
    beneficiary.nonce += 1;
    bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let Some(LedgerLeaf::Schedule(schedule)) = pin
            .ledger()
            .ledger()
            .get(&LedgerKey::Schedule(schedule_id))
            .unwrap()
        else {
            panic!("schedule survives the first installment");
        };
        assert_eq!(schedule.body.paid, 70);
    });

    let repeated = bindings
        .call(OPS[3], request(&bindings, &beneficiary, &claim))
        .await;
    assert_eq!(code(&repeated), "invalid-argument", "{repeated}");

    assert_cancel(&bindings, &mut creator, &payee, (18, stream_id), (20, 30));

    advance_to(&bindings, h + 6, payout);
    let before = bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        pin.transaction_opening()
            .unwrap()
            .0
            .spendable(payout)
            .unwrap()
    });
    let last = bindings
        .call(OPS[3], request(&bindings, &beneficiary, &claim))
        .await;
    assert_eq!(last["ok"], true, "{last}");
    let last = receipt(&bindings, payout);
    beneficiary.nonce += 1;
    bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let ledger = pin.ledger().ledger();
        assert!(
            ledger
                .get(&LedgerKey::Schedule(schedule_id))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            ledger.spendable(payout).unwrap(),
            before + 70 - last.fee_burned
        );
    });
    let paid = bindings
        .call(OPS[3], request(&bindings, &beneficiary, &claim))
        .await;
    assert_eq!(code(&paid), "not-found", "{paid}");

    let send = wire_action(&transfer(payout, NACRE, 1));
    let mut batch = request(&bindings, &beneficiary, &claim);
    batch.as_object_mut().unwrap().remove("action");
    batch["actions"] = json!([send, wire_action(&claim)]);
    let missing = bindings.call("wallet/actions", batch).await;
    assert_eq!(code(&missing), "not-found", "{missing}");

    // A schedule can also be cancelled after an earlier partial claim.
    let later = open(19, payout, 70, [h + 8, 1, 4]);
    let opened = bindings
        .call(OPS[2], request(&bindings, &payer, &later))
        .await;
    assert_eq!(opened["ok"], true, "{opened}");
    let opened = receipt(&bindings, payout);
    payer.nonce += 1;
    let schedule = nacre_state::object_id(&opened.tx_id, 0, 0, 18);
    let claimed = bindings
        .call(
            OPS[3],
            request(&bindings, &beneficiary, &by_id(20, schedule)),
        )
        .await;
    assert_eq!(claimed["ok"], true, "{claimed}");
    receipt(&bindings, payout);
    beneficiary.nonce += 1;
    assert_cancel(&bindings, &mut creator, &payee, (21, schedule), (70, 70));

    // The first payment in a fungible asset creates the beneficiary's
    // balance leaf. Its NACRE storage charge is part of the local spend cap.
    let next = bindings.node(|node, _| head(node).height + 1);
    let mut funded = open(19, payout, 70, [next, 1, 1]);
    funded[1..33].copy_from_slice(&asset);
    let opened = bindings
        .call(OPS[2], request(&bindings, &payer, &funded))
        .await;
    assert_eq!(opened["ok"], true, "{opened}");
    let schedule = nacre_state::object_id(&receipt(&bindings, payout).tx_id, 0, 0, 18);
    let claim = request(&bindings, &beneficiary, &by_id(20, schedule));
    let mut storage_denied = claim.clone();
    storage_denied["submit"]["budget"]["spend_cap"] = json!("0");
    let refused = bindings.call(OPS[3], storage_denied).await;
    assert_eq!(code(&refused), "limit-exceeded", "{refused}");
    let claimed = bindings.call(OPS[3], claim).await;
    assert_eq!(claimed["ok"], true, "{claimed}");
    receipt(&bindings, payout);
    bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let balance = pin
            .ledger()
            .ledger()
            .get(&LedgerKey::AssetBalance {
                account: payout,
                asset,
            })
            .unwrap();
        assert!(matches!(balance, Some(LedgerLeaf::AssetBalance(balance)) if balance.body == 70));
    });
}

fn master_fixture(node: &mut Node, party: &mut Party, net: Net, payout: Hash, core: &[u8]) {
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, core).unwrap();
    let bytes =
        crate::local::human_tx::op39::tests::signed(core, party.secret.sign(&message).unwrap());
    let block = node
        .0
        .fixture_payment(head(node).block_id, payout, &[bytes])
        .unwrap();
    node.0.stage(block).unwrap();
    node.0.follow([]).unwrap();
    assert_eq!(
        node.0.read(Select::Head).unwrap().receipts()[0].outcome,
        Outcome::Success
    );
    party.landed();
}

fn assert_cancel(
    bindings: &Bindings,
    creator: &mut Party,
    payee: &Party,
    (tag, id): (u8, Hash),
    (due, remainder): (u128, u128),
) {
    bindings.node(|node, data| {
        let at = head(node);
        let net = Net::new(at.network, at.fork).unwrap();
        let payout = payee.account;
        let cancel = by_id(tag, id);
        let core = tx(
            net,
            creator.participant(),
            Signer::Master,
            None,
            std::slice::from_ref(&cancel),
            at.height + 1,
        );
        let refused = tx(
            net,
            payee.participant(),
            Signer::Master,
            None,
            &[cancel],
            at.height + 1,
        );
        let key = if tag == 18 {
            LedgerKey::Stream(id)
        } else {
            LedgerKey::Schedule(id)
        };
        let (shown, signed, payee_balance, creator_balance, deposit) = {
            let pin = node.0.read(Select::Head).unwrap();
            let (opening, _) = pin.transaction_opening().unwrap();
            let deposit = match opening.get(&key).unwrap().unwrap() {
                LedgerLeaf::Stream(stream) => stream.deposit,
                LedgerLeaf::Schedule(schedule) => schedule.deposit,
                _ => panic!("recurring obligation available for cancellation"),
            };
            assert!(matches!(
                sign(&pin, &refused, &payee.secret),
                Err(Code::PermissionDenied)
            ));
            let (shown, signed) = sign(&pin, &core, &creator.secret).unwrap();
            (
                shown,
                signed,
                opening.spendable(payout).unwrap(),
                opening.spendable(creator.account).unwrap(),
                deposit,
            )
        };
        assert!(shown.contains(&format!(
            "Accrued unpaid {due} to beneficiary {}",
            hex(payout)
        )));
        assert!(shown.contains(&format!(
            "Unearned remainder {remainder} to creator {}",
            hex(creator.account)
        )));
        let cancelled = submit(node, data, &signed, payout);
        creator.landed();
        assert_eq!(cancelled.outcome, Outcome::Success);
        let pin = node.0.read(Select::Head).unwrap();
        let ledger = pin.ledger().ledger();
        assert_eq!(ledger.spendable(payout).unwrap(), payee_balance + due);
        assert_eq!(
            ledger.spendable(creator.account).unwrap(),
            creator_balance + remainder + deposit - cancelled.fee_burned
        );
        assert!(ledger.get(&key).unwrap().is_none());
    });
}
