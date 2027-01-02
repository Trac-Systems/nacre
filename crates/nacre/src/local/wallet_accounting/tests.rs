use super::*;

#[test]
fn credits_once() {
    let account = [1; 32];
    let h = 2;
    let unlock = h + 100;
    let at = |height| At {
        network: 4,
        fork: 0,
        height,
        block_id: [u8::try_from(height).unwrap(); 32],
    };
    let event = |kind, id, amount, unlock| WalletEvent {
        kind,
        id,
        account,
        asset: NACRE,
        amount,
        unlock,
    };
    let awards = [
        event(WalletKind::Author, Some([4; 32]), 15, Some(unlock)),
        event(WalletKind::BlockPay, None, 100, Some(unlock)),
        event(WalletKind::ProducerCut, None, 7, Some(unlock)),
        event(WalletKind::Tips, None, 3, Some(unlock)),
        event(WalletKind::GrantReturn, Some([5; 32]), 20, None),
    ];
    let returns = [
        event(WalletKind::ExamReturn, Some([6; 32]), 8, Some(unlock)),
        event(WalletKind::ExamReturn, Some([7; 32]), 9, Some(unlock)),
        event(WalletKind::Reporter, Some([8; 32]), 2, Some(unlock)),
    ];
    let checked = |height| {
        let events: &[WalletEvent] = match height {
            1 => &returns,
            2 => &awards,
            _ => &[],
        };
        Ok((at(height), events))
    };

    let mut before_maturity = Ledger::new();
    for row in awards
        .iter()
        .chain(&returns)
        .filter(|row| row.kind.immature_credit())
    {
        before_maturity
            .schedule_credit(unlock, account, row.amount)
            .unwrap();
    }
    assert_eq!(
        before_maturity.immature_credits(account).unwrap(),
        BTreeMap::from([(unlock, 144)])
    );
    assert_eq!(
        immature(&before_maturity, unlock - 1, account, checked),
        Ok(144)
    );

    let settled = Ledger::new();
    assert_eq!(immature(&settled, unlock, account, checked), Ok(0));
    let history = entry_page(
        at(unlock),
        &settled,
        account,
        (false, true),
        (0, 100),
        checked,
    )
    .unwrap();
    assert_eq!(history.len(), 8);
    let unlock_text = unlock.to_string();
    for (index, row) in history.iter().enumerate() {
        let event = awards.iter().chain(&returns).nth(index).unwrap();
        assert_eq!(
            row.get("kind").and_then(Value::as_str),
            Some(event.kind.label())
        );
        if event.kind.immature_credit() {
            assert_eq!(
                row.get("unlock").and_then(Value::as_str),
                Some(unlock_text.as_str())
            );
        }
    }
    assert_eq!(history[0].get("id"), Some(&hex([4; 32])));
    assert_eq!(history[1].get("id"), Some(&hex(at(h).block_id)));
    let earnings = entry_page(
        at(unlock),
        &settled,
        account,
        (true, false),
        (0, 100),
        checked,
    )
    .unwrap();
    assert_eq!(
        earnings,
        vec![
            history[0].clone(),
            history[1].clone(),
            history[2].clone(),
            history[3].clone(),
            history[7].clone()
        ]
    );
    assert_eq!(
        entry_page(
            at(unlock),
            &settled,
            account,
            (false, true),
            (1, 2),
            checked
        )
        .unwrap(),
        history[1..3],
    );

    let missing = |height| {
        if height == 1 {
            Err(Failure::MissingData)
        } else {
            checked(height)
        }
    };
    assert_eq!(
        entry_page(
            at(unlock),
            &settled,
            account,
            (false, true),
            (0, 1),
            missing
        ),
        Err(Code::Unverified)
    );
    assert_eq!(
        entry_page(
            at(unlock),
            &settled,
            account,
            (true, false),
            (0, 1),
            missing
        ),
        Err(Code::Unverified)
    );
    assert_eq!(
        immature(&settled, unlock, account, missing),
        Err(Code::Unverified)
    );
    assert_eq!(
        immature(&settled, unlock - 1, account, checked),
        Err(Code::Unverified)
    );
}

#[test]
fn immediate_reporter_reward_is_spendable_earnings() {
    let account = [1; 32];
    let at = At {
        network: 4,
        fork: 0,
        height: 1,
        block_id: [2; 32],
    };
    let events = [WalletEvent {
        kind: WalletKind::Reporter,
        id: Some([3; 32]),
        account,
        asset: NACRE,
        amount: 5,
        unlock: None,
    }];
    let checked = |_| Ok((at, events.as_slice()));
    let ledger = Ledger::new();
    assert_eq!(immature(&ledger, at.height, account, checked), Ok(0));
    let history = entry_page(at, &ledger, account, (false, true), (0, 1), checked).unwrap();
    let earnings = entry_page(at, &ledger, account, (true, false), (0, 1), checked).unwrap();
    assert_eq!(history, earnings);
    assert_eq!(
        earnings[0].get("kind").and_then(Value::as_str),
        Some("reporter")
    );
    assert_eq!(earnings[0].get("unlock"), Some(&Value::Null));
}

#[tokio::test]
#[ignore = "requires the pinned tokenizer fixture"]
async fn wallet_checked_operation_routes() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::json;

    use crate::local::{
        auth::{Auth, Client, Invoker, Peer},
        cli::agent_test_http,
        daemon::tests::descriptor_budget_fixture,
    };

    let (_tree, admission, _) = descriptor_budget_fixture().await;
    let (root, at, producer, header) = admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let header = pin.header().unwrap();
            (
                node.2.clone(),
                pin.at(),
                header.producer,
                AuthenticatedHeader::from_checked_block(pin.at().block_id, header.state),
            )
        })
        .unwrap();
    let operations = [
        "jobs/read",
        "wallet/balance",
        "wallet/earnings",
        "wallet/history",
    ];
    let grants = ["cli", "mcp"].map(|client| {
        json!({
            "principal": "wallet-check",
            "client": client,
            "network": at.network,
            "fork": at.fork,
            "operations": operations,
        })
    });
    let policy = json!({"version": 1, "grants": grants});
    admission
        .replace_grant_policy(policy.to_string().as_bytes())
        .unwrap();
    let bootstrap = Auth::read_bootstrap(&root).unwrap();

    for (client, mut grant) in [Client::Cli, Client::Mcp].into_iter().zip(grants) {
        grant["seconds"] = json!(60);
        let who = Invoker {
            principal: "wallet-check",
            client,
        };
        let attached = admission
            .update(|auth, _| {
                auth.dispatch(
                    "/v1/auth/attach",
                    grant.to_string().as_bytes(),
                    Peer::test_launcher(who),
                    Some(&bootstrap),
                )
            })
            .unwrap()
            .unwrap();
        let attached: serde_json::Value = serde_json::from_slice(&attached).unwrap();
        let handle = attached["data"]["handle"].as_str().unwrap();
        let call = |operation, input: serde_json::Value| {
            agent_test_http(&admission, operation, handle, input.to_string().as_bytes()).unwrap()
        };
        let account = blake3::Hash::from_bytes(producer).to_hex().to_string();
        let asset = "00".repeat(32);
        let value = call(
            "wallet/balance",
            json!({
                "account": account, "asset": asset, "source": {"head": true}
            }),
        );
        let proof = value.get("proof").unwrap();
        assert_eq!(
            proof.get("type").and_then(Value::as_str),
            Some("BalanceProof")
        );
        let length: u32 = proof
            .get("bytes")
            .unwrap()
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let raw = call(
            "jobs/read",
            json!({
                "id": proof.get("id").unwrap().as_str().unwrap(),
                "offset": "0",
                "length": length,
            }),
        );
        let bytes = URL_SAFE_NO_PAD.decode(raw.as_str().unwrap()).unwrap();
        let verified =
            nacre_ledger::verify_balance_proof(&bytes, &header, &LedgerKey::Account(producer))
                .unwrap();
        let expected = match verified {
            Some(LedgerLeaf::Account(account)) => account.balance,
            None => 0,
            _ => panic!("expected an account proof"),
        };
        assert_eq!(value.get("spendable"), Some(&decimal(expected)));

        let earnings = call("wallet/earnings", json!({"account": account}));
        let rows = earnings.get("items").and_then(Value::as_array).unwrap();
        assert!(
            rows.iter()
                .any(|row| row.get("kind").and_then(Value::as_str) == Some("block-pay"))
        );
        let history = call("wallet/history", json!({"account": account}));
        let all = history.get("items").and_then(Value::as_array).unwrap();
        assert!(rows.iter().all(|row| all.contains(row)));
    }
}

#[test]
fn history_distinguishes_the_lot_from_its_spendable_installment() {
    let at = |height| At {
        network: 4,
        fork: 0,
        height,
        block_id: [1; 32],
    };
    let account = [2; 32];
    let commit = [3; 32];
    let first = 2_217;
    let award = [WalletEvent {
        kind: WalletKind::AuthorLot,
        id: Some(commit),
        account,
        asset: NACRE,
        amount: 333_719,
        unlock: Some(first),
    }];
    let installment = [WalletEvent {
        kind: WalletKind::Installment,
        amount: 83_429,
        unlock: Some(first),
        ..award[0]
    }];
    let checked = |height| {
        let events: &[WalletEvent] = match height {
            200 => &award,
            2_217 => &installment,
            _ => &[],
        };
        Ok((at(height), events))
    };
    let mut ledger = Ledger::new();
    ledger
        .bind_safety(Some(nacre_ledger::SafetyTerms::FOUNDING))
        .unwrap();
    let history = entry_page(
        at(first),
        &ledger,
        account,
        (false, true),
        (0, 100),
        checked,
    )
    .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(
        history[0].get("kind").and_then(Value::as_str),
        Some("author-vested")
    );
    assert_eq!(history[0].get("amount"), Some(&decimal(83_429)));
    assert_eq!(history[0].get("unlock"), Some(&decimal(first.into())));
    assert_eq!(history[1].get("amount"), Some(&decimal(333_719)));
    assert_eq!(history[1].get("unlock"), Some(&Value::Null));
    assert_eq!(
        history[1].get("first_installment"),
        Some(&decimal(first.into()))
    );
    assert_eq!(history[1].get("paid"), Some(&decimal(83_429)));
    assert_eq!(history[1].get("unpaid"), Some(&decimal(250_290)));
    assert_eq!(history[1].get("canceled"), Some(&decimal(0)));

    let earnings = |height| {
        entry_page(
            at(height),
            &ledger,
            account,
            (true, false),
            (0, 100),
            checked,
        )
        .unwrap()
    };
    assert!(earnings(first - 1).is_empty());
    assert_eq!(earnings(first), history[..1]);
    assert_eq!(immature(&ledger, first, account, checked).unwrap(), 0);

    let repair = [WalletEvent {
        kind: WalletKind::RepairInstallment,
        unlock: Some(first + 1),
        amount: 500_000,
        ..installment[0]
    }];
    let both = entry_page(
        at(first + 1),
        &ledger,
        account,
        (true, false),
        (0, 100),
        |height| {
            if height == first + 1 {
                Ok((at(height), &repair[..]))
            } else {
                checked(height)
            }
        },
    )
    .unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(
        both[0].get("kind").and_then(Value::as_str),
        Some("repair-vested")
    );
    assert_eq!(both[0].get("id"), history[0].get("id"));
    assert_eq!(both[0].get("amount"), Some(&decimal(500_000)));
    assert_eq!(both[0].get("unlock"), Some(&decimal((first + 1).into())));
    assert_eq!(both[1], history[0]);
    assert!(!WalletKind::RepairInstallment.immature_credit());
}
