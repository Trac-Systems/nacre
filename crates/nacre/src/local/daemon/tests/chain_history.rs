use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Hash, HashContext, h};
use nacre_crypto::{HybridSecretKey, SigningPurpose};
use nacre_ledger::{AuthRule, Outcome, Proof, Receipt, SigningContext};

use super::*;

const OPERATIONS: &[&str] = &[
    "chain/blocks",
    "chain/receipts",
    "chain/search",
    "chain/tx",
    "jobs/read",
    "work/edit-activity",
];

fn hash(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

fn transaction(net: Net, nonce: u64, height: u64) -> (Hash, Vec<u8>) {
    let owner = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(owner.public_key().unwrap()));
    let sender = h(HashContext::Account, &rule.encode_to_vec());
    let mut core = vec![1, 0];
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    sender.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.push(0); // Master.
    (nonce == 0).then_some(&rule).encode(&mut core);
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    // Cover state writes so the zero transfer reaches action validation.
    1_600_000u64.encode(&mut core);
    height.encode(&mut core);
    core.extend([0, 1, 1]); // No payer, one batch-transfer action.
    [0u8; 32].encode(&mut core);
    core.push(2);
    [11u8; 32].encode(&mut core);
    200_000u128.encode(&mut core);
    [11u8; 32].encode(&mut core);
    u128::from(nonce).encode(&mut core);
    core.push(0); // No memo.
    let purpose = SigningPurpose::Tx;
    let context = SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
    let mut wire = vec![1, 0];
    wire.extend_from_slice(&core);
    Proof::new(vec![owner.sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    (h(HashContext::Tx, &core), wire)
}

#[tokio::test]
async fn chain_history() {
    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    grant_fixture::short_definition(path);
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let genesis = node.checked_head().unwrap();
    let net = Net::new(genesis.network, genesis.fork).unwrap();
    let owner = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(owner.public_key().unwrap()));
    let payout = h(HashContext::Account, &rule.encode_to_vec());
    let mut common = genesis.block_id;
    for _ in 0..48 {
        common = node.0.stage_fixture_payment(common, payout).unwrap();
    }
    node.0.follow([]).unwrap();

    let (failed_id, failed) = transaction(net, 0, 49);
    let (success_id, success) = transaction(net, 1, 49);
    let block = node
        .0
        .fixture_payment(common, payout, &[failed.clone(), success.clone()])
        .unwrap();
    let published = node.0.stage(block).unwrap();
    node.0.follow([]).unwrap();
    assert_eq!(node.checked_head().unwrap().block_id, published);
    drop(node);
    drop(lock);
    let (node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(node.checked_head().unwrap().block_id, published);

    let data = launcher.root(RootKind::Data).unwrap();
    let config = launcher.config();
    let grants = [
        ("cli", "operator"),
        ("cli", "observer"),
        ("mcp", "assistant"),
    ]
    .map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":genesis.network,
            "fork":genesis.fork,"operations":OPERATIONS})
    });
    private::replace(
        config,
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    private::replace(
        config,
        "mcp.json",
        json!({"version":1,"principal":"assistant","network":genesis.network,"fork":genesis.fork})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let select_cli = |principal| {
        private::replace(
            config, "cli.json",
            json!({"version":1,"principal":principal,"network":genesis.network,"fork":genesis.fork})
                .to_string().as_bytes(),
        ).unwrap();
    };
    select_cli("operator");
    let auth = Auth::start_locked(data, config.clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let handle = super::harness::attach(&admission, &launcher, OPERATIONS).await;
    let call = async |operation: &str, body: serde_json::Value| {
        request(
            &admission,
            &format!("/v1/{operation}"),
            &handle,
            body.to_string().as_bytes(),
        )
        .await
    };

    let selected = json!({"head":true});
    let blocks = call("chain/blocks", json!({"source":selected,"limit":1})).await;
    assert_eq!(blocks["data"]["items"][0]["block_id"], hash(published));
    let blocks_next = json!({"source":selected,"limit":1,
        "cursor":blocks["data"]["next_cursor"]});
    let receipts = call("chain/receipts", json!({"source":selected,"limit":1})).await;
    let receipts_next = json!({"source":selected,"limit":1,
        "cursor":receipts["data"]["next_cursor"]});
    let search = call("chain/search", json!({"id":hash(failed_id),"limit":1})).await;
    assert_eq!(search["data"]["items"][0]["id"], hash(failed_id));
    let search_next = json!({"id":hash(failed_id),"limit":1,
        "cursor":search["data"]["next_cursor"]});
    assert_eq!(
        call("chain/search", json!({"id":hash(published)})).await["data"]["items"][0]["kind"],
        "block"
    );

    let activity = call(
        "work/edit-activity",
        json!({
            "source": selected, "after":"48", "limit":1,
        }),
    )
    .await;
    assert_eq!(
        activity["data"]["items"][0]["header"]["at"]["block_id"],
        hash(published)
    );
    assert_eq!(activity["data"]["items"][0]["header"]["blocks"], "1");
    assert_eq!(activity["data"]["items"][0]["header"]["accepted"], "0");
    let activity_next = json!({
        "source":selected, "after":"48", "limit":1, "cursor":activity["data"]["next_cursor"],
    });
    let empty = call("work/edit-activity", activity_next.clone()).await;
    assert_eq!(empty["data"]["items"][0]["block"]["outcome"], "ordinary");
    assert_eq!(empty["data"]["items"][0]["block"]["parent"], hash(common));
    assert!(empty["data"]["next_cursor"].is_null());
    select_cli("observer");
    let observer = request(
        &admission,
        "/v1/auth/attach",
        &launcher.bootstrap_token().unwrap(),
        json!({
            "principal":"observer","client":"cli","network":genesis.network,"fork":genesis.fork,
            "operations":["work/edit-activity"],"seconds":60
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    let observer = observer["data"]["handle"].as_str().unwrap();
    let foreign = request(
        &admission,
        "/v1/work/edit-activity",
        observer,
        activity_next.to_string().as_bytes(),
    )
    .await;
    assert_eq!(foreign["error"]["code"], "stale-cursor");
    select_cli("operator");
    let mut changed_query = activity_next.clone();
    changed_query["after"] = json!("47");
    assert_eq!(
        call("work/edit-activity", changed_query).await["error"]["code"],
        "stale-cursor",
    );

    let appended = admission
        .update(|_, node| {
            let id = node.0.stage_fixture_payment(published, payout).unwrap();
            node.0.follow([]).unwrap();
            id
        })
        .unwrap();
    assert_eq!(
        call("work/edit-activity", activity_next.clone()).await["error"]["code"],
        "stale-cursor",
    );
    let historical = json!({"source":{"height":"49"}, "after":"48", "limit":1});
    let historical_page = call("work/edit-activity", historical.clone()).await;
    let header = &historical_page["data"]["items"][0]["header"];
    assert_eq!(header["at"]["block_id"], hash(published));
    assert_eq!(header["next"], serde_json::Value::Null);
    let mut historical_next = historical;
    historical_next["cursor"] = historical_page["data"]["next_cursor"].clone();
    assert_eq!(
        call("work/edit-activity", historical_next).await["data"]["items"][0]["block"]["parent"],
        hash(common)
    );
    let continued = call("chain/blocks", blocks_next.clone()).await;
    assert_eq!(continued["data"]["items"][0]["block_id"], hash(common));
    let other = call("chain/receipts", receipts_next.clone()).await;
    assert_eq!(other["data"]["next_cursor"], serde_json::Value::Null);
    let found = call("chain/search", search_next.clone()).await;
    assert_eq!(found["data"]["items"][0]["kind"], "receipt");

    let read = async |reference: &serde_json::Value| {
        let size: u32 = reference["bytes"].as_str().unwrap().parse().unwrap();
        let mut bytes = Vec::new();
        for offset in (0..size).step_by(4096) {
            let reply = call(
                "jobs/read",
                json!({"id":reference["id"],"offset":offset.to_string(),"length":4096}),
            )
            .await;
            bytes.extend(
                URL_SAFE_NO_PAD
                    .decode(reply["data"].as_str().unwrap())
                    .unwrap(),
            );
        }
        assert_eq!(bytes.len(), size as usize);
        bytes
    };
    let failed_receipt = &receipts["data"]["items"][0];
    assert_eq!(found["data"]["items"][0]["id"], failed_receipt["id"]);
    for (reference, id, wire, outcome) in [
        (failed_receipt, failed_id, failed, Outcome::Reverted(0)),
        (
            &other["data"]["items"][0],
            success_id,
            success,
            Outcome::Success,
        ),
    ] {
        assert_eq!(reference["type"], "Receipt");
        let receipt = Receipt::decode_exact(&read(reference).await).unwrap();
        assert_eq!(receipt.tx_id, id);
        assert_eq!(receipt.outcome, outcome);
        assert!(receipt.fee_burned > 0);
        let signed = call("chain/tx", json!({"id":hash(id)})).await;
        let signed = &signed["data"];
        assert_eq!(signed["type"], "SignedTx");
        assert_ne!(signed["id"], hash(id));
        assert!(
            read(signed).await == wire,
            "signed transaction bytes differ"
        );
        let listed = call("chain/search", json!({"id":signed["id"]})).await;
        assert_eq!(listed["data"]["items"][0]["kind"], "signed-tx");
        assert_eq!(
            listed["data"]["items"][0]["at"]["block_id"],
            hash(published)
        );
        assert_eq!(
            call("chain/tx", json!({"id":signed["id"]})).await["error"]["code"],
            "not-found"
        );
    }

    // Exercise the real MCP stdio tool and scoped launcher without a bind.
    // The launcher's test streams are Unix socket pairs. chain/tx is outside
    // the unattended read allowlist, so MCP reads it only with the person's
    // one-use decision (spec 16, Admission and launch).
    #[cfg(unix)]
    {
        for (operation, tool, query) in [
            ("chain/tx", "nacre_chain_tx", json!({"id":hash(success_id)})),
            (
                "work/edit-activity",
                "nacre_work_edit_activity",
                json!({"source":{"head":true},"after":"0","limit":1}),
            ),
        ] {
            let (mcp, served) = super::harness::host_launcher(&admission, &launcher, 2);
            let (refused, ()) = tokio::join!(
                crate::local::mcp::call_once(mcp, tool, query.clone()),
                served,
            );
            assert_eq!(
                refused["structuredContent"]["error"]["code"],
                "human-action-required"
            );
            let (mcp, served) = super::harness::host_launcher(&admission, &launcher, 4);
            let (approved, ()) = tokio::join!(
                crate::local::mcp::call_approved(mcp, tool, query.clone()),
                served,
            );
            let expected = call(operation, query).await;
            assert_eq!(approved["structuredContent"]["ok"], true);
            assert_eq!(
                approved["structuredContent"]["data"]["items"],
                expected["data"]["items"]
            );
            if operation == "chain/tx" {
                assert_eq!(approved["structuredContent"], expected);
            } else {
                assert!(approved["structuredContent"]["data"]["next_cursor"].is_string());
            }
        }
    }

    admission
        .update(|_, node| {
            let mut parent = common;
            for _ in 0..3 {
                parent = node.0.stage_fixture_payment(parent, [5; 32]).unwrap();
            }
            let switch = node.0.follow([]).unwrap();
            assert_eq!(switch.detach, [appended, published]);
            assert_eq!(node.checked_head().unwrap().block_id, parent);
        })
        .unwrap();
    for (operation, input) in [
        ("chain/blocks", blocks_next),
        ("chain/receipts", receipts_next),
        ("chain/search", search_next),
        ("work/edit-activity", activity_next),
    ] {
        assert_eq!(
            call(operation, input).await["error"]["code"],
            "stale-cursor"
        );
    }
    assert_eq!(
        call("chain/tx", json!({"id":hash(failed_id)})).await["error"]["code"],
        "not-found"
    );
    assert_eq!(
        call("chain/search", json!({"id":hash(published)})).await["data"]["items"],
        json!([])
    );
    let detached = json!({"id":failed_receipt["id"],"offset":"0","length":1});
    assert_eq!(
        call("jobs/read", detached).await["error"]["code"],
        "not-found"
    );
}
