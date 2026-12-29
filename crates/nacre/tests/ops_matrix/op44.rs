use std::{os::unix::process::CommandExt, path::Path, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedString, Encode, Hash, HashContext, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_exam::ObjectKey;
use nacre_ledger::{AssetKind, AuthRule, Outcome, Proof, SigningContext};
use nacre_order::node::{At, Check, Coordinator, Failure, Select};
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_archive::traces,
    checked_payments::short_definition,
    clients::Fixture,
    clients::Transport::{Tcp, Unix},
    fixture::{TempTree, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_finalized},
};

const REVIEW: &str = "wallet/review-ownership";

/// The human-only owner action rows (13 §2.1), tags 25–35 in order.
const OWNER_ROWS: [&str; 11] = [
    "wallet/stake",
    "wallet/unstake",
    "wallet/withdraw",
    "wallet/name-register",
    "wallet/name-renew",
    "wallet/name-transfer",
    "wallet/name-set-target",
    "wallet/asset-create",
    "wallet/asset-mint",
    "wallet/asset-burn",
    "wallet/asset-set-authority",
];

/// One well-formed action of each owner row, in `OWNER_ROWS` order.
fn owner_actions(sender: Hash) -> Vec<Vec<u8>> {
    let label = BoundedString::<63>::new("owner-actions".into()).unwrap();
    (25u8..=35)
        .map(|tag| {
            let mut action = vec![tag];
            match tag {
                25 => {
                    false.encode(&mut action);
                    100_000u128.encode(&mut action);
                    2u64.encode(&mut action);
                }
                26 | 27 => [8u8; 32].encode(&mut action),
                28..=31 => {
                    label.encode(&mut action);
                    if tag < 30 {
                        action.push(1);
                    } else {
                        sender.encode(&mut action);
                    }
                }
                32 => {
                    AssetKind::Fungible {
                        decimals: 2,
                        cap: Some(1000),
                    }
                    .encode(&mut action);
                    Some(sender).encode(&mut action);
                    [7u8; 32].encode(&mut action);
                }
                _ => {
                    [8u8; 32].encode(&mut action);
                    if tag == 33 {
                        sender.encode(&mut action);
                    }
                    // Mint takes optional item metadata, set-authority an
                    // optional next authority and burn neither.
                    if tag != 35 {
                        600u128.encode(&mut action);
                    }
                    if tag != 34 {
                        None::<Hash>.encode(&mut action);
                    }
                }
            }
            action
        })
        .collect()
}

/// One CLI request in its own process group, so no foreground private
/// terminal is available even when the test runs from a shell.
fn detached_cli(fixture: &Fixture<'_>, operation: &str, args: &[&str]) -> (i32, Value) {
    let (group, method) = operation.split_once('/').unwrap();
    let output = fixture
        .cli_command()
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args([group, method])
        .args(args)
        .process_group(0)
        .output()
        .unwrap();
    assert!(output.stderr.is_empty(), "{output:?}");
    (
        output.status.code().unwrap(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

fn stake(at: At, key: &HybridSecretKey, rule: &AuthRule, sender: Hash) -> Vec<u8> {
    let net = Net::new(at.network, at.fork).unwrap();
    let mut core = vec![1, 0];
    at.network.encode(&mut core);
    at.fork.encode(&mut core);
    sender.encode(&mut core);
    0u16.encode(&mut core);
    0u64.encode(&mut core);
    0u8.encode(&mut core); // Master.
    Some(rule).encode(&mut core);
    1000u128.encode(&mut core);
    0u128.encode(&mut core);
    300_000u64.encode(&mut core);
    (at.height + 1).encode(&mut core);
    core.extend([0, 1, 25, 0]); // No sponsor, one generic stake action.
    100_000u128.encode(&mut core);
    2u64.encode(&mut core);
    core.push(0); // Empty memo.
    let purpose = SigningPurpose::Tx;
    let context = SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
    let mut wire = vec![1, 0];
    wire.extend(core);
    Proof::new(vec![key.sign(context.message()).unwrap()])
        .unwrap()
        .encode(&mut wire);
    wire.push(0);
    wire
}

fn reviewed_stake(data: &Path) -> (At, u64, Hash, Vec<u8>) {
    write_node_definition(data);
    copy_tokenizer(data);
    let (bundle, table) = short_definition(data);
    let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let sender = h(HashContext::Account, &rule.encode_to_vec());
    let source = |key: ObjectKey, _| {
        Ok(traces()
            .get(nacre_replay::Stage::Genesis, key.kind.name(), &key.id)
            .ok()
            .map(|record| record.wire().to_vec()))
    };
    let mut node = Coordinator::open(
        data,
        &bundle,
        &table,
        Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap()),
        source,
        vec![],
        Check::Sample,
    )
    .unwrap();
    let mut parent = node.read(Select::Head).unwrap().at().block_id;
    for _ in 0..35 {
        parent = node.stage_fixture_payment(parent, sender).unwrap();
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let at = pin.at();
    let root = pin.ledger().ledger().root();
    let signed = stake(at, &key, &rule, sender);
    let (_, review) = node.review_ownership(at, &signed).unwrap();
    assert_eq!(review.receipt.outcome, Outcome::Success);
    assert_eq!(review.sender, sender);
    assert_eq!(review.reserve, 300_000);
    assert_eq!(
        node.read(Select::Head).unwrap().ledger().ledger().root(),
        root
    );
    assert!(matches!(
        node.review_ownership(pin.ancestor(at.height - 1).unwrap(), &signed),
        Err(Failure::WrongBranch)
    ));
    (at, pin.finalized().unwrap().height, sender, signed)
}

#[test]
fn owner_actions_node() {
    reviewed_stake(&TempTree::new().0);
}

#[test]
fn owner_actions_clients() {
    let fixture = Fixture::new(binaries());
    let (at, finalized, sender, signed) = reviewed_stake(&fixture.data());
    // Grant scopes list operations in strictly ascending order.
    let mut scopes = vec!["chain/head", REVIEW];
    scopes.extend(OWNER_ROWS);
    scopes.sort_unstable();
    let scopes = scopes.as_slice();
    fixture.grants(scopes, scopes);
    let Some((_daemon, endpoints)) = start_finalized(&fixture, at, finalized) else {
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, scopes);
    let signed = URL_SAFE_NO_PAD.encode(signed);
    let point = point(at.network, at.height, at.block_id);
    let point_arg = point.to_string();
    let args = ["--at", &point_arg, "--signed", &signed];
    let input = json!({"at": point, "signed":signed});
    let reply = clients.same(REVIEW, &args, input.clone());
    let result = &reply["data"];
    assert_eq!(result["outcome"], "success", "{reply}");
    assert_eq!(result["sender"], hash_text(sender));
    assert_eq!(result["tag"], 25);
    assert_eq!(result["height"], "36");
    assert_eq!(result["reserve"], "300000");
    assert_eq!(result["action_burn"], "0");
    assert_eq!(result["changes"][0]["kind"], "stake");
    assert_eq!(result["changes"][0]["before"], Value::Null);
    assert_eq!(result["changes"][0]["after"]["record"]["amount"], "100000");
    assert_eq!(clients.cli("chain/head", &[], 0)["data"], point);

    let mut stale = input.clone();
    stale["at"]["block_id"] = json!(hash_text([0; 32]));
    let refused = clients.http(REVIEW, &stale, 409);
    assert_eq!(refused["error"]["code"], "stale-reference");
    assert_eq!(clients.tool(REVIEW, &stale), refused);
    let stale_at = stale["at"].to_string();
    assert_eq!(
        clients.cli(REVIEW, &["--at", &stale_at, "--signed", &signed], 3),
        refused
    );

    // Tags 25–35 are human-only rows. The guard precedes the scope
    // check, so both handles on both listeners, MCP and a CLI without a
    // private terminal get human-action-required before any effect. Only the
    // human CLI signs and submits them after its local review.
    let submit = json!({
        "at": point, "sender": hash_text(sender), "lane": 0, "nonce": "0",
        "max_base_fee": "1", "tip": "0", "unit_limit": "300000",
        "valid_until": (at.height + 1).to_string(), "sponsor": null, "payer_proof": null,
        "memo": "",
        "budget": {"account": hash_text(sender), "key_id": 0, "fee_cap": "0",
                   "spend_cap": "0", "expiry": "0", "requests": 1}
    });
    let submit_text = submit.to_string();
    for (operation, action) in OWNER_ROWS.iter().zip(owner_actions(sender)) {
        let wire = URL_SAFE_NO_PAD.encode(&action);
        let guarded = json!({"submit": submit, "action": wire});
        let path = format!("/v1/{operation}");
        let mut replies = Vec::new();
        for handle in [&clients.allowed, &clients.denied] {
            for transport in [Unix, Tcp] {
                replies.push(clients.endpoints.post(
                    transport,
                    &path,
                    handle,
                    &guarded.to_string(),
                    403,
                ));
            }
        }
        assert!(
            replies.iter().all(|reply| reply == &replies[0]),
            "{operation}: {replies:?}"
        );
        assert_eq!(
            replies[0]["error"]["code"], "human-action-required",
            "{operation}: {}",
            replies[0]
        );
        assert_eq!(
            clients.tool_without_approval(operation, &guarded),
            replies[0],
            "MCP {operation}"
        );
        let (exit, cli) = detached_cli(
            &fixture,
            operation,
            &["--submit", &submit_text, "--action", &wire],
        );
        assert_eq!(exit, 3, "CLI {operation}: {cli}");
        assert_eq!(cli["error"], replies[0]["error"], "CLI {operation}");
    }
    // Nothing ran: the head and the reviewed nonce are unchanged.
    assert_eq!(clients.cli("chain/head", &[], 0)["data"], point);
    assert_eq!(clients.same(REVIEW, &args, input.clone()), reply);

    clients.refused(&[(REVIEW, &args, input)]);
    clients.mcp.close();
}
