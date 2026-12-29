//! Bounty open, reveal and settle without a sender
//! proof. The node signs each filing with the approved node-held session
//! key. Daemon HTTP on both listeners, CLI `--json` and MCP return the same
//! envelope for an approved principal, and the same refusal for a principal
//! whose approval names another key, and for a handle outside the scope.

use std::{
    fs,
    os::unix::{fs::DirBuilderExt, process::CommandExt},
    sync::Arc,
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, Hash, HashContext, List, SortedSet, VarU64, h};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_exam::ObjectKey;
use nacre_ledger::{
    AssetLimit, AuthRule, AuthorityAction, BountySequence, BountyTerms, BountyTest, Proof,
    SessionGrant,
};
use nacre_order::node::{At, Check, Coordinator, Select};
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_archive::traces,
    checked_payments::short_definition_with,
    clients::{Fixture, Identity},
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_finalized},
};

const OPEN: &str = "bounty/open";
const REVEAL: &str = "bounty/reveal";
const SETTLE: &str = "bounty/settle";
const FUNDING_BLOCKS: u64 = 56;
/// TrialBlocks and BountyWindow of the fixture definition.
const TRIAL_BLOCKS: u64 = 18;
const WINDOW: u64 = 16;
/// The approved scope, in the ascending order attach and grants need.
const SCOPE: &[&str] = &[OPEN, REVEAL, SETTLE, "chain/head"];

fn test() -> BountyTest {
    BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    )
}

fn open(open_until: u64, reveal_by: u64) -> Vec<u8> {
    let mut action = vec![22];
    BountyTerms {
        amount: 10,
        test_commitment: test().hash(),
        test_cost_units: 1,
        min_gain: 1,
        open_until,
        reveal_by,
    }
    .encode(&mut action);
    action
}

fn by_id(tag: u8, id: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    id.encode(&mut action);
    if tag == 23 {
        test().encode(&mut action);
    }
    action
}

/// Both client principals' wallet session approvals, each on `key_id`.
fn approvals(at: At, account: Hash, key_id: u32) -> Vec<u8> {
    let grants: Vec<_> = [Identity::Cli, Identity::Mcp]
        .into_iter()
        .enumerate()
        .map(|(index, identity)| {
            let id = [(index + 1) as u8; 32];
            json!({"principal":identity.principal(), "network":at.network, "fork":at.fork,
            "account":account, "key_id":key_id, "grant":id, "requests":100,
            "fees":10_000_000, "spend":10_000_000, "expiry":1000})
        })
        .collect();
    json!({"version":1,"grants":grants})
        .to_string()
        .into_bytes()
}

/// A funded account with session key 0 for bits 22–24 on lane 1, and two
/// Master-opened bounties: at the head the next height may settle the first
/// (past its reveal deadline) and reveal the second (past its tag deadline).
fn seed(fixture: &Fixture<'_>) -> (At, u64, Hash, Hash, Hash) {
    let data = fixture.data();
    write_node_definition(&data);
    copy_tokenizer(&data);
    let (bundle, table) = short_definition_with(&data, &[(8, "state_deposit_per_byte", 64)]);
    let source = |key: ObjectKey, _| {
        Ok(traces()
            .get(nacre_replay::Stage::Genesis, key.kind.name(), &key.id)
            .ok()
            .map(|record| record.wire().to_vec()))
    };
    let mut node = Coordinator::open(
        &data,
        &bundle,
        &table,
        Arc::new(nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap()),
        source,
        vec![],
        Check::Sample,
    )
    .unwrap();
    let at = node.read(Select::Head).unwrap().at();
    let net = Net::new(at.network, at.fork).unwrap();
    let owner = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let key = HybridSecretKey::from_seeds(&[93; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(owner.public_key().unwrap()));
    let account = h(HashContext::Account, &rule.encode_to_vec());
    let mut parent = at.block_id;
    for _ in 0..FUNDING_BLOCKS {
        parent = node.stage_fixture_payment(parent, account).unwrap();
    }
    let grant = SessionGrant {
        key: Box::new(key.public_key().unwrap()),
        co_key: None,
        expiry_height: 1_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 6_000_000,
        }])
        .unwrap(),
        recipients: None,
        actions: (1 << 22) | (1 << 23) | (1 << 24),
        lane: 1,
        calls: SortedSet::new(vec![]).unwrap(),
    };
    let signed = |nonce: u64, actions: &[Vec<u8>]| {
        let mut core = 1u16.encode_to_vec();
        at.network.encode(&mut core);
        at.fork.encode(&mut core);
        account.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0); // Master.
        (nonce == 0).then_some(&rule).encode(&mut core);
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        1_000_000u64.encode(&mut core);
        1_000u64.encode(&mut core);
        core.push(0);
        VarU64(actions.len() as u64).encode(&mut core);
        for action in actions {
            core.extend_from_slice(action);
        }
        core.push(0);
        let id = h(HashContext::Tx, &core);
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
        let mut bytes = 1u16.encode_to_vec();
        bytes.extend(core);
        Proof::new(vec![owner.sign(&message).unwrap()])
            .unwrap()
            .encode(&mut bytes);
        bytes.push(0);
        (bytes, id)
    };
    let (wire, _) = signed(
        0,
        &[AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec()],
    );
    parent = node
        .stage(node.fixture_payment(parent, account, &[wire]).unwrap())
        .unwrap();
    // Both bounties open at `opened`. The first closes its reveal window one
    // block after its tag deadline, the second keeps the whole window.
    let opened = FUNDING_BLOCKS + 2;
    let tagged = opened + TRIAL_BLOCKS;
    let (wire, tx) = signed(
        1,
        &[open(tagged, tagged + 1), open(tagged, tagged + WINDOW)],
    );
    parent = node
        .stage(node.fixture_payment(parent, account, &[wire]).unwrap())
        .unwrap();
    for _ in opened..=tagged {
        parent = node.stage_fixture_payment(parent, account).unwrap();
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().height, tagged + 1);
    let ledger = pin.ledger().ledger();
    let expired = nacre_state::object_id(&tx, 0, 0, 7);
    let showing = nacre_state::object_id(&tx, 1, 0, 7);
    for id in [expired, showing] {
        assert!(ledger.bounty(id).unwrap().is_some(), "opened bounty");
    }
    assert!(ledger.session(account, 0).unwrap().is_some(), "session key");

    let sessions = data.join("sessions");
    fs::DirBuilder::new().mode(0o700).create(&sessions).unwrap();
    atomic_write(
        &sessions.join("policy.json"),
        &approvals(pin.at(), account, 0),
    )
    .unwrap();
    let mut seeds = [2; 64];
    seeds[..32].fill(93);
    atomic_write(
        &sessions.join(format!("key-{}-0.seed", hash_text(account))),
        &seeds,
    )
    .unwrap();
    (
        pin.at(),
        pin.finalized().unwrap().height,
        account,
        expired,
        showing,
    )
}

#[test]
fn held_bounty_clients() {
    let fixture = Fixture::new(binaries());
    let (at, finalized, account, expired, showing) = seed(&fixture);
    fixture.grants(SCOPE, SCOPE);
    let Some((_daemon, endpoints)) = start_finalized(&fixture, at, finalized) else {
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let account_hex = hash_text(account);
    let next = at.height + 1;
    let request = |at: &Value, lane: u16, nonce: &str, action: Vec<u8>| {
        json!({
            "submit":{
                "at":at, "sender":account_hex, "lane":lane, "nonce":nonce, "max_base_fee":"1",
                "tip":"0", "unit_limit":"600000", "valid_until":next.to_string(), "sponsor":null,
                "payer_proof":null, "memo":"",
                "budget":{"account":account_hex,"key_id":0,
                    "fee_cap":"10000000","spend_cap":"10000000","expiry":"1000","requests":100}
            },
            "action":URL_SAFE_NO_PAD.encode(action),
        })
    };
    let head = point(at.network, at.height, at.block_id);
    let opening = open(next + TRIAL_BLOCKS, next + TRIAL_BLOCKS + WINDOW);
    let cases = [
        (OPEN, request(&head, 1, "0", opening.clone())),
        (REVEAL, request(&head, 1, "0", by_id(23, showing))),
        (SETTLE, request(&head, 1, "0", by_id(24, expired))),
    ];
    let args: Vec<[String; 2]> = cases.iter().map(|(_, input)| command_args(input)).collect();
    let tests: Vec<_> = cases
        .iter()
        .zip(&args)
        .map(|((op, body), args)| (*op, [args[0].as_str(), args[1].as_str()], body.clone()))
        .collect();
    let mut ids = Vec::new();
    for (op, args, body) in &tests {
        let reply = clients.same(op, args, body.clone());
        ids.push(reply["data"]["id"].as_str().unwrap().to_owned());
    }
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "one signed filing per operation");

    // Refusals before the node signs: a parent that is not the checked
    // head, and the wrong lane for the installed key.
    let mut stale = point(at.network, at.height, at.block_id);
    stale["block_id"] = json!(hash_text([0; 32]));
    let refusals = [
        (
            OPEN,
            request(&stale, 1, "0", opening),
            409,
            "stale-reference",
        ),
        (
            SETTLE,
            request(&head, 2, "0", by_id(24, expired)),
            403,
            "permission-denied",
        ),
    ];
    for (op, input, status, code) in refusals {
        let reply = refused(&mut clients, &fixture, op, &input, status);
        assert_eq!(reply["error"]["code"], code, "{op}: {reply}");
    }

    // A principal whose approval names another key of the account gets the
    // human path from every client, and the node signs nothing for it.
    let sessions = fixture.data().join("sessions");
    atomic_write(&sessions.join("policy.json"), &approvals(at, account, 7)).unwrap();
    for (op, _, body) in &tests {
        let reply = refused(&mut clients, &fixture, op, body, 403);
        assert_eq!(
            reply["error"]["code"], "human-action-required",
            "{op}: {reply}"
        );
    }

    // A handle outside the scope is denied first on every client.
    let denied: Vec<(&str, &[&str], Value)> = tests
        .iter()
        .map(|(op, args, input)| (*op, args.as_slice(), input.clone()))
        .collect();
    clients.refused(&denied);
    clients.mcp.close();
}

/// The same refusal on both listeners, the CLI (exit 3) and MCP.
fn refused(
    clients: &mut Clients<'_, '_>,
    fixture: &Fixture<'_>,
    operation: &str,
    input: &Value,
    status: u16,
) -> Value {
    // Both listeners agree, and a handle outside the scope is denied.
    let http = clients.http(operation, input, status);
    assert_eq!(http["ok"], false, "{operation}: {http}");
    let (group, method) = operation.split_once('/').unwrap();
    let output = fixture
        .cli_command()
        .args(["--json", "--data"])
        .arg(fixture.data())
        .args([group, method])
        .args(command_args(input))
        .process_group(0)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "CLI {operation}: {output:?}");
    let cli: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cli, http, "CLI {operation}");
    assert_eq!(clients.tool(operation, input), http, "MCP {operation}");
    http
}

fn command_args(input: &Value) -> [String; 2] {
    [
        format!("--submit={}", input["submit"]),
        format!("--action={}", input["action"].as_str().unwrap()),
    ]
}
