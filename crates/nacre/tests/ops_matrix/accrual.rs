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
    AssetLimit, AuthRule, AuthorityAction, Outcome, Principal, Proof, SessionGrant,
};
use nacre_order::node::{At, Check, Coordinator, Select};
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_archive::traces,
    checked_payments::short_definition_with,
    clients::{Fixture, Identity, Transport},
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_finalized},
};

const STREAM_OPEN: &str = "wallet/stream-open";
const STREAM_WITHDRAW: &str = "wallet/stream-withdraw";
const SCHEDULE_OPEN: &str = "wallet/schedule-open";
const SCHEDULE_CLAIM: &str = "wallet/schedule-claim";
const FUNDING_BLOCKS: u64 = 56;
const SCOPE: &[&str] = &[
    "chain/head",
    SCHEDULE_CLAIM,
    SCHEDULE_OPEN,
    STREAM_OPEN,
    STREAM_WITHDRAW,
];

fn open(tag: u8, account: Hash, terms: [u64; 3]) -> Vec<u8> {
    let mut action = vec![tag];
    Principal {
        asset: [0; 32],
        amount: 100,
        to: account,
    }
    .encode(&mut action);
    for term in terms {
        term.encode(&mut action);
    }
    action
}

fn by_id(tag: u8, id: Hash) -> Vec<u8> {
    let mut action = vec![tag];
    id.encode(&mut action);
    action
}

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
    let key = HybridSecretKey::from_seeds(&[91; 32], &[2; 32]).unwrap();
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
        recipients: Some(SortedSet::new(vec![]).unwrap()),
        actions: (1 << 16) | (1 << 17) | (1 << 19) | (1 << 20),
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
    let (wire, tx) = signed(
        1,
        &[
            open(
                16,
                account,
                [FUNDING_BLOCKS, FUNDING_BLOCKS + 10, FUNDING_BLOCKS + 3],
            ),
            open(19, account, [FUNDING_BLOCKS + 3, 1, 1]),
        ],
    );
    node.stage(node.fixture_payment(parent, account, &[wire]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().height, FUNDING_BLOCKS + 2);
    assert_eq!(pin.receipts()[0].outcome, Outcome::Success);

    let sessions = data.join("sessions");
    fs::DirBuilder::new().mode(0o700).create(&sessions).unwrap();
    let grants: Vec<_> = [Identity::Cli, Identity::Mcp]
        .into_iter()
        .enumerate()
        .map(|(index, identity)| {
            let id = [(index + 1) as u8; 32];
            json!({"principal":identity.principal(), "network":at.network, "fork":at.fork,
            "account":account, "key_id":0, "grant":id, "requests":100,
            "fees":10_000_000, "spend":10_000_000, "expiry":1000})
        })
        .collect();
    atomic_write(
        &sessions.join("policy.json"),
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let mut seeds = [2; 64];
    seeds[..32].fill(91);
    atomic_write(
        &sessions.join(format!("key-{}-0.seed", hash_text(account))),
        &seeds,
    )
    .unwrap();
    (
        pin.at(),
        pin.finalized().unwrap().height,
        account,
        nacre_state::object_id(&tx, 0, 0, 6),
        nacre_state::object_id(&tx, 1, 0, 18),
    )
}

#[test]
fn accrual_clients() {
    let fixture = Fixture::new(binaries());
    let (at, finalized, account, stream, schedule) = seed(&fixture);
    fixture.grants(SCOPE, SCOPE);
    let Some((_daemon, endpoints)) = start_finalized(&fixture, at, finalized) else {
        return;
    };
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let account_hex = hash_text(account);
    let next = at.height + 1;
    let request = |lane, nonce: &str, action: Vec<u8>| {
        json!({
            "submit":{
                "at":point(at.network,at.height,at.block_id), "sender":account_hex, "lane":lane,
                "nonce":nonce, "max_base_fee":"1", "tip":"0", "unit_limit":"600000",
                "valid_until":next.to_string(), "sponsor":null, "payer_proof":null, "memo":"",
                "budget":{"account":account_hex,"key_id":0,
                    "fee_cap":"10000000","spend_cap":"10000000","expiry":"1000","requests":100}
            },
            "action":URL_SAFE_NO_PAD.encode(action),
        })
    };
    let cases = [
        (
            STREAM_OPEN,
            request(1, "0", open(16, account, [next, next + 10, next + 3])),
        ),
        (STREAM_WITHDRAW, request(1, "0", by_id(17, stream))),
        (
            SCHEDULE_OPEN,
            request(1, "0", open(19, account, [next, 1, 2])),
        ),
        (SCHEDULE_CLAIM, request(1, "0", by_id(20, schedule))),
    ];
    let args: Vec<[String; 2]> = cases.iter().map(|(_, input)| command_args(input)).collect();
    let tests: Vec<_> = cases
        .iter()
        .zip(&args)
        .map(|((op, body), args)| (*op, [args[0].as_str(), args[1].as_str()], body.clone()))
        .collect();
    for (op, args, body) in &tests {
        clients.same(op, args, body.clone());
    }

    // Cancellation stays on the human CLI. Both daemon listeners and the
    // stdio tool return the same guard for either local scope.
    for (op, action) in [
        ("wallet/stream-cancel", by_id(18, stream)),
        ("wallet/schedule-cancel", by_id(21, schedule)),
    ] {
        let input = request(0, "2", action);
        let guarded = clients.tool_without_approval(op, &input);
        assert_eq!(guarded["error"]["code"], "human-action-required");
        for transport in [Transport::Unix, Transport::Tcp] {
            for handle in [&clients.allowed, &clients.denied] {
                assert_eq!(
                    clients.endpoints.post(
                        transport,
                        &format!("/v1/{op}"),
                        handle,
                        &input.to_string(),
                        403
                    ),
                    guarded,
                );
            }
        }
        let args = command_args(&input);
        let (_, method) = op.split_once('/').unwrap();
        let output = fixture
            .cli_command()
            .args(["--json", "--data"])
            .arg(fixture.data())
            .args(["wallet", method])
            .args(args)
            .process_group(0)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3));
        let refused: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(refused["error"]["code"], "human-action-required");
    }

    let denied: Vec<(&str, &[&str], Value)> = tests
        .iter()
        .map(|(op, args, input)| (*op, args.as_slice(), input.clone()))
        .collect();
    clients.refused(&denied);
    clients.mcp.close();
}

fn command_args(input: &Value) -> [String; 2] {
    [
        format!("--submit={}", input["submit"]),
        format!("--action={}", input["action"].as_str().unwrap()),
    ]
}
