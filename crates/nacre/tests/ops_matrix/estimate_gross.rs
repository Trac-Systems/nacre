use std::{fs, path::Path, sync::Arc};

use nacre_codec::{BoundedString, Encode, Hash, HashContext, h};
use nacre_crypto::HybridSecretKey;
use nacre_exam::ObjectKey;
use nacre_ledger::{AuthRule, AuthorityPolicy, Signer, TxParticipant, TxSender};
use nacre_order::node::{At, Check, Coordinator, Select};
use serde_json::{Value, json};

use super::{
    Clients, binaries,
    checked_payments::short_definition,
    clients::{Fixture, Identity, Transport},
    error,
    fixture::{
        atomic_write, copy_node_catalog, copy_tokenizer, hash_text, traces, write_node_definition,
    },
    foreground::{point, start_finalized},
    mcp::Session,
};

const ESTIMATE: &str = "wallet/estimate-fee";
const SPONSOR: &str = "wallet/sponsor-estimate";
const SCOPE: &[&str] = &[
    "chain/head",
    "jobs/import",
    "jobs/status",
    "wallet/balance",
    ESTIMATE,
    SPONSOR,
];
const NAME: &str = "example";
const NAME_BURN: u128 = 1_000_000;
const UNIT_LIMIT: u64 = 500_000;

fn participant(seed: u8) -> TxParticipant {
    let key = HybridSecretKey::from_seeds(&[seed; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    TxParticipant {
        account: h(HashContext::Account, &rule.encode_to_vec()),
        lane: 0,
        nonce: 0,
        initial: Some(rule),
    }
}

struct Funded {
    at: At,
    finalized: u64,
    policy: AuthorityPolicy,
    base_rate: u128,
    spendable: [u128; 2],
}

fn fund(data: &Path, accounts: [Hash; 2]) -> Funded {
    write_node_definition(data);
    copy_tokenizer(data);
    copy_node_catalog(data);
    let (bundle, table) = short_definition(data);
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
    // At the next opening 24 awards have matured. The sender needs 18
    // awards for self-funded registration and the sponsor gets six.
    for height in 1..=48 {
        let payout = accounts[usize::from(height > 18)];
        parent = node.stage_fixture_payment(parent, payout).unwrap();
    }
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let (opening, _) = pin.transaction_opening().unwrap();
    Funded {
        at: pin.at(),
        finalized: pin.finalized().unwrap().height,
        policy: AuthorityPolicy::from_table(pin.parameters()).unwrap(),
        base_rate: pin.ledger().state().base_rate,
        spendable: accounts.map(|account| opening.spendable(account).unwrap()),
    }
}

fn name_registration(
    funded: &Funded,
    sender: &TxParticipant,
    sponsor: Option<&TxParticipant>,
    tip: u128,
) -> Vec<u8> {
    let mut tx = funded.policy.transaction_version().encode_to_vec();
    funded.at.network.encode(&mut tx);
    funded.at.fork.encode(&mut tx);
    TxSender {
        participant: sender.clone(),
        signer: Signer::Master,
    }
    .encode_with_caps(funded.policy.caps, &mut tx)
    .unwrap();
    funded.base_rate.encode(&mut tx);
    tip.encode(&mut tx);
    UNIT_LIMIT.encode(&mut tx);
    (funded.at.height + 1).encode(&mut tx);
    sponsor.cloned().encode(&mut tx);
    tx.extend([1, 28]); // One NameRegister action.
    BoundedString::<63>::new(NAME.into())
        .unwrap()
        .encode(&mut tx);
    tx.extend([1, 0]); // One year and empty memo.
    tx
}

fn import(clients: &mut Clients<'_, '_>, data: &Path, tx: &[u8]) -> Value {
    let id = hash_text(h(HashContext::Tx, tx));
    let bytes = tx.len().to_string();
    let path = "unsigned-tx.nbe";
    fs::write(data.join(path), tx).unwrap();
    let args = json!({"path":path,"type":"Tx","bytes":bytes,"digest":id});
    // Both daemon listeners and the CLI share one principal. MCP imports
    // the same bytes under a separate principal.
    for job in clients.http_jobs("jobs/import", &args) {
        assert_eq!(clients.http_status(&job)["data"]["state"], "complete");
    }
    let mcp = clients.tool("jobs/import", &args);
    let job = mcp["data"]["job_id"].as_str().unwrap();
    assert_eq!(clients.mcp_status(job)["data"]["state"], "complete");
    json!({"tx":{"type":"Tx","bytes":bytes,"id":id}})
}

fn tool(mcp: &mut Session, operation: &str, input: &Value, envelope: &Value) {
    let name = format!("nacre_{}", operation.replace(['/', '-'], "_"));
    let reply = mcp.call(&name, &input.to_string());
    assert_eq!(reply["structuredContent"], *envelope, "MCP {operation}");
    assert_eq!(
        reply["isError"].as_bool().unwrap_or(false),
        !envelope["ok"].as_bool().unwrap(),
        "MCP {operation}"
    );
}

fn balance(fixture: &Fixture<'_>, account: Hash) -> Value {
    let reply = fixture.cli_json(
        &[
            "wallet",
            "balance",
            "--account",
            &hash_text(account),
            "--asset",
            &hash_text([0; 32]),
            "--source",
            "head",
        ],
        0,
    );
    assert_eq!(reply["ok"], true, "{reply}");
    reply
}

#[test]
fn estimate_gross() {
    let fixture = Fixture::new(binaries());
    assert!(
        !Path::new(fixture.cli_command().get_program())
            .with_file_name("sidecar")
            .exists(),
        "quote fixtures run without a sidecar bundle"
    );
    let data = fixture.data();
    let sender = participant(1);
    let sponsor = participant(3);
    let accounts = [sender.account, sponsor.account];
    let funded = fund(&data, accounts);
    let at = point(funded.at.network, funded.at.height, funded.at.block_id);
    atomic_write(
        &fixture.config().join("approvals.json"),
        &serde_json::to_vec(&json!({"version":1,"data":data,"import":data})).unwrap(),
    )
    .unwrap();
    fixture.grants(SCOPE, SCOPE);
    let (node, endpoints) = start_finalized(&fixture, funded.at, funded.finalized)
        .expect("foreground quote daemon must bind");
    let mut clients = Clients::new(&fixture, endpoints, SCOPE);
    let before = accounts.map(|account| balance(&fixture, account));
    // Class D key and envelope, followed by the name, owner, target and expiry.
    let deposit = (98 + 1 + NAME.len() as u128 + 32 + 32 + 8) * funded.policy.deposit_rate;
    let base_reserve = funded.base_rate * u128::from(UNIT_LIMIT);
    let mut sponsored_input = None;

    for (payer, sponsor, operations, action_cost) in [
        (0, None, &[ESTIMATE][..], NAME_BURN + deposit),
        (1, Some(&sponsor), &[ESTIMATE, SPONSOR][..], 0),
    ] {
        // A Single first-use rule incurs no authority deposit. The sender
        // funds the name action even when the sponsor is the fee payer.
        let exact_tip = funded.spendable[payer]
            .checked_sub(action_cost + base_reserve)
            .expect("matured fixture awards cover the action and base reserve");
        assert!(exact_tip > 0);
        for short in [false, true] {
            let tip = exact_tip + u128::from(short);
            let tx = name_registration(&funded, &sender, sponsor, tip);
            let input = import(&mut clients, &data, &tx);
            let arg = input["tx"].to_string();
            for operation in operations {
                let (status, exit) = if short { (409, 3) } else { (200, 0) };
                let reply = clients.http(operation, &input, status);
                assert_eq!(clients.cli(operation, &["--tx", &arg], exit), reply);
                assert_eq!(clients.tool(operation, &input), reply, "MCP {operation}");
                if short {
                    assert_eq!(reply["error"]["code"], "insufficient-funds");
                } else {
                    let units = reply["data"]["units"].as_str().unwrap();
                    assert!((1..UNIT_LIMIT).contains(&units.parse::<u64>().unwrap()));
                    assert_eq!(
                        reply,
                        json!({"ok":true,"data":{
                            "at":at,"payer":hash_text(accounts[payer]),"base_rate":funded.base_rate.to_string(),
                            "units":units,"tip":tip.to_string(),"reserve":(base_reserve + tip).to_string(),
                            "deposits":deposit.to_string(),"burn":NAME_BURN.to_string()
                        }})
                    );
                }
            }
            if sponsor.is_some() && !short {
                sponsored_input = Some(input);
            }
        }
    }

    clients.mcp.close();

    // Attach fresh principals whose grants omit both estimate operations.
    let grants =
        [("cli", "denied-operator"), ("mcp", "denied-assistant")].map(|(client, principal)| {
            json!({"client":client,"principal":principal,
            "network":funded.at.network,"fork":funded.at.fork,
            "operations":["chain/head","node/stop","wallet/balance"]})
        });
    atomic_write(
        &fixture.config().join("grants.json"),
        &serde_json::to_vec(&json!({"version":1,"grants":grants})).unwrap(),
    )
    .unwrap();
    let mut attach = fixture.attach_body(Identity::Cli, &["chain/head"]);
    attach["principal"] = json!("denied-operator");
    attach["seconds"] = json!(60);
    let grant = clients.endpoints.post(
        Transport::Unix,
        "/v1/auth/attach",
        &fixture.bootstrap(),
        &attach.to_string(),
        200,
    );
    let handle = grant["data"]["handle"].as_str().unwrap();
    let mut mcp = fixture.mcp();
    let sponsored_input = sponsored_input.unwrap();
    let input = sponsored_input.to_string();
    let arg = sponsored_input["tx"].to_string();
    let denied = error("permission-denied");
    for (operation, method) in [(ESTIMATE, "estimate-fee"), (SPONSOR, "sponsor-estimate")] {
        for transport in [Transport::Unix, Transport::Tcp] {
            assert_eq!(
                clients
                    .endpoints
                    .post(transport, &format!("/v1/{operation}"), handle, &input, 403),
                denied
            );
        }
        assert_eq!(
            fixture.cli_json(&["wallet", method, "--tx", &arg], 3),
            denied
        );
        tool(&mut mcp, operation, &sponsored_input, &denied);
    }
    mcp.close();
    assert_eq!(accounts.map(|account| balance(&fixture, account)), before);
    assert_eq!(fixture.cli_json(&["chain", "head"], 0)["data"], at);
    assert_eq!(
        fixture.cli_json(&["node", "stop"], 0)["data"]["accepted"],
        true
    );
    node.wait();
}
