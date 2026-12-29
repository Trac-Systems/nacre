use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{AccountId, Decode, Network};
use nacre_ledger::{LedgerKey, LedgerLeaf, verify_balance_proof};
use nacre_order::{BlockHeader, node::Check};
use nacre_replay::Stage;
use nacre_state::AuthenticatedHeader;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    clients::Fixture,
    error,
    fixture::{hash_text, traces},
    foreground::{point, start},
    matrix::Clients,
};

const SCOPE: &[&str] = &[
    "jobs/read",
    "wallet/accounts",
    "wallet/balance",
    "wallet/earnings",
    "wallet/history",
    "wallet/payment-request",
    "wallet/receive",
    "wallet/resolve",
    "wallet/watch-add",
    "wallet/watch-remove",
];

pub(super) const CASES: &[Case] = &[Case {
    name: "foreground_wallet",
    covers: &[
        Key::Operation("wallet/accounts"),
        Key::Operation("wallet/balance"),
        Key::Operation("wallet/earnings"),
        Key::Operation("wallet/history"),
        Key::Operation("wallet/payment-request"),
        Key::Operation("wallet/receive"),
        Key::Operation("wallet/resolve"),
        Key::Operation("wallet/watch-add"),
        Key::Operation("wallet/watch-remove"),
    ],
    run: foreground_wallet,
}];

fn foreground_wallet(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    let data = fixture.data();
    let genesis = provision(&data);
    let at = publish_first(&data, &genesis, Check::Sample);
    let header = BlockHeader::decode_exact(
        traces()
            .get(Stage::MainOne, "BlockHeader", &at.block_id)
            .unwrap()
            .wire(),
    )
    .unwrap();

    let mut cli = SCOPE.to_vec();
    cli.push("chain/head");
    fixture.grants(&cli, SCOPE);
    // Agents read pay unattended. The other requests of this case need the
    // person's approval over MCP.
    fixture.agent_reads(&["wallet/earnings"]);
    let Some((_node, endpoints)) = start(fixture, at) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let account = hash_text(header.producer);
    let asset = hash_text([0; 32]);
    let input = json!({"account":account});
    let args = ["--account", account.as_str()];

    let empty = json!({"ok":true,"data":{"items":[],"next_cursor":null}});
    assert_eq!(clients.same("wallet/accounts", &[], json!({})), empty);
    let added = clients.same(
        "wallet/watch-add",
        &["--account", &account, "--label", "fixture"],
        json!({"account":account,"label":"fixture"}),
    );
    let entry = &added["data"];
    let address = AccountId(header.producer)
        .to_address(Network::from_id(at.network).unwrap())
        .unwrap();
    assert_eq!(
        *entry,
        json!({"account":account,"label":"fixture","watch_only":true,"address":address})
    );
    assert_eq!(
        clients.same("wallet/accounts", &[], json!({})),
        json!({"ok":true,"data":{"items":[entry],"next_cursor":null}})
    );
    assert_eq!(clients.same("wallet/receive", &args, input.clone()), added);

    // HTTP and CLI share a watch list. MCP has a different principal.
    let removed = json!({"ok":true,"data":{"accepted":true}});
    let no_change = json!({"ok":true,"data":{"accepted":false}});
    assert_eq!(clients.cli("wallet/watch-remove", &args, 0), removed);
    assert_eq!(clients.http("wallet/watch-remove", &input, 200), no_change);
    assert_eq!(clients.agent("wallet/receive", &input), added);
    assert_eq!(clients.agent("wallet/watch-remove", &input), removed);
    assert_eq!(clients.same("wallet/accounts", &[], json!({})), empty);

    let query = json!({"name":"missing","source":{"head":true}});
    let missing = error("not-found");
    assert_eq!(clients.http("wallet/resolve", &query, 404), missing);
    assert_eq!(
        clients.cli(
            "wallet/resolve",
            &["--name", "missing", "--source", "head"],
            3
        ),
        missing
    );
    assert_eq!(
        clients.agent("wallet/resolve", &query)["error"]["code"],
        "not-found"
    );

    let payment = json!({"network":at.network,"fork":at.fork,"to":account,
        "asset":asset,"amount":"7","valid_until":"2","memo":"fixture"});
    assert_eq!(
        clients.same(
            "wallet/payment-request",
            &["--payment", &payment.to_string()],
            json!({"payment":payment}),
        ),
        json!({"ok":true,"data":payment})
    );

    let balance = clients.same(
        "wallet/balance",
        &["--account", &account, "--asset", &asset, "--source", "head"],
        json!({"account":account,"asset":asset,"source":{"head":true}}),
    );
    let balance = &balance["data"];
    let head = point(at.network, at.height, at.block_id);
    assert_eq!(balance["at"], head);
    assert_eq!(balance["account"], account);
    assert_eq!(balance["asset"], asset);
    let proof = &balance["proof"];
    assert_eq!(proof["type"], "BalanceProof");
    let length: u32 = proof["bytes"].as_str().unwrap().parse().unwrap();
    let raw = clients.http(
        "jobs/read",
        &json!({"id":proof["id"],"offset":"0","length":length}),
        200,
    );
    let raw = URL_SAFE_NO_PAD
        .decode(raw["data"].as_str().unwrap())
        .unwrap();
    let anchor = AuthenticatedHeader::from_checked_block(at.block_id, header.state);
    let key = LedgerKey::Account(header.producer);
    let leaf = verify_balance_proof(&raw, &anchor, &key).unwrap();
    let (spendable, locked) = match leaf {
        Some(LedgerLeaf::Account(row)) => (row.balance, row.locked_deposit),
        None => (0, 0),
        _ => panic!("expected an account proof"),
    };
    assert_eq!(balance["spendable"], spendable.to_string());
    assert_eq!(balance["locked"], locked.to_string());

    let earnings = clients.same("wallet/earnings", &args, input.clone());
    let history = clients.same("wallet/history", &args, input);
    let rows = earnings["data"]["items"].as_array().unwrap();
    assert!(
        rows.iter()
            .any(|row| row["kind"] == "block-pay" && row["at"] == head)
    );
    let history = history["data"]["items"].as_array().unwrap();
    assert!(rows.iter().all(|row| history.contains(row)));
    Outcome::Passed
}
