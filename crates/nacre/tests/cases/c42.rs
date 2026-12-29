//! The serve reads, the private evidence check, tab totals, the session
//! reads and the session-signed wallet submissions had production owners
//! without interface cases. Each owner is reached through HTTP on both
//! listeners, the CLI and MCP on the real foreground daemon, with the same
//! envelope from every client.

use std::{fs, io::Write as _, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, VarU64};
use nacre_order::{
    BlockHeader,
    node::{At, Check},
};
use nacre_replay::Stage;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::{Call, check_owners},
    clients::{Fixture, private_dirs},
    fixture::{hash_text, traces},
    foreground::{Foreground, point, start},
    matrix::Clients,
};

const CHECK: &str = "serve/check";
const EARNINGS: &str = "serve/earnings";
const PROVIDERS: &str = "serve/providers";
const STATUS: &str = "serve/status";
const TOTAL: &str = "serve/tab-total";
const TABS: &str = "serve/tabs";
// Grant and attach scopes are sorted.
const SERVICE: &[&str] = &[CHECK, EARNINGS, PROVIDERS, STATUS, TOTAL, TABS];

const ACTIONS: &str = "wallet/actions";
const BATCH: &str = "wallet/batch-send";
const RECOVERY: &str = "wallet/recovery";
const RELAY: &str = "wallet/relay-signed";
const SEND: &str = "wallet/send";
const SESSIONS: &str = "wallet/session-keys";
const WALLET: &[&str] = &[ACTIONS, BATCH, RECOVERY, RELAY, SEND, SESSIONS];

pub(super) const CASES: &[Case] = &[
    Case {
        name: "service_owners",
        covers: &[
            Key::Operation(CHECK),
            Key::Operation(EARNINGS),
            Key::Operation(PROVIDERS),
            Key::Operation(STATUS),
            Key::Operation(TOTAL),
            Key::Operation(TABS),
        ],
        run: service_owners,
    },
    Case {
        name: "session_wallet_owners",
        covers: &[
            Key::Operation(ACTIONS),
            Key::Operation(BATCH),
            Key::Operation(RECOVERY),
            Key::Operation(RELAY),
            Key::Operation(SEND),
            Key::Operation(SESSIONS),
        ],
        run: session_wallet_owners,
    },
];

/// The scoped grants for `owners`, with `chain/head` for the CLI, and the
/// clients of a started foreground daemon at the first published block.
fn started<'a, 'b>(
    fixture: &'a Fixture<'b>,
    owners: &[&str],
    before_start: impl FnOnce(&Path),
) -> Option<(Foreground, Clients<'a, 'b>, At)> {
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    before_start(&data);
    let mut cli = owners.to_vec();
    cli.push("chain/head");
    cli.sort_unstable();
    fixture.grants(&cli, owners);
    let (node, endpoints) = start(fixture, head)?;
    let clients = Clients::new(fixture, endpoints, owners);
    Some((node, clients, head))
}

/// The same refusal from both listeners, the CLI and MCP.
fn refused(
    clients: &mut Clients<'_, '_>,
    fixture: &Fixture<'_>,
    (operation, input): (&'static str, Value),
    status: u16,
    code: &str,
) {
    let http = clients.http(operation, &input, status);
    assert_eq!(http["ok"], false, "{operation}: {http}");
    assert_eq!(http["error"]["code"], code, "{operation}: {http}");
    let cli = Call::new(operation, input.clone()).cli(fixture, 3);
    assert_eq!(cli, http, "CLI {operation}");
    assert_eq!(clients.tool(operation, &input), http, "MCP {operation}");
}

fn service_owners(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let fixture = &*fixture;
    check_owners(inventory, SERVICE, true);
    let provider = hash_text([7; 32]);
    let policy = json!({"version":1,"provider":{"account":provider,"price_in":"3","price_out":"9"}});
    // The host writes its owner-only service policy before start.
    let write_policy = |data: &Path| {
        let service = data.join("service");
        private_dirs(&service);
        let mut file = fs::OpenOptions::new();
        file.write(true).create_new(true);
        // A Windows file inherits the private directory's owner-only entry.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
        file.open(service.join("policy.json"))
            .unwrap()
            .write_all(policy.to_string().as_bytes())
            .unwrap();
    };
    let Some((_node, mut clients, head)) = started(fixture, SERVICE, write_policy) else {
        return Outcome::BindSkipped;
    };

    // 09 §5 keeps private service disabled. The status still reports the
    // configured provider and its price, and no tab is open for it.
    assert_eq!(
        clients.same(STATUS, &[], json!({})),
        json!({"ok":true,"data":{"enabled":false,"account":provider,"epoch":"0",
            "price_in":"3","price_out":"9","tabs":"0"}})
    );
    // No provider is registered on the trace branch and no quote was imported.
    let empty = json!({"ok":true,"data":{"items":[],"next_cursor":null}});
    let account = ["--account", provider.as_str()];
    for operation in [TABS, EARNINGS] {
        assert_eq!(
            clients.same(operation, &account, json!({"account":provider})),
            empty,
            "{operation}"
        );
    }
    assert_eq!(
        clients.same(PROVIDERS, &["--source", "head"], json!({"source":{"head":true}})),
        empty
    );

    // The private check resolves the caller's evidence object first.
    let absent = hash_text([0; 32]);
    let evidence = json!({"type":"DisputeEvidence","id":absent,"bytes":"1"});
    refused(
        &mut clients,
        fixture,
        (CHECK, json!({"evidence":evidence})),
        404,
        "not-found",
    );
    // The policy grants no principal a tab, so no bounded authority signs a total.
    let budget = json!({"account":provider,"key_id":0,"fee_cap":"0","spend_cap":"10",
        "expiry":(head.height + 100).to_string(),"requests":1});
    let total = json!({"tab":hash_text([0x7a; 32]),
        "response":{"type":"Response","id":hash_text([0x11; 32]),"bytes":"9"},
        "budget":budget});
    refused(
        &mut clients,
        fixture,
        (TOTAL, total),
        403,
        "human-action-required",
    );
    Outcome::Passed
}

fn transfer(to: [u8; 32], amount: u128) -> Vec<u8> {
    let mut action = vec![0];
    to.encode(&mut action);
    [0u8; 32].encode(&mut action);
    amount.encode(&mut action);
    action
}

fn batch(outputs: &[([u8; 32], u128)]) -> Vec<u8> {
    let mut action = vec![1];
    [0u8; 32].encode(&mut action);
    VarU64(outputs.len() as u64).encode(&mut action);
    for (to, amount) in outputs {
        to.encode(&mut action);
        amount.encode(&mut action);
    }
    action
}

fn session_wallet_owners(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    let fixture = &*fixture;
    check_owners(inventory, WALLET, true);
    let Some((_node, mut clients, head)) = started(fixture, WALLET, |_| {}) else {
        return Outcome::BindSkipped;
    };
    let header = BlockHeader::decode_exact(
        traces()
            .get(Stage::MainOne, "BlockHeader", &head.block_id)
            .unwrap()
            .wire(),
    )
    .unwrap();
    let account = hash_text(header.producer);
    let at = point(head.network, head.height, head.block_id);
    let budget = json!({"account":account,"key_id":0,"fee_cap":"10000000",
        "spend_cap":"10000000","expiry":(head.height + 100).to_string(),"requests":20});
    let submit = json!({"at":at,"sender":account,"lane":1,"nonce":"0","max_base_fee":"1",
        "tip":"0","unit_limit":"600000","valid_until":(head.height + 50).to_string(),
        "sponsor":null,"payer_proof":null,"memo":"","budget":budget});
    let to = [9; 32];
    let send = json!(URL_SAFE_NO_PAD.encode(transfer(to, 200_000)));
    let both = json!(URL_SAFE_NO_PAD.encode(batch(&[(to, 1), (header.producer, 1)])));
    let signed = json!({"type":"SignedTx","id":hash_text([0; 32]),"bytes":"1"});
    let human = (403, "human-action-required");
    let missing = (404, "not-found");
    for (operation, input, (status, code)) in [
        // The producer's first block pay has not matured, so the checked
        // head holds no account to read.
        (SESSIONS, json!({"account":account}), missing),
        (RECOVERY, json!({"account":account}), missing),
        // No approved local session grant names this principal and key, so
        // the node signs nothing and the request needs the human path.
        (SEND, json!({"submit":submit,"action":send}), human),
        (BATCH, json!({"submit":submit,"action":both}), human),
        (ACTIONS, json!({"submit":submit,"actions":[send]}), human),
        // A relay first resolves the caller's own SignedTx object.
        (
            RELAY,
            json!({"at":at,"signed":signed,"budget":budget}),
            missing,
        ),
    ] {
        refused(&mut clients, fixture, (operation, input), status, code);
    }
    Outcome::Passed
}
