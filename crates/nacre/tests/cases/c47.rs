//! Create tab keys on the foreground daemon through both listeners,
//! CLI JSON and MCP, then name one in a tab opening. The secret half stays
//! in the node's `service/tab-keys`.

use std::{collections::BTreeSet, fs, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Encode, HashContext, h};
use nacre_crypto::HybridSecretKey;
use nacre_ledger::AuthRule;
use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::check_owners,
    clients::{Binaries, Fixture, Identity, Transport},
    fixture::hash_text,
    foreground::{point, start},
    matrix::Clients,
};

const CREATE: &str = "serve/tab-key-create";
const OPEN: &str = "wallet/tab-open";
const PATH: &str = "/v1/serve/tab-key-create";

pub(super) const CASES: &[Case] = &[Case {
    name: "tab_key_creation",
    covers: &[Key::Operation(CREATE)],
    run: tab_key_creation,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn tab_key_creation_real_daemon() {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("interface");
    let binaries = Binaries::build_in(&target);
    let mut fixture = Fixture::new(&binaries);
    match tab_key_creation(&mut fixture, &super::inventory()) {
        Outcome::Passed => {}
        Outcome::BindSkipped => println!("Bind unavailable for c47/tab_key_creation"),
        Outcome::Failed => panic!("c47/tab_key_creation failed"),
    }
}

fn index(data: &Path, identity: Identity) -> std::path::PathBuf {
    data.join("service")
        .join("tab-key-owners")
        .join(blake3::hash(identity.principal().as_bytes()).to_hex().as_str())
}

/// Check one created key and the files that name it.
fn created(data: &Path, identity: Identity, reply: &Value) -> Vec<u8> {
    assert_eq!(reply["ok"], true, "{reply}");
    let fields = reply["data"].as_object().unwrap();
    assert_eq!(fields.len(), 2, "{reply}");
    let public = URL_SAFE_NO_PAD
        .decode(fields["key"].as_str().unwrap())
        .unwrap();
    assert_eq!((public[0], public.len()), (0, 1 + 1952 + 32));
    let digest = blake3::hash(&public).to_hex().to_string();
    assert_eq!(fields["digest"], digest.as_str(), "{reply}");
    let name = format!("{digest}.nbe");
    assert_eq!(fs::read(index(data, identity).join(&name)).unwrap(), public);
    let secret = fs::read(data.join("service").join("tab-keys").join(&name)).unwrap();
    assert_eq!(secret.len(), 64);
    let text = reply.to_string();
    for part in [&secret[..], &secret[..32], &secret[32..]] {
        let hex: String = part.iter().map(|byte| format!("{byte:02x}")).collect();
        assert!(!text.contains(&hex) && !text.contains(&URL_SAFE_NO_PAD.encode(part)));
    }
    public
}

fn tab_key_creation(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, &[CREATE], true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    let scope = &[CREATE, OPEN];
    fixture.grants(&["chain/head", CREATE, OPEN], scope);
    let Some((_daemon, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, scope);

    // Each binding creates a new key for its own principal: HTTP and the
    // CLI for the CLI principal, MCP for its own.
    let mut keys = Vec::new();
    for transport in [Transport::Unix, Transport::Tcp] {
        let denied = clients
            .endpoints
            .post(transport, PATH, &clients.denied, "{}", 403);
        assert_eq!(denied["error"]["code"], "permission-denied", "{denied}");
        let reply = clients
            .endpoints
            .post(transport, PATH, &clients.allowed, "{}", 200);
        keys.push(created(&data, Identity::Cli, &reply));
    }
    keys.push(created(&data, Identity::Cli, &clients.cli(CREATE, &[], 0)));
    let tool = clients.tool(CREATE, &json!({}));
    keys.push(created(&data, Identity::Mcp, &tool));
    assert_eq!(keys.iter().collect::<BTreeSet<_>>().len(), 4);
    assert_eq!(fs::read_dir(index(&data, Identity::Cli)).unwrap().count(), 3);
    assert_eq!(fs::read_dir(index(&data, Identity::Mcp)).unwrap().count(), 1);

    // A tab opening names the created key. This node has no approved session
    // grant, so the valid action reaches the human signing handoff.
    let account = {
        let key = HybridSecretKey::from_seeds(&[30; 32], &[2; 32]).unwrap();
        let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
        hash_text(h(HashContext::Account, &rule.encode_to_vec()))
    };
    let mut open = vec![36];
    [0x31u8; 32].encode(&mut open);
    5_000_000u128.encode(&mut open);
    11u64.encode(&mut open);
    BoundedBytes::<4096>::new(keys[2].clone())
        .unwrap()
        .encode(&mut open);
    let at = point(head.network, head.height, head.block_id);
    let submit = json!({"at":at,"sender":account,"lane":1,"nonce":"0",
        "max_base_fee":"1","tip":"0","unit_limit":"1500000",
        "valid_until":(head.height + 1).to_string(),"sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":account,"key_id":0,"fee_cap":"100000000",
            "spend_cap":"100000000","expiry":"10000","requests":40}});
    let action = URL_SAFE_NO_PAD.encode(open);
    let input = json!({"submit":submit,"action":action});
    let submit_arg = submit.to_string();
    let args = ["--submit", submit_arg.as_str(), "--action", action.as_str()];
    let response = clients.http(OPEN, &input, 403);
    assert_eq!(response["error"]["code"], "human-action-required", "{response}");
    assert_eq!(clients.cli(OPEN, &args, 3), response, "CLI {OPEN}");
    assert_eq!(clients.tool(OPEN, &input), response, "MCP {OPEN}");

    // Without the grant neither client creates a key.
    clients.refused(&[(CREATE, &[], json!({}))]);
    assert_eq!(fs::read_dir(index(&data, Identity::Cli)).unwrap().count(), 3);
    assert_eq!(fs::read_dir(index(&data, Identity::Mcp)).unwrap().count(), 1);
    Outcome::Passed
}
