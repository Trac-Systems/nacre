//! Reach the upgrade and bounty handlers through HTTP on both
//! listeners, the CLI and MCP on the real foreground daemon, with the same
//! envelope from every client.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, List};
use nacre_crypto::{HybridSecretKey, Net, SigningMessage, SigningPurpose};
use nacre_ledger::{BountySequence, BountyTerms, BountyTest, Proof};
use nacre_order::node::Check;
use serde_json::{Value, json};

use super::{
    Case, Key, Outcome,
    c22::{provision, publish_first},
    c30::{Call, check_owners},
    clients::Fixture,
    fixture::hash_text,
    foreground::{point, start},
    matrix::Clients,
};

const BOUNTIES: &str = "bounty/list";
const BOUNTY: &str = "bounty/show";
const OPEN: &str = "bounty/open";
const REVEAL: &str = "bounty/reveal";
const SETTLE: &str = "bounty/settle";
const FILING: &str = "exam/post-status";
const SIGNALS: &str = "upgrade/my-signals";
const PROPOSALS: &str = "upgrade/proposals";
const SET: &str = "upgrade/set-signals";
const PROPOSAL: &str = "upgrade/show";
const OWNERS: &[&str] = &[
    BOUNTIES, OPEN, REVEAL, SETTLE, BOUNTY, FILING, SIGNALS, PROPOSALS, SET, PROPOSAL,
];

pub(super) const CASES: &[Case] = &[Case {
    name: "checked_upgrade_and_bounty_owners",
    covers: &[
        Key::Operation(BOUNTIES),
        Key::Operation(OPEN),
        Key::Operation(REVEAL),
        Key::Operation(SETTLE),
        Key::Operation(BOUNTY),
        Key::Operation(FILING),
        Key::Operation(SIGNALS),
        Key::Operation(PROPOSALS),
        Key::Operation(SET),
        Key::Operation(PROPOSAL),
    ],
    run: checked_upgrade_and_bounty_owners,
}];

#[test]
#[ignore = "The interface coverage runner executes this case by default"]
fn checked_upgrade_and_bounty_owners_real_daemon() {
    let binaries = super::Binaries::build();
    let mut fixture = Fixture::new(&binaries);
    let status = checked_upgrade_and_bounty_owners(&mut fixture, &super::inventory());
    assert!(!matches!(status, Outcome::Failed));
    if matches!(status, Outcome::BindSkipped) {
        println!("Local listener bind denied for the upgrade and bounty owners");
    }
}

/// One session-signed bounty filing with a valid action and sender proof,
/// submitted at `at`.
fn filing(net: Net, at: &Value, action: &[u8]) -> Value {
    let account = hash_text([7; 32]);
    let key = HybridSecretKey::from_seeds(&[19; 32], &[20; 32]).unwrap();
    let mut core = 1u16.encode_to_vec();
    net.network_id().encode(&mut core);
    net.fork_id().encode(&mut core);
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
    let proof = Proof::new(vec![key.sign(&message).unwrap()]).unwrap();
    json!({
        "submit":{"at":at,"sender":account,"lane":1,"nonce":"0","max_base_fee":"1","tip":"7",
            "unit_limit":"1000000","valid_until":"120","sponsor":null,"payer_proof":null,"memo":"",
            "budget":{"account":account,"key_id":0,"fee_cap":"10000000","spend_cap":"10000000",
                      "expiry":"200","requests":20}},
        "action":URL_SAFE_NO_PAD.encode(action),
        "sender_proof":URL_SAFE_NO_PAD.encode(proof.encode_to_vec()),
    })
}

fn checked_upgrade_and_bounty_owners(fixture: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, OWNERS, true);
    let data = fixture.data();
    let genesis = provision(&data);
    let head = publish_first(&data, &genesis, Check::Sample);
    // Grant and attach scopes are sorted, as OWNERS is.
    let mut cli = OWNERS.to_vec();
    cli.push("chain/head");
    cli.sort_unstable();
    fixture.grants(&cli, OWNERS);
    let Some((_node, endpoints)) = start(fixture, head) else {
        return Outcome::BindSkipped;
    };
    let mut clients = Clients::new(fixture, endpoints, OWNERS);
    let mut same = |operation: &'static str, input: Value, status: u16| {
        let http = clients.http(operation, &input, status);
        let exit = if status == 200 { 0 } else { 3 };
        let cli = Call::new(operation, input.clone()).cli(fixture, exit);
        assert_eq!(cli, http, "CLI {operation}");
        assert_eq!(clients.tool(operation, &input), http, "MCP {operation}");
        http
    };
    let empty = json!({"ok":true,"data":{"items":[],"next_cursor":null}});
    let absent = hash_text([0; 32]);
    let account = hash_text([7; 32]);
    let at = point(head.network, head.height, head.block_id);
    let stale = point(head.network, head.height, [0; 32]);

    // The trace branch carries no proposal. A preference may only
    // name a votable proposal, and clearing it is accepted without a vote.
    assert_eq!(same(PROPOSALS, json!({"source":{"head":true}}), 200), empty);
    let missing = same(PROPOSAL, json!({"id":absent}), 404);
    assert_eq!(missing["error"]["code"], "not-found", "{missing}");
    let mask = json!({"ok":true,"data":0});
    assert_eq!(same(SIGNALS, json!({"account":account}), 200), mask);
    let refused = same(SET, json!({"account":account,"signals":1,"at":at}), 400);
    assert_eq!(refused["error"]["code"], "invalid-argument", "{refused}");
    assert_eq!(
        same(SET, json!({"account":account,"signals":0,"at":at}), 200),
        json!({"ok":true,"data":{"accepted":true}}),
    );
    assert_eq!(same(SIGNALS, json!({"account":account}), 200), mask);

    // No bounty or exam filing is open, and every filing names the
    // checked head before its session grant is consulted.
    assert_eq!(same(BOUNTIES, json!({"source":{"head":true}}), 200), empty);
    for operation in [BOUNTY, FILING] {
        let missing = same(operation, json!({"id":absent}), 404);
        assert_eq!(
            missing["error"]["code"], "not-found",
            "{operation}: {missing}"
        );
    }
    let net = Net::new(head.network, head.fork).unwrap();
    let test = BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let terms = BountyTerms {
        amount: 10,
        test_commitment: test.hash(),
        test_cost_units: 1,
        min_gain: 1,
        open_until: head.height + 19,
        reveal_by: head.height + 35,
    };
    let mut open = vec![22];
    terms.encode(&mut open);
    let mut reveal = vec![23];
    [5u8; 32].encode(&mut reveal);
    test.encode(&mut reveal);
    let mut settle = vec![24];
    [5u8; 32].encode(&mut settle);
    for (operation, action) in [(OPEN, open), (REVEAL, reveal), (SETTLE, settle)] {
        let refused = same(operation, filing(net, &stale, &action), 409);
        assert_eq!(
            refused["error"]["code"], "stale-reference",
            "{operation}: {refused}"
        );
        // Without a sender proof the node would sign with an
        // approved session key. Every client checks the named parent first.
        let mut held = filing(net, &stale, &action);
        held.as_object_mut().unwrap().remove("sender_proof");
        let refused = same(operation, held, 409);
        assert_eq!(
            refused["error"]["code"], "stale-reference",
            "{operation} without a sender proof: {refused}"
        );
    }
    Outcome::Passed
}
