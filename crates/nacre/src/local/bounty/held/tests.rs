//! Bounty open, reveal and settle signed by the approved node-held
//! session key. Each request goes through the daemon binding, the CLI and
//! MCP (on Unix), and a handle outside the scope is denied first.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Encode, List, SortedSet};
use nacre_crypto::{Net, SigningMessage, SigningPurpose};
use nacre_ledger::{
    AssetLimit, BountySequence, BountyTerms, BountyTest, LedgerKey, LedgerLeaf, Outcome,
    SessionGrant,
};
use nacre_order::node::{At, Select};
use serde_json::{Value, json};

use super::*;
use crate::local::{
    daemon::tests::payment::{Funded, funded_with_price},
    human_tx::{
        op39::tests::{Bindings, Party, empty_block, fund, head, key, land_queued, signed, tx},
        op40::tests::{at_json, budget, code, hex, install, write_session_file},
        pending, signed_tx,
    },
    launcher::Launcher,
};

const OPERATIONS: [&str; 3] = ["bounty/open", "bounty/reveal", "bounty/settle"];
/// The day limit of every installed key in NACRE base units.
const LIMIT: u128 = 5_000_000;
/// Seeds of the one key whose secret the node holds intact.
const HELD: u8 = 71;

/// Approve both client principals ("operator" for the daemon and CLI,
/// "assistant" for MCP) on each listed key of `account`, with the approval
/// expiry given per key. A third principal holds the only approval for
/// `other`'s key 0.
fn approve(launcher: &Launcher, net: Net, account: Hash, keys: &[(u32, u64)], other: Hash) {
    let mut grants = Vec::new();
    let mut id = 1u8;
    let mut row = |principal: &str, account: Hash, key_id: u32, expiry: u64| {
        let grant = [id; 32];
        grants.push(
            json!({"principal":principal,"network":net.network_id(),"fork":net.fork_id(),
            "account":account,"key_id":key_id,"grant":grant,"requests":100,
            "fees":10_000_000u64,"spend":10_000_000u64,"expiry":expiry}),
        );
        id += 1;
    };
    for &(key_id, expiry) in keys {
        for principal in ["operator", "assistant"] {
            row(principal, account, key_id, expiry);
        }
    }
    row("observer", other, 0, 10_000);
    let policy = json!({"version":1,"grants":grants}).to_string();
    write_session_file(launcher, "policy.json", policy.as_bytes(), true);
}

/// The node's copy of a session key's seeds. `intact: false` stores 63
/// bytes, which the node can never turn into a key: a request that reads it
/// fails `unverified`, so any other refusal came before the key was read.
fn hold(launcher: &Launcher, account: Hash, key_id: u32, seed: u8, intact: bool) {
    let mut bytes = vec![seed; 32];
    bytes.extend(vec![2u8; if intact { 32 } else { 31 }]);
    let name = format!("key-{}-{key_id}.seed", hex(account));
    write_session_file(launcher, &name, &bytes, false);
}

fn grant(
    seed: u8,
    actions: u64,
    recipients: Option<Vec<Hash>>,
    lane: u16,
    expiry: u64,
) -> SessionGrant {
    SessionGrant {
        key: Box::new(key(seed).public_key().unwrap()),
        co_key: None,
        expiry_height: expiry,
        max_per_day: List::new(vec![AssetLimit {
            asset: NACRE,
            limit: LIMIT,
        }])
        .unwrap(),
        recipients: recipients.map(|list| SortedSet::new(list).unwrap()),
        actions,
        lane,
        calls: SortedSet::new(Vec::new()).unwrap(),
    }
}

/// One filing without a sender proof at `at`.
fn filing(at: At, account: Hash, lane: u16, nonce: u64, key_id: u32, action: &[u8]) -> Value {
    json!({
        "submit":{"at":at_json(at),"sender":hex(account),"lane":lane,"nonce":nonce.to_string(),
            "max_base_fee":"1","tip":"0","unit_limit":"600000","valid_until":"10000",
            "sponsor":null,"payer_proof":null,"memo":"","budget":budget(account, key_id, 10_000)},
        "action":URL_SAFE_NO_PAD.encode(action),
    })
}

fn test() -> BountyTest {
    BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    )
}

/// Terms for an opening at the next height `next`: the earliest tag
/// deadline and the last reveal.
fn terms(next: u64) -> BountyTerms {
    BountyTerms {
        amount: 10,
        test_commitment: test().hash(),
        test_cost_units: 1,
        min_gain: 1,
        open_until: next + 18,
        reveal_by: next + 18 + 16,
    }
}

fn open(terms: BountyTerms) -> Vec<u8> {
    let mut action = vec![22];
    terms.encode(&mut action);
    action
}

fn reveal(id: Hash) -> Vec<u8> {
    let mut action = vec![23];
    id.encode(&mut action);
    test().encode(&mut action);
    action
}

fn settle(id: Hash) -> Vec<u8> {
    let mut action = vec![24];
    id.encode(&mut action);
    action
}

/// The space 7 ID of the bounty that the first action of Tx `id` opened.
fn bounty_id(id: &Value) -> Hash {
    let tx = *blake3::Hash::from_hex(id.as_str().unwrap())
        .unwrap()
        .as_bytes();
    nacre_state::object_id(&tx, 0, 0, 7)
}

fn queued(bindings: &Bindings) -> Vec<Vec<u8>> {
    bindings.node(|node, data| {
        let pin = node.0.read(Select::Head).unwrap();
        pending(data, &pin).unwrap().payments
    })
}

fn preview_fixture() -> (
    crate::local::fixture_daemon::fixture::TempTree,
    Bindings,
    At,
    Hash,
    Hash,
) {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(Some(64));
    let mut owner = Party::from_funded(sender);
    let payout = sponsor.1.account;
    approve(&launcher, net, owner.account, &[(0, 10_000)], payout);
    hold(&launcher, owner.account, 0, HELD, false);
    let bindings = Bindings::open(
        launcher,
        node,
        lock,
        net,
        &["wallet/send", "wallet/actions", "bounty/open"],
    );
    bindings.node(|node, _| fund(node, owner.account, 3_000_000));
    install(
        &bindings,
        net,
        &mut owner,
        payout,
        grant(HELD, 1 | (1 << 22), None, 1, 10_000),
        key(HELD),
    );
    let at = bindings.node(|node, _| head(node));
    (_tree, bindings, at, owner.account, payout)
}

#[test]
fn browser_preview_never_calls_signer() {
    let (_tree, bindings, at, owner, payout) = preview_fixture();
    let browser = bindings.browser(&["wallet/send", "bounty/open"]);
    for (operation, action) in [
        (
            "wallet/send",
            crate::local::human_tx::op39::tests::transfer(payout, NACRE, 1),
        ),
        ("bounty/open", open(terms(at.height + 1))),
    ] {
        let body = filing(at, owner, 1, 0, 0, &action);
        let review = bindings.browser_call(&browser, operation, &body, None);
        let reply: Value = serde_json::from_slice(&review.body).unwrap();
        assert_eq!(
            code(&reply),
            "human-action-required",
            "{operation}: {reply}"
        );
        let (header, consent) = review.header.expect("unsigned request opens a review");
        assert_eq!(header, "X-Nacre-Consent");
        assert!(queued(&bindings).is_empty());

        // The deliberately incomplete key makes a signing attempt fail.
        // Only the confirmed request reaches that key.
        let confirmed = bindings.browser_call(&browser, operation, &body, Some(&consent));
        let reply: Value = serde_json::from_slice(&confirmed.body).unwrap();
        assert_eq!(code(&reply), "unverified", "{operation}: {reply}");
        assert!(queued(&bindings).is_empty());
    }
}

#[test]
fn nested_action_uses_strictest_role() {
    let (_tree, bindings, at, owner, payout) = preview_fixture();
    let transfer = crate::local::human_tx::op39::tests::transfer(payout, NACRE, 1);
    let mut escrow_release = vec![14];
    [6u8; 32].encode(&mut escrow_release);
    let browser = bindings.browser(&["wallet/actions"]);
    for actions in [[&transfer, &escrow_release], [&escrow_release, &transfer]] {
        let filing = filing(at, owner, 1, 0, 0, &transfer);
        let body = json!({"submit":filing["submit"], "actions":actions.map(|action| URL_SAFE_NO_PAD.encode(action))});
        let review = bindings.browser_call(&browser, "wallet/actions", &body, None);
        let reply: Value = serde_json::from_slice(&review.body).unwrap();
        assert_eq!(code(&reply), "human-action-required");
        assert!(
            review.header.is_none(),
            "a human-only member prevents a session review"
        );
        assert!(queued(&bindings).is_empty());
    }
}

#[tokio::test]
async fn session_status_uses_head_for_local_expiry_and_next_for_chain_expiry() {
    const STATUS: &str = "wallet/session-status";
    let Funded {
        _tree,
        launcher,
        mut node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(Some(64));
    let mut owner = Party::from_funded(sender);
    let payout = sponsor.1.account;
    fund(&mut node, owner.account, 4_000_000);
    let expiry = head(&node).height + 3;
    approve(
        &launcher,
        net,
        owner.account,
        &[(0, expiry), (1, 10_000)],
        payout,
    );
    let bindings = Bindings::open(launcher, node, lock, net, &[STATUS]);
    for (lane, chain_expiry) in [(1, 10_000), (2, expiry)] {
        let seed = HELD + lane as u8;
        install(
            &bindings,
            net,
            &mut owner,
            payout,
            grant(seed, 1 << 22, None, lane, chain_expiry),
            key(seed),
        );
    }
    let status = |key_id| {
        let reply = bindings.http_call(
            STATUS,
            &json!({"session":{"account":hex(owner.account),"key_id":key_id}}),
        );
        assert_eq!(reply["ok"], true, "{reply}");
        reply["data"]["session"].clone()
    };
    assert_eq!(bindings.node(|node, _| head(node).height), expiry - 1);
    let local = status(0);
    assert_eq!(local["active"], true);
    assert_eq!(local["requests_remaining"], 100);
    assert_eq!(local["fee_remaining"], "10000000");
    assert_eq!(local["spend_remaining"], "10000000");
    assert_eq!(local["assets"][0]["period_remaining"], LIMIT.to_string());
    let chain = status(1);
    assert_eq!(chain["active"], false);
    assert_eq!(chain["requests_remaining"], 0);

    bindings.node(|node, _| empty_block(node, payout));
    let local = status(0);
    assert_eq!(local["active"], false);
    assert_eq!(local["requests_remaining"], 0);
}

/// Open, reveal and settle through every client with the node-held key.
/// The node signs one exact session Tx per filing, bound to the sender,
/// its lane and nonce, the action and the checked parent, and it lands.
#[tokio::test]
async fn held_key_files_open_reveal_settle() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(Some(64));
    let mut owner = Party::from_funded(sender);
    let payout = Party::from_funded(sponsor).account;
    approve(&launcher, net, owner.account, &[(0, 10_000)], payout);
    hold(&launcher, owner.account, 0, HELD, true);
    let mut bindings = Bindings::open(launcher, node, lock, net, &OPERATIONS);
    bindings.node(|node, _| fund(node, owner.account, 3_000_000));
    let agent = install(
        &bindings,
        net,
        &mut owner,
        payout,
        grant(HELD, (1 << 22) | (1 << 23) | (1 << 24), None, 1, 10_000),
        key(HELD),
    );
    assert_eq!(agent.key_id, 0);
    let land = |bindings: &Bindings, id: &Value| {
        let receipts = bindings.node(|node, data| land_queued(node, data, payout));
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].outcome, Outcome::Success);
        assert_eq!(json!(hex(receipts[0].tx_id)), *id);
    };

    let at = bindings.node(|node, _| head(node));
    let terms = terms(at.height + 1);
    let action = open(terms);
    let input = filing(at, owner.account, 1, 0, 0, &action);
    let reply = bindings.call("bounty/open", input.clone()).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let tx = reply["data"]["id"].clone();
    // Every client got the same signed copy.
    let copies = queued(&bindings);
    assert_eq!(copies.len(), 1, "one signed form for all clients");
    bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
        let signed = signed_tx(&copies[0], policy).unwrap();
        let unsigned = UnsignedTx::read(signed.core, policy).unwrap();
        let sender = unsigned.sender();
        assert_eq!(sender.signer, Signer::Session { key_id: 0 });
        assert_eq!(
            (
                sender.participant.account,
                sender.participant.lane,
                sender.participant.nonce
            ),
            (owner.account, 1, 0)
        );
        assert!(sender.participant.initial.is_none());
        assert_eq!(unsigned.tags(), [22]);
        // The node signed exactly the 08-order core of the request.
        let value =
            crate::local::codec::decode_document(input.to_string().as_bytes(), "JSON").unwrap();
        let expected = Submission::read(&value)
            .unwrap()
            .core(net, Signer::Session { key_id: 0 }, None, policy)
            .unwrap();
        assert_eq!(signed.core, expected.as_slice());
        assert_eq!(json!(hex(h(HashContext::Tx, signed.core))), tx);
    });
    land(&bindings, &tx);
    let id = bounty_id(&tx);
    let opened = bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let ledger = pin.ledger().ledger();
        let record = ledger.bounty(id).unwrap().expect("the opened bounty");
        assert_eq!((record.creator, record.terms), (owner.account, terms));
        // The ring holds the escrow and the deposit, and the actual fee.
        let entry = ledger.session(owner.account, 0).unwrap().unwrap();
        LIMIT - entry.remaining(pin.at().height, NACRE).unwrap()
    });
    assert!(opened > terms.amount, "{opened}");

    // The test can be shown only after the tag deadline: the preview of the
    // signed reveal fails before it, and nothing is queued.
    let early = filing(
        bindings.node(|node, _| head(node)),
        owner.account,
        1,
        1,
        0,
        &reveal(id),
    );
    assert_eq!(
        code(&bindings.call("bounty/reveal", early).await),
        "invalid-argument"
    );
    assert!(queued(&bindings).is_empty());
    bindings.node(|node, _| {
        while head(node).height < terms.open_until {
            empty_block(node, payout);
        }
    });
    let at = bindings.node(|node, _| head(node));
    let reply = bindings
        .call(
            "bounty/reveal",
            filing(at, owner.account, 1, 1, 0, &reveal(id)),
        )
        .await;
    assert_eq!(reply["ok"], true, "{reply}");
    land(&bindings, &reply["data"]["id"]);

    let at = bindings.node(|node, _| head(node));
    let reply = bindings
        .call(
            "bounty/settle",
            filing(at, owner.account, 1, 2, 0, &settle(id)),
        )
        .await;
    assert_eq!(reply["ok"], true, "{reply}");
    land(&bindings, &reply["data"]["id"]);
    bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        let ledger = pin.ledger().ledger();
        assert_eq!(ledger.bounty(id).unwrap(), None);
        let Some(LedgerLeaf::BountyFact(fact)) = ledger.get(&LedgerKey::BountyFact(id)).unwrap()
        else {
            panic!("expected the checked settlement");
        };
        // No edit was tagged: the creator gets the escrow back.
        assert_eq!(fact.refund, terms.amount);
        assert!(fact.revealed);
    });
}

/// Every refusal of a key outside its grant, of another principal's
/// account and of a stale parent comes before the node reads a key, and
/// nothing is queued.
#[tokio::test]
async fn held_key_refuses_before_signing() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(Some(64));
    let mut owner = Party::from_funded(sender);
    let mut payer = Party::from_funded(sponsor);
    let payout = payer.account;
    let outsider = Party::new(key(73)).account;
    // Key 2 is approved until height 1 only and never installed.
    approve(
        &launcher,
        net,
        owner.account,
        &[(0, 10_000), (1, 10_000), (2, 1)],
        payout,
    );
    hold(&launcher, owner.account, 0, HELD, true);
    hold(&launcher, owner.account, 1, 72, false);
    hold(&launcher, owner.account, 2, 74, false);
    hold(&launcher, payout, 0, 75, false);
    let mut bindings = Bindings::open(launcher, node, lock, net, &OPERATIONS);
    bindings.node(|node, _| {
        fund(node, owner.account, 3_000_000);
        fund(node, payer.account, 1_000_000);
    });
    // Another account opens a bounty with its main key: its creator is a
    // payee of any settlement.
    let foreign = bindings.node(|node, _| {
        let next = head(node).height + 1;
        let core = tx(
            net,
            payer.participant(),
            Signer::Master,
            None,
            &[open(terms(next))],
            10_000,
        );
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
        let signed = signed(&core, payer.secret.sign(&message).unwrap());
        let parent = head(node).block_id;
        let block = node.0.fixture_payment(parent, payout, &[signed]).unwrap();
        node.0.stage(block).unwrap();
        node.0.follow([]).unwrap();
        let id = nacre_state::object_id(&h(HashContext::Tx, &core), 0, 0, 7);
        let pin = node.0.read(Select::Head).unwrap();
        let record = pin.ledger().ledger().bounty(id).unwrap();
        assert_eq!(record.map(|record| record.creator), Some(payer.account));
        id
    });
    payer.landed();
    install(
        &bindings,
        net,
        &mut owner,
        payout,
        grant(HELD, (1 << 22) | (1 << 23) | (1 << 24), None, 1, 10_000),
        key(HELD),
    );
    // Key 1 may open and settle but pays only `outsider` (and itself), has
    // no bit 23, uses lane 2 and expires soon.
    let expiry = bindings.node(|node, _| head(node).height) + 6;
    let narrow = install(
        &bindings,
        net,
        &mut owner,
        payout,
        grant(72, (1 << 22) | (1 << 24), Some(vec![outsider]), 2, expiry),
        key(72),
    );
    assert_eq!(narrow.key_id, 1);
    let at = bindings.node(|node, _| head(node));
    let opening = open(terms(at.height + 1));
    let absent = [9; 32];
    let mut stale = filing(at, owner.account, 1, 0, 0, &opening);
    stale["submit"]["at"]["block_id"] = json!(hex([0; 32]));
    let mut budgeted = filing(at, owner.account, 1, 0, 0, &opening);
    budgeted["submit"]["budget"] = budget(payout, 0, 10_000);
    let mut lapsed = filing(at, owner.account, 1, 0, 0, &opening);
    lapsed["submit"]["budget"] = budget(owner.account, 0, at.height);
    let mut rich = terms(at.height + 1);
    rich.amount = LIMIT;
    let cases = [
        // Not the checked parent.
        ("bounty/open", stale, "stale-reference"),
        // Another principal's account: only "observer" may sign for it,
        // and its key is never read.
        (
            "bounty/open",
            filing(at, payout, 0, 0, 0, &opening),
            "human-action-required",
        ),
        // A budget naming another account than the sender.
        ("bounty/open", budgeted, "permission-denied"),
        // An expired approval, and an expired requested budget.
        (
            "bounty/open",
            filing(at, owner.account, 3, 0, 2, &opening),
            "expired",
        ),
        ("bounty/open", lapsed, "expired"),
        // Outside the installed grant of key 1: an opening needs
        // unrestricted recipients, a reveal bit 23, every filing its lane,
        // and a settlement may pay only listed recipients.
        (
            "bounty/open",
            filing(at, owner.account, 2, 0, 1, &opening),
            "permission-denied",
        ),
        (
            "bounty/reveal",
            filing(at, owner.account, 2, 0, 1, &reveal(absent)),
            "permission-denied",
        ),
        (
            "bounty/settle",
            filing(at, owner.account, 1, 0, 1, &settle(foreign)),
            "permission-denied",
        ),
        (
            "bounty/settle",
            filing(at, owner.account, 2, 0, 1, &settle(foreign)),
            "permission-denied",
        ),
        // The lane's next nonce is 0.
        (
            "bounty/open",
            filing(at, owner.account, 1, 1, 0, &opening),
            "stale-reference",
        ),
        // Key 0 reveals an unknown bounty.
        (
            "bounty/reveal",
            filing(at, owner.account, 1, 0, 0, &reveal(absent)),
            "not-found",
        ),
        // An opening on key 0 that its day limit cannot fund.
        (
            "bounty/open",
            filing(at, owner.account, 1, 0, 0, &open(rich)),
            "limit-exceeded",
        ),
    ];
    for (operation, input, expected) in cases {
        let reply = bindings.call(operation, input.clone()).await;
        assert_eq!(code(&reply), expected, "{operation} {input}: {reply}");
    }
    assert!(queued(&bindings).is_empty(), "no refused filing is queued");

    // The refusals left key 0 usable at the same nonce.
    let reply = bindings
        .call("bounty/open", filing(at, owner.account, 1, 0, 0, &opening))
        .await;
    assert_eq!(reply["ok"], true, "{reply}");
    bindings.node(|node, data| land_queued(node, data, payout));

    // Past its installed expiry key 1 refuses as expired.
    bindings.node(|node, _| {
        while head(node).height + 1 < expiry {
            empty_block(node, payout);
        }
    });
    let at = bindings.node(|node, _| head(node));
    let reply = bindings
        .call(
            "bounty/settle",
            filing(at, owner.account, 2, 0, 1, &settle(foreign)),
        )
        .await;
    assert_eq!(code(&reply), "expired", "{reply}");
    assert!(queued(&bindings).is_empty());
}

#[test]
fn settlement_payees_follow_the_reveal() {
    let author = |seed| [seed; 32];
    let tag = |seed| nacre_ledger::BountyTag {
        height: 1,
        position: 0,
        commit: [0; 32],
        author: author(seed),
        before: [0; 32],
        after: [0; 32],
        rules: [0; 32],
    };
    let mut record = BountyRecord {
        depositor: author(1),
        rate: 1,
        deposit: 1,
        creator: author(1),
        terms: terms(1),
        tags: List::new(vec![]).unwrap(),
        revealed: false,
        gains: List::new(vec![]).unwrap(),
    };
    assert_eq!(payees(&record), [author(1)], "an untagged refund");
    record.tags = List::new(vec![tag(2), tag(3)]).unwrap();
    assert_eq!(
        payees(&record),
        [author(2), author(3)],
        "every tag unrevealed"
    );
    record.revealed = true;
    record.gains = List::new(vec![0, 1]).unwrap();
    assert_eq!(payees(&record), [author(3)], "only a gain of min_gain");
    record.gains = List::new(vec![-5, 0]).unwrap();
    assert_eq!(payees(&record), [author(1)], "no gain refunds the creator");
}
