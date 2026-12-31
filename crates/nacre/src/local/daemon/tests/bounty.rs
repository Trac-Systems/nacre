use nacre_codec::{Encode, Hash};
use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
use nacre_ledger::Proof;

use super::*;
// The foreground bounty test drives the launcher's Unix socket test streams
// (and writes the training policy with Unix modes). A Windows run uses the
// shared helpers below.
#[cfg(unix)]
use {
    super::payment::{Funded, core_with_limit, funded_with_price},
    crate::local::{
        human_tx::{Submission, hex, pending},
        training_host::TrainingHost,
    },
    base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD},
    nacre_codec::{HashContext, List, SortedSet, h},
    nacre_ledger::{
        AssetLimit, AuthorityAction, BountySequence, BountyTerms, BountyTest, LedgerKey,
        LedgerLeaf, Outcome, SessionGrant, Signer,
    },
};

pub(super) fn proof(key: &HybridSecretKey, net: Net, core: &[u8]) -> Vec<u8> {
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, core).unwrap();
    Proof::new(vec![key.sign(&message).unwrap()])
        .unwrap()
        .encode_to_vec()
}

pub(super) fn publish(node: &mut Node, payout: Hash, transactions: &[Vec<u8>]) {
    let parent = node.checked_head().unwrap().block_id;
    let input = node
        .0
        .fixture_payment(parent, payout, transactions)
        .unwrap();
    let id = node.0.stage(input).unwrap();
    node.0.follow([]).unwrap();
    assert_eq!(node.checked_head().unwrap().block_id, id);
}

#[cfg(unix)]
#[test]
fn bounty_funding_includes_next_opening_proposal_deposit() {
    use nacre_ledger::{Account, AuthRule};

    let (_tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    let (bundle, _) = super::grant_fixture::short_definition_with(
        path,
        &[(6, "InitialTarget", 1), (6, "Floor", 1)],
    );
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    super::signal_window::stage_dependencies(&node, path, &bundle);
    let proposer = HybridSecretKey::from_seeds(&[59; 32], &[60; 32]).unwrap();
    let auth = AuthRule::Single(Box::new(proposer.public_key().unwrap()));
    let account = h(HashContext::Account, &auth.encode_to_vec());
    let mut balance = Account::with_balance(50_000_000_000);
    balance.auth = Some(auth);
    let payout = [72; 32];
    node.0.fixture_advance(1, payout).unwrap();
    node.0
        .fixture_fund_published_accounts([(account, balance)])
        .unwrap();
    let proposal = node
        .0
        .fixture_upgrade_proposal(&bundle.rules, "Bounty funding", 0, 6049, 8065)
        .unwrap();
    let mut action = vec![50];
    proposal.encode(&mut action);
    node.0
        .fixture_post_actions(payout, &proposer, &[action])
        .unwrap();
    node.0.fixture_signal_clock(6049, &[]).unwrap();
    node.0.fixture_signal_clock(8064, &[(1, 100)]).unwrap();
    let id = proposal.hash();
    node.0.fixture_compact_upgrade_delay(id).unwrap();
    node.0.fixture_advance(3, payout).unwrap();

    let pin = node.0.read(Select::Head).unwrap();
    let entry = pin.ledger().ledger().proposal(id).unwrap().unwrap();
    assert_eq!(entry.principal, 0);
    assert!(entry.deposit > 0);
    let ordinary_balance = pin
        .ledger()
        .transaction_opening()
        .unwrap()
        .0
        .spendable(account)
        .unwrap();
    let opening_balance = ordinary_balance + entry.deposit;
    assert_eq!(
        pin.transaction_opening()
            .unwrap()
            .0
            .spendable(account)
            .unwrap(),
        opening_balance
    );
    assert_eq!(
        crate::local::bounty::funded(&pin, account, opening_balance - 1, 1),
        Ok(())
    );
    assert_eq!(
        crate::local::bounty::funded(&pin, account, opening_balance, 1),
        Err(Code::InsufficientFunds)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn bounty_500_foreground_bindings() {
    eprintln!("checking the funded fixture");
    let Funded {
        _tree,
        mut launcher,
        mut node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(true);
    let account = sender.1.account;
    let payout = sponsor.1.account;
    let session = HybridSecretKey::from_seeds(&[19; 32], &[20; 32]).unwrap();
    let grant = SessionGrant {
        key: Box::new(session.public_key().unwrap()),
        co_key: None,
        expiry_height: 300,
        max_per_day: List::new(vec![AssetLimit {
            asset: [0; 32],
            limit: 10_000_000,
        }])
        .unwrap(),
        recipients: None,
        actions: (1 << 22) | (1 << 23) | (1 << 24),
        lane: 1,
        calls: SortedSet::new(Vec::new()).unwrap(),
    };
    let add = core_with_limit(
        net,
        sender.1,
        None,
        &AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec(),
        1_000_000,
    );
    let mut signed = 1u16.encode_to_vec();
    signed.extend_from_slice(&add);
    signed.extend_from_slice(&proof(&sender.0, net, &add));
    signed.push(0);
    publish(&mut node, payout, &[signed]);

    {
        let pin = node.0.read(Select::Head).unwrap();
        assert_eq!(pin.receipts()[0].outcome, Outcome::Success, "session grant");
        assert!(pin.ledger().ledger().session(account, 0).unwrap().is_some());
    }
    eprintln!("session key installed");
    let operations = [
        "bounty/list",
        "bounty/show",
        "bounty/open",
        "bounty/reveal",
        "bounty/settle",
    ];
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":[
            {"client":"cli","principal":"operator","network":net.network_id(),"fork":net.fork_id(),"operations":operations},
            {"client":"mcp","principal":"operator","network":net.network_id(),"fork":net.fork_id(),"operations":operations}
        ]}).to_string().as_bytes(),
    ).unwrap();
    private::replace(
        launcher.config(),
        "mcp.json",
        json!({"version":1,"principal":"operator","network":net.network_id(),"fork":net.fork_id()})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let mut mcp = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let data = launcher.root(RootKind::Data).unwrap();
    let mut policy = json!({
        "version":1, "grants":[{"principal":"operator","network":net.network_id(),"fork":net.fork_id(),
        "account":account,"requests":20,"expiry":200,"fees":10000000,"device_millis":1,
        "bounty":{"key_id":0,"requests":20,"expiry":200,"fees":10000000,"spend":10000000}}]
    });
    policy["payout"] = json!(payout);
    policy["grants"][0]["work"] = json!(([31u8; 32]));
    policy["grants"][0]["filing"] = json!(([32u8; 32]));
    policy["grants"][0]["bounty"]["id"] = json!(([33u8; 32]));
    fs::create_dir(launcher.data_path().join("training")).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(
        launcher.data_path().join("training"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    private::replace(
        &data.open_dir("training").unwrap(),
        "policy.json",
        policy.to_string().as_bytes(),
    )
    .unwrap();
    node.13 = TrainingHost::open(data).unwrap();
    let mut journal = Journal::open(data).unwrap();
    node.13.provision(&mut journal, net).unwrap();
    let auth = Auth::start_locked(data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(auth, journal, node, Hosting::Standalone);
    let streams = |launcher: &mut Launcher| {
        let (attach, first) = UnixStream::pair().unwrap();
        let (request, second) = UnixStream::pair().unwrap();
        launcher.use_test_streams([attach, request]);
        async {
            let one = |stream| async {
                let peer = crate::local::auth::Peer::from_host_unix(&stream).unwrap();
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    connection::serve_one(&admission, stream, "localhost", Some(peer)),
                )
                .await
                .expect("fixture transport did not finish");
            };
            tokio::join!(one(first), one(second));
        }
    };
    let test = BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let head = admission
        .update(|_, node| node.checked_head().unwrap().height)
        .unwrap();
    let terms = BountyTerms {
        amount: 10,
        test_commitment: test.hash(),
        test_cost_units: 1,
        min_gain: 1,
        open_until: head + 1 + 18,
        reveal_by: head + 1 + 18 + 16,
    };
    let request = |action: Vec<u8>, nonce: u64| {
        let (at, policy) = admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                (
                    pin.at(),
                    nacre_ledger::AuthorityPolicy::from_table(pin.parameters()).unwrap(),
                )
            })
            .unwrap();
        let mut input = json!({
            "submit": {"at":json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),"block_id":hex(at.block_id)}),
                "sender":hex(account),"lane":1,"nonce":nonce.to_string(),"max_base_fee":"1","tip":"7",
                "unit_limit":"1000000","valid_until":"120","sponsor":null,"payer_proof":null,"memo":"",
                "budget":{"account":hex(account),"key_id":0,"fee_cap":"10000000","spend_cap":"10000000",
                          "expiry":"200","requests":20}},
            "action": URL_SAFE_NO_PAD.encode(&action),
        });
        let value =
            crate::local::codec::decode_document(input.to_string().as_bytes(), "JSON").unwrap();
        let core = Submission::read(&value)
            .unwrap()
            .core(net, Signer::Session { key_id: 0 }, None, policy)
            .unwrap();
        let id = h(HashContext::Tx, &core);
        input["sender_proof"] = json!(URL_SAFE_NO_PAD.encode(proof(&session, net, &core)));
        (input, id)
    };
    let mine = |id| {
        admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                let queued = pending(&node.2, &pin).unwrap().payments;
                assert_eq!(queued.len(), 1);
                publish(node, payout, &queued);
                let pin = node.0.read(Select::Head).unwrap();
                assert_eq!(pin.receipts()[0].tx_id, id);
                assert_eq!(pin.receipts()[0].outcome, Outcome::Success);
            })
            .unwrap();
    };
    let mut action = vec![22];
    terms.encode(&mut action);
    eprintln!("filing the opening through the CLI binding");
    let (input, tx) = request(action, 0);
    let codec = OperationCodec::new("bounty/open").unwrap();
    let raw = input.to_string();
    let value = codec
        .decode_request(raw.as_bytes())
        .expect("bounty request codec");
    admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let policy = nacre_ledger::AuthorityPolicy::from_table(pin.parameters()).unwrap();
            let fields = Submission::read(&value).expect("bounty submission fields");
            let core = fields
                .core(net, Signer::Session { key_id: 0 }, None, policy)
                .unwrap();
            let signed = fields
                .signed(&core, &proof(&session, net, &core), policy)
                .unwrap();
            let tx = crate::local::human_tx::signed_tx(&signed, policy).unwrap();
            let (ledger, height) = pin.ledger().transaction_opening().unwrap();
            tx.request(net, pin.ledger().state().base_rate)
                .prepare_inclusion(&ledger, height, policy)
                .expect("bounty signed inclusion");
            let template = node
                .0
                .prepare_transaction_block(
                    pin.snapshot(),
                    payout,
                    pin.next_training_block_time().unwrap(),
                    [],
                    [signed.as_slice()],
                )
                .expect("bounty block preview");
            assert_eq!(
                template.transactions.receipts.first().map(|r| r.outcome),
                Some(Outcome::Success),
                "{:?}",
                template.transactions
            );
        })
        .unwrap();
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::join!(
        launcher.request(&codec, raw.as_bytes(), Client::Cli),
        service
    );
    let value: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(value["data"]["id"], hex(tx), "{value}");
    mine(tx);
    let id = nacre_state::object_id(&tx, 0, 0, 7);

    // bounty/show is outside the unattended read allowlist: MCP reads it
    // only with the person's one-use decision (spec 16, Admission and launch).
    eprintln!("reading the checked bounty through MCP");
    let show = json!({"id":hex(id)});
    let service = streams(&mut mcp);
    let call = crate::local::mcp::call_once(mcp, "nacre_bounty_show", show.clone());
    let (reply, ()) = tokio::join!(call, service);
    assert_eq!(
        reply["structuredContent"]["error"]["code"], "human-action-required",
        "{reply}"
    );
    let (mcp, service) = super::harness::host_launcher(&admission, &launcher, 4);
    let call = crate::local::mcp::call_approved(mcp, "nacre_bounty_show", show);
    let (reply, ()) = tokio::join!(call, service);
    let shown = &reply["structuredContent"];
    assert_eq!(shown["ok"], true, "{reply}");
    let codec = OperationCodec::new("bounty/list").unwrap();
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::join!(
        launcher.request(&codec, br#"{"source":{"head":true}}"#, Client::Cli),
        service
    );
    let listed: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(listed["data"]["items"][0]["id"], hex(id), "{listed}");

    let mut action = vec![23];
    id.encode(&mut action);
    test.encode(&mut action);
    let (early, _) = request(action.clone(), 1);
    let codec = OperationCodec::new("bounty/reveal").unwrap();
    let raw = early.to_string();
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::join!(
        launcher.request(&codec, raw.as_bytes(), Client::Cli),
        service
    );
    let refused: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(refused["ok"], false, "{refused}");

    admission
        .update(|_, node| {
            while node.checked_head().unwrap().height < terms.open_until {
                publish(node, payout, &[]);
            }
        })
        .unwrap();
    let (request_reveal, reveal_id) = request(action, 1);
    let raw = request_reveal.to_string();
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::join!(
        launcher.request(&codec, raw.as_bytes(), Client::Cli),
        service
    );
    let value: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(value["data"]["id"], hex(reveal_id), "{value}");
    mine(reveal_id);

    let mut action = vec![24];
    id.encode(&mut action);
    let (input, settle_id) = request(action, 2);
    let codec = OperationCodec::new("bounty/settle").unwrap();
    let raw = input.to_string();
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::join!(
        launcher.request(&codec, raw.as_bytes(), Client::Cli),
        service
    );
    let value: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(value["data"]["id"], hex(settle_id), "{value}");
    mine(settle_id);
    admission
        .update(|_, node| {
            let pin = node.0.read(Select::Head).unwrap();
            let ledger = pin.ledger().ledger();
            assert_eq!(ledger.bounty(id).unwrap(), None);
            let Some(LedgerLeaf::BountyFact(fact)) =
                ledger.get(&LedgerKey::BountyFact(id)).unwrap()
            else {
                panic!("expected checked settlement");
            };
            assert_eq!(fact.refund, terms.amount);
            assert!(fact.revealed);
        })
        .unwrap();
}

#[cfg(unix)]
#[test]
fn bounty_history_reopens_a_same_block_reveal_and_settlement() {
    let Funded {
        _tree,
        mut node,
        net,
        sender,
        ..
    } = funded_with_price(true);
    let payout = sender.1.account;
    let test = BountyTest(
        List::new(vec![BountySequence {
            ids: List::new(vec![0; 129]).unwrap(),
            first: 1,
        }])
        .unwrap(),
    );
    let opened = node.checked_head().unwrap().height + 1;
    let terms = BountyTerms {
        amount: 10,
        test_commitment: test.hash(),
        test_cost_units: 1,
        min_gain: 1,
        open_until: opened + 18,
        reveal_by: opened + 34,
    };
    let sign = |action: &[u8], nonce| {
        let mut participant = sender.1.clone();
        participant.nonce = nonce;
        if nonce > 0 {
            participant.initial = None;
        }
        let core = core_with_limit(net, participant, None, action, 1_000_000);
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(&core);
        signed.extend_from_slice(&proof(&sender.0, net, &core));
        signed.push(0);
        (signed, h(HashContext::Tx, &core))
    };

    let mut action = vec![22];
    terms.encode(&mut action);
    let (signed, tx) = sign(&action, 0);
    publish(&mut node, payout, &[signed]);
    let id = nacre_state::object_id(&tx, 0, 0, 7);
    let opening = node.checked_head().unwrap();
    let pending = node
        .0
        .read(Select::Head)
        .unwrap()
        .bounty_history(id, &mut 0)
        .unwrap();
    assert_eq!(pending.opened, opening);
    assert_eq!(pending.terms, terms);
    assert_eq!((pending.trial_blocks, pending.window), (18, 16));
    assert_eq!(
        (pending.revealed_at, pending.settled, pending.refund),
        (None, None, None)
    );

    while node.checked_head().unwrap().height < terms.open_until {
        publish(&mut node, payout, &[]);
    }
    let before = node.checked_head().unwrap();
    let mut reveal = vec![23];
    id.encode(&mut reveal);
    test.encode(&mut reveal);
    let mut settle = vec![24];
    id.encode(&mut settle);
    publish(&mut node, payout, &[sign(&reveal, 1).0, sign(&settle, 2).0]);

    let pin = node.0.read(Select::Head).unwrap();
    assert_eq!(
        pin.receipts()
            .iter()
            .map(|row| row.outcome)
            .collect::<Vec<_>>(),
        vec![Outcome::Success; 2]
    );
    assert!(matches!(
        pin.bounty_history(id, &mut 0),
        Err(nacre_order::node::Failure::RateLimited)
    ));
    let settled = pin.bounty_history(id, &mut 1_048_576).unwrap();
    assert_eq!(settled.revealed_at, Some(pin.at()));
    assert_eq!(settled.settled, Some(pin.at()));
    assert_eq!(settled.refund, Some(terms.amount));
    assert!(settled.tags.is_empty());
    let earlier = node
        .0
        .read(Select::At(before))
        .unwrap()
        .bounty_history(id, &mut 0)
        .unwrap();
    assert_eq!(
        (earlier.revealed_at, earlier.settled, earlier.refund),
        (None, None, None)
    );
}
