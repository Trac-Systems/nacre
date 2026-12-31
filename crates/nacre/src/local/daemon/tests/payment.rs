use nacre_codec::{Encode, HashContext, h};
use nacre_crypto::HybridSecretKey;
use nacre_ledger::{AuthRule, AuthorityPolicy, Signer, TxParticipant, TxSender};

use super::*;

pub(in crate::local) struct Funded {
    pub(in crate::local) _tree: TempTree,
    pub(in crate::local) launcher: Launcher,
    pub(in crate::local) node: Node,
    pub(in crate::local) lock: crate::local::auth::DataLock,
    pub(in crate::local) net: Net,
    pub(in crate::local) sender: (HybridSecretKey, TxParticipant),
    pub(in crate::local) sponsor: (HybridSecretKey, TxParticipant),
}

fn party(seed: u8) -> (HybridSecretKey, TxParticipant) {
    let key = HybridSecretKey::from_seeds(&[seed; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let account = h(HashContext::Account, &rule.encode_to_vec());
    (
        key,
        TxParticipant {
            account,
            lane: 0,
            nonce: 0,
            initial: Some(rule),
        },
    )
}

pub(in crate::local) fn funded() -> Funded {
    funded_with_price(false)
}

/// `priced` pays every block to the sender over 48 heights for the storage
/// price tests. First-use deposits follow the parent rate: the fixtures sign
/// with a base fee cap of 1, so the rate stays at BaseInitial 1 and the
/// deposit is max(1, ceil(64 x 1 / 1000000)) = 1 per byte.
pub(in crate::local) fn funded_with_price(priced: bool) -> Funded {
    let (tree, launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    grant_fixture::short_definition(path);
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let at = node.checked_head().unwrap();
    let net = Net::new(at.network, at.fork).unwrap();
    let sender = party(1);
    let sponsor = party(3);
    let mut parent = at.block_id;
    for height in 1..=if priced { 48 } else { 64 } {
        let payout = if priced || height % 2 == 0 {
            sender.1.account
        } else {
            sponsor.1.account
        };
        parent = node.0.stage_fixture_payment(parent, payout).unwrap();
    }
    node.0.follow([]).unwrap();
    Funded {
        _tree: tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    }
}

pub(in crate::local) fn core(
    net: Net,
    sender: TxParticipant,
    sponsor: Option<TxParticipant>,
    action: &[u8],
) -> Vec<u8> {
    core_with_limit(net, sender, sponsor, action, 500_000)
}

pub(in crate::local) fn core_with_limit(
    net: Net,
    sender: TxParticipant,
    sponsor: Option<TxParticipant>,
    action: &[u8],
    unit_limit: u64,
) -> Vec<u8> {
    let policy = AuthorityPolicy::default();
    let mut tx = 1u16.encode_to_vec();
    net.network_id().encode(&mut tx);
    net.fork_id().encode(&mut tx);
    TxSender {
        participant: sender,
        signer: Signer::Master,
    }
    .encode_with_caps(policy.caps, &mut tx)
    .unwrap();
    1u128.encode(&mut tx);
    7u128.encode(&mut tx);
    unit_limit.encode(&mut tx);
    100u64.encode(&mut tx);
    sponsor.encode(&mut tx);
    tx.push(1);
    tx.extend_from_slice(action);
    tx.push(0);
    tx
}

pub(in crate::local) fn transfer() -> Vec<u8> {
    let mut action = vec![0];
    [11u8; 32].encode(&mut action);
    [0u8; 32].encode(&mut action);
    200_000u128.encode(&mut action);
    action
}

// The CLI and MCP halves drive the launcher's Unix socket test streams.
#[cfg(unix)]
#[tokio::test]
async fn estimate_gross_through_foreground_bindings() {
    let Funded {
        _tree,
        mut launcher,
        mut node,
        lock,
        net,
        sender,
        sponsor,
    } = funded();
    let operations = ["wallet/estimate-fee", "wallet/sponsor-estimate"];
    let grants = [("cli", "operator"), ("mcp", "assistant")].map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":net.network_id(),
            "fork":net.fork_id(),"operations":operations})
    });
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let mut mcp = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let tx = core(net, sender.1, Some(sponsor.1.clone()), &transfer());
    let pin = node.0.read(Select::Head).unwrap();
    let before = pin.ledger().ledger().root();
    let objects = node.7.publisher_mut();
    let input = |principal: &str, objects: &mut crate::local::objects::ObjectStore| {
        let reference = objects
            .scoped(principal, &pin, None)
            .publish("Tx", tx.len() as u64, &mut tx.as_slice())
            .unwrap();
        object([("tx", reference.into_value())])
    };
    let cli_input = OperationCodec::new(operations[0])
        .unwrap()
        .encode_request(&input("operator", objects))
        .unwrap();
    let mcp_input = OperationCodec::new(operations[1])
        .unwrap()
        .encode_request(&input("assistant", objects))
        .unwrap();
    let at = pin.at();
    let auth = Auth::start_locked(
        launcher.root(RootKind::Data).unwrap(),
        launcher.config().clone(),
        net,
        lock,
    )
    .unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(launcher.root(RootKind::Data).unwrap()).unwrap(),
        node,
        Hosting::Standalone,
    );
    let streams = |launcher: &mut Launcher| {
        let (attach, first) = UnixStream::pair().unwrap();
        let (request, second) = UnixStream::pair().unwrap();
        launcher.use_test_streams([attach, request]);
        async {
            let one = |stream| async {
                let peer = crate::local::auth::Peer::from_host_unix(&stream).unwrap();
                connection::serve_one(&admission, stream, "localhost", Some(peer)).await;
            };
            tokio::join!(one(first), one(second));
        }
    };
    let service = streams(&mut launcher);
    let codec = OperationCodec::new(operations[0]).unwrap();
    let (reply, ()) = tokio::join!(launcher.request(&codec, &cli_input, Client::Cli), service);
    let reply: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        reply["data"]["payer"],
        blake3::Hash::from_bytes(sponsor.1.account)
            .to_hex()
            .as_str()
    );
    assert_eq!(reply["data"]["reserve"], "500007");
    assert_eq!(reply["data"]["deposits"], "0");
    assert_eq!(reply["data"]["burn"], "0");
    assert_eq!(reply["data"]["at"]["height"], at.height.to_string());
    let service = streams(&mut mcp);
    let call = crate::local::mcp::call_once(
        mcp,
        "nacre_wallet_sponsor_estimate",
        serde_json::from_slice(&mcp_input).unwrap(),
    );
    let (mcp, ()) = tokio::join!(call, service);
    assert_eq!(
        mcp["structuredContent"]["error"]["code"],
        "human-action-required"
    );
    assert_eq!(
        admission
            .update(|_, node| node.0.read(Select::Head).unwrap().ledger().ledger().root())
            .unwrap(),
        before
    );
}

#[cfg(unix)]
#[tokio::test]
async fn sibling_payment_review_through_daemon_cli_and_mcp() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_codec::{ListProof, Reader};
    use nacre_crypto::{SigningMessage, SigningPurpose};
    use nacre_ledger::Proof;

    let (_tree, mut launcher) = fixture();
    let path = launcher.data_path();
    copy_node_catalog(path);
    copy_tokenizer(path);
    grant_fixture::short_definition(path);
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let head = node.checked_head().unwrap();
    let net = Net::new(head.network, head.fork).unwrap();
    let sender = party(1);
    let review = "chain/dispute-review";
    let grants = [("cli", "operator"), ("mcp", "assistant")].map(|(client, principal)| {
        json!({"client":client,"principal":principal,"network":net.network_id(),
            "fork":net.fork_id(),"operations":[review]})
    });
    private::replace(
        launcher.config(),
        "grants.json",
        json!({"version":1,"grants":grants}).to_string().as_bytes(),
    )
    .unwrap();
    let mut mcp = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let at = pin.at();
    let before = pin.ledger().ledger().root();
    let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
    let mut action = vec![55, 2, 0];
    [9u8; 32].encode(&mut action);
    1u64.encode(&mut action);
    action.extend([0; 25]); // position, loss-row kind, ordinal, and empty histories
    ListProof::build(&[[0; 32]; nacre_exam::DRAW_ROWS], 0)
        .unwrap()
        .encode(&mut action);
    let account = blake3::Hash::from_bytes(sender.1.account)
        .to_hex()
        .to_string();
    let at_json = json!({"network":at.network,"fork":at.fork,
        "height":at.height.to_string(),"block_id":blake3::Hash::from_bytes(at.block_id).to_hex().as_str()});
    let submit = json!({"at":at_json,"sender":account,"lane":0,"nonce":"0","max_base_fee":"1",
        "tip":"0","unit_limit":"400000","valid_until":(at.height+1).to_string(),
        "sponsor":null,"payer_proof":null,"memo":"","budget":{"account":account,"key_id":0,
        "fee_cap":"400000","spend_cap":"200000","expiry":(at.height+1).to_string(),"requests":1}});
    let mut tx = 1u16.encode_to_vec();
    net.network_id().encode(&mut tx);
    net.fork_id().encode(&mut tx);
    TxSender {
        participant: sender.1,
        signer: Signer::Master,
    }
    .encode_with_caps(policy.caps, &mut tx)
    .unwrap();
    1u128.encode(&mut tx);
    0u128.encode(&mut tx);
    400_000u64.encode(&mut tx);
    (at.height + 1).encode(&mut tx);
    tx.extend([0, 1]);
    tx.extend_from_slice(&action);
    tx.push(0);
    let tx_id = h(HashContext::Tx, &tx);
    let mut signed = 1u16.encode_to_vec();
    signed.extend_from_slice(&tx);
    let message = SigningMessage::from_core(net, SigningPurpose::Tx, &tx).unwrap();
    Proof::new(vec![sender.0.sign(&message).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    assert_eq!(
        nacre_ledger::SignedTx::read(&mut Reader::new(&signed), policy)
            .unwrap()
            .identity()
            .0,
        tx_id
    );

    let codec = OperationCodec::new(review).unwrap();
    let objects = node.7.publisher_mut();
    let input = |principal, objects: &mut crate::local::objects::ObjectStore| {
        let reference = objects
            .scoped(principal, &pin, None)
            .publish("Tx", tx.len() as u64, &mut tx.as_slice())
            .unwrap();
        codec
            .encode_request(&object([
                ("at", crate::local::branch::at_value(at)),
                ("tx", reference.into_value()),
            ]))
            .unwrap()
    };
    let cli_input = input("operator", objects);
    let mcp_input = input("assistant", objects);
    let data = launcher.root(RootKind::Data).unwrap().clone();
    let auth = Auth::start_locked(&data, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(&data).unwrap(),
        node,
        Hosting::Standalone,
    );
    let streams = |launcher: &mut Launcher| {
        let (attach, first) = UnixStream::pair().unwrap();
        let (request, second) = UnixStream::pair().unwrap();
        launcher.use_test_streams([attach, request]);
        async {
            let one = |stream| async {
                let peer = crate::local::auth::Peer::from_host_unix(&stream).unwrap();
                connection::serve_one(&admission, stream, "localhost", Some(peer)).await;
            };
            tokio::join!(one(first), one(second));
        }
    };
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(launcher.request(&codec, &cli_input, Client::Cli), service)
    })
    .await
    .expect("daemon review response");
    let reply: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], "missing-data", "{reply}");
    let service = streams(&mut mcp);
    let call = crate::local::mcp::call_once(
        mcp,
        "nacre_chain_dispute_review",
        serde_json::from_slice(&mcp_input).unwrap(),
    );
    let (mcp, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(call, service)
    })
    .await
    .expect("MCP review response");
    assert_eq!(
        mcp["structuredContent"]["error"]["code"],
        "human-action-required"
    );

    let mcp = Launcher::from_config(launcher.config(), launcher.data_path()).unwrap();
    let body = json!({"submit":submit,"action":URL_SAFE_NO_PAD.encode(&action)});
    let reply = tokio::time::timeout(
        Duration::from_secs(10),
        crate::local::mcp::call_once(mcp, "nacre_chain_dispute", body),
    )
    .await
    .expect("MCP filing guard");
    assert_eq!(
        reply["structuredContent"]["error"]["code"],
        "human-action-required"
    );

    // A prior human approval occupies the first position for this height.
    let queue = data.wallet_pending(true).unwrap();
    private::replace(&queue, "damaged", &signed[..1]).unwrap();
    private::replace(
        &queue,
        blake3::Hash::from_bytes(tx_id).to_hex().as_str(),
        &signed,
    )
    .unwrap();
    let service = streams(&mut launcher);
    let (reply, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(launcher.request(&codec, &cli_input, Client::Cli), service)
    })
    .await
    .expect("daemon review response");
    let reply: serde_json::Value =
        serde_json::from_slice(&reply.unwrap().into_safe_bytes().unwrap()).unwrap();
    assert_eq!(reply["error"]["code"], "busy", "{reply}");
    assert_eq!(private::read(&queue, "damaged", 1).unwrap(), signed[..1]);
    assert_eq!(
        admission
            .update(|_, node| {
                let pin = node.0.read(Select::Head).unwrap();
                let pending = crate::local::human_tx::pending(&data, &pin).unwrap();
                assert_eq!(pending.claim, Some(signed));
                assert!(pending.payments.is_empty());
                pin.ledger().ledger().root()
            })
            .unwrap(),
        before,
    );
    assert_eq!(
        private::read(&queue, "damaged", 1).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}
