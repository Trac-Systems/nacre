use nacre_codec::{Encode, List, SortedSet, VarU64};
use nacre_crypto::{HybridSecretKey, SigningMessage, SigningPurpose};
use nacre_ledger::{AssetLimit, AuthorityAction, Proof, SessionGrant, TxParticipant, base_fee};
use serde_json::json;

use super::*;
use crate::local::{
    daemon::tests::payment::{Funded, funded},
    human_tx::op39::tests::{
        Bindings, Party, UNITS, account, empty_block, fund, head, import, key, land_queued, sign,
        submit, transfer, tx, tx_units,
    },
    launcher::Launcher,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

pub(in crate::local) const LIMIT: u128 = 1_000_000;

pub(in crate::local) fn hex(id: Hash) -> String {
    blake3::Hash::from_bytes(id).to_hex().to_string()
}

/// Approve local accounting grants for both client principals on one key.
pub(in crate::local) fn approve(
    launcher: &Launcher,
    net: Net,
    account: Hash,
    key_id: u32,
    requests: [u32; 2],
) {
    let grants: Vec<_> = [("operator", 1u8), ("assistant", 2u8)]
        .into_iter()
        .zip(requests)
        .map(|((principal, grant), requests)| {
            let grant = [grant; 32];
            json!({"principal":principal,"network":net.network_id(),"fork":net.fork_id(),
                "account":account,"key_id":key_id,"grant":grant,"requests":requests,
                "fees":10_000_000u64,"spend":10_000_000u64,"expiry":10_000})
        })
        .collect();
    let policy = json!({"version":1,"grants":grants}).to_string();
    write_session_file(launcher, "policy.json", policy.as_bytes(), true);
}

/// Install one private file in the data root's `sessions` directory, as the
/// trusted local owner does: mode 0700 and 0600 on Unix, an owner-only DACL
/// (inherited by the file) on Windows.
pub(in crate::local) fn write_session_file(
    launcher: &Launcher,
    name: &str,
    bytes: &[u8],
    create: bool,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

        let directory = launcher.data_path().join("sessions");
        if create {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
        }
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(directory.join(name))
            .unwrap();
        std::io::Write::write_all(&mut file, bytes).unwrap();
    }
    #[cfg(windows)]
    {
        let data = launcher
            .root(crate::local::launcher::RootKind::Data)
            .unwrap();
        let sessions = data.storage_root("sessions", create).unwrap();
        crate::local::private::publish_new(&sessions, name, bytes).unwrap();
    }
}

/// A node-independent agent holding one installed session key.
pub(in crate::local) struct Agent {
    pub(in crate::local) secret: HybridSecretKey,
    pub(in crate::local) account: Hash,
    pub(in crate::local) key_id: u32,
    pub(in crate::local) lane: u16,
    pub(in crate::local) nonce: u64,
}

impl Agent {
    pub(in crate::local) fn participant(&self) -> TxParticipant {
        TxParticipant {
            account: self.account,
            lane: self.lane,
            nonce: self.nonce,
            initial: None,
        }
    }

    /// Session-sign the exact core, with an optional Master sponsor proof.
    pub(in crate::local) fn signed(
        &self,
        net: Net,
        actions: &[Vec<u8>],
        sponsor: Option<&Party>,
    ) -> Vec<u8> {
        let core = tx(
            net,
            self.participant(),
            Signer::Session {
                key_id: self.key_id,
            },
            sponsor.map(Party::participant),
            actions,
            10_000,
        );
        let proof = |purpose, secret: &HybridSecretKey| {
            let message = SigningMessage::from_core(net, purpose, &core).unwrap();
            Proof::new(vec![secret.sign(&message).unwrap()]).unwrap()
        };
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(&core);
        proof(SigningPurpose::Tx, &self.secret).encode(&mut signed);
        match sponsor {
            Some(party) => {
                signed.push(1);
                proof(SigningPurpose::TxSponsor, &party.secret).encode(&mut signed);
            }
            None => signed.push(0),
        }
        signed
    }
}

pub(in crate::local) fn budget(account: Hash, key_id: u32, expiry: u64) -> serde_json::Value {
    json!({"account":hex(account),"key_id":key_id,"fee_cap":"10000000",
        "spend_cap":"10000000","expiry":expiry.to_string(),"requests":100})
}

pub(in crate::local) fn at_json(at: At) -> serde_json::Value {
    json!({"network":at.network,"fork":at.fork,"height":at.height.to_string(),
        "block_id":hex(at.block_id)})
}

/// The relay request for exact signed bytes imported by both principals.
pub(in crate::local) fn relay_input(
    bindings: &Bindings,
    signed: &[u8],
    budget: serde_json::Value,
) -> serde_json::Value {
    let at = bindings.node(|node, _| head(node));
    let signed = import(bindings, &["operator", "assistant"], "SignedTx", signed).unwrap();
    json!({"at": at_json(at), "signed": signed, "budget": budget})
}

pub(in crate::local) fn code(reply: &serde_json::Value) -> &str {
    reply["error"]["code"].as_str().unwrap_or("ok")
}

/// Install the session key through the human path and return its agent.
pub(in crate::local) fn install(
    bindings: &Bindings,
    net: Net,
    owner: &mut Party,
    payout: Hash,
    grant: SessionGrant,
    secret: HybridSecretKey,
) -> Agent {
    let lane = grant.lane;
    let receipt = bindings.node(|node, data| {
        // Each ring adds 3456 bytes, and every written byte costs 64 units.
        let core = tx_units(
            net,
            owner.participant(),
            Signer::Master,
            None,
            &[AuthorityAction::AddSessionKey(Box::new(grant)).encode_to_vec()],
            10_000,
            1_000_000,
        );
        let pin = node.0.read(Select::Head).unwrap();
        let (_, signed) = sign(&pin, &core, &owner.secret).unwrap();
        submit(node, data, &signed, payout)
    });
    owner.landed();
    assert_eq!(receipt.outcome, Outcome::Success);
    let key_id = bindings.node(|node, _| account(node, owner.account).session_key_next_id) - 1;
    Agent {
        secret,
        account: owner.account,
        key_id,
        lane,
        nonce: 0,
    }
}

pub(in crate::local) fn ring_used(node: &Node, agent: &Agent, height: u64) -> u128 {
    let pin = node.0.read(Select::Head).unwrap();
    let entry = pin
        .ledger()
        .ledger()
        .session(agent.account, agent.key_id)
        .unwrap()
        .unwrap();
    LIMIT - entry.remaining(height, NACRE).unwrap()
}

fn advance_to(bindings: &Bindings, height: u64, payout: Hash) {
    bindings.node(|node, _| {
        while head(node).height < height {
            empty_block(node, payout);
        }
        assert_eq!(head(node).height, height);
    });
}

#[tokio::test]
async fn session_ring() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded();
    let mut owner = Party::from_funded(sender);
    let mut payer = Party::from_funded(sponsor);
    let payout = payer.account;
    let outsider = Party::new(key(41)).account;
    // Each successful request on the daemon and CLI charges "operator". The
    // grant covers the four successful relays below and nothing more.
    approve(
        &launcher,
        net,
        owner.account,
        0,
        [4 * Bindings::OPERATOR_REQUESTS, 12],
    );
    let mut bindings = Bindings::open(
        launcher,
        node,
        lock,
        net,
        &["wallet/relay-signed", "wallet/session-keys"],
    );
    bindings.node(|node, _| fund(node, owner.account, 7_000_000));
    let grant = SessionGrant {
        key: Box::new(key(42).public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: NACRE,
            limit: LIMIT,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(vec![payer.account]).unwrap()),
        actions: 0b11,
        lane: 1,
        calls: SortedSet::new(Vec::new()).unwrap(),
    };
    let mut agent = install(&bindings, net, &mut owner, payout, grant, key(42));
    assert_eq!(agent.key_id, 0);
    let allowed = budget(owner.account, 0, 10_000);
    let relay = "wallet/relay-signed";

    // The Master sender and a substituted SetAuth stay human-only, even
    // with valid signatures. A nested SetAuth does not frame.
    let master = bindings.node(|node, _| {
        let core = tx(
            net,
            owner.participant(),
            Signer::Master,
            None,
            &[transfer(payer.account, NACRE, 10)],
            10_000,
        );
        let pin = node.0.read(Select::Head).unwrap();
        sign(&pin, &core, &owner.secret).unwrap().1
    });
    let input = relay_input(&bindings, &master, allowed.clone());
    let reply = bindings.call(relay, input).await;
    assert_eq!(code(&reply), "human-action-required", "{reply}");
    let set_auth = AuthorityAction::SetAuth(nacre_ledger::AuthRule::Single(Box::new(
        key(42).public_key().unwrap(),
    )))
    .encode_to_vec();
    let substituted = agent.signed(net, std::slice::from_ref(&set_auth), Some(&payer));
    let input = relay_input(&bindings, &substituted, allowed.clone());
    assert_eq!(
        code(&bindings.call(relay, input).await),
        "human-action-required"
    );
    let nested = agent.signed(net, &[transfer(payer.account, NACRE, 1), set_auth], None);
    assert_eq!(
        import(&bindings, &["operator"], "SignedTx", &nested),
        Err(Code::InvalidArgument)
    );

    // Unchanged sponsored session bytes relay and land. The sponsor pays
    // the fee, so the ring holds only the gross principal.
    let first = agent.signed(
        net,
        &[transfer(payer.account, NACRE, 100_000)],
        Some(&payer),
    );
    let input = relay_input(&bindings, &first, allowed.clone());
    let reply = bindings.call(relay, input.clone()).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let id = reply["data"]["id"].as_str().unwrap().to_owned();
    let queued = bindings.node(|node, data| {
        let pin = node.0.read(Select::Head).unwrap();
        crate::local::human_tx::pending(data, &pin)
            .unwrap()
            .payments
    });
    assert_eq!(queued, std::slice::from_ref(&first), "one unchanged copy");
    let receipts = bindings.node(|node, data| land_queued(node, data, payout));
    assert_eq!(receipts[0].outcome, Outcome::Success);
    assert_eq!(hex(receipts[0].tx_id), id);
    agent.nonce += 1;
    payer.landed();
    let landed = bindings.node(|node, _| head(node).height);
    assert_eq!(
        bindings.node(|node, _| ring_used(node, &agent, landed)),
        100_000
    );
    // The import was bound to the earlier head. A fresh import of the
    // landed bytes is a stale replay.
    assert_eq!(code(&bindings.http_call(relay, &input)), "not-found");
    let input = relay_input(&bindings, &first, allowed.clone());
    assert_eq!(code(&bindings.http_call(relay, &input)), "stale-reference");

    // Every output is in scope, the budget names the exact key and a
    // missing asset limit allows zero.
    let forbidden = agent.signed(
        net,
        &[
            transfer(payer.account, NACRE, 1),
            transfer(outsider, NACRE, 1),
        ],
        Some(&payer),
    );
    let input = relay_input(&bindings, &forbidden, allowed.clone());
    assert_eq!(
        code(&bindings.call(relay, input).await),
        "permission-denied"
    );
    let fine = agent.signed(net, &[transfer(payer.account, NACRE, 1)], Some(&payer));
    for (budget, expected) in [
        (budget(owner.account, 1, 10_000), "permission-denied"),
        (budget(payer.account, 0, 10_000), "permission-denied"),
        (budget(owner.account, 0, 2), "expired"),
    ] {
        let input = relay_input(&bindings, &fine, budget);
        assert_eq!(code(&bindings.call(relay, input).await), expected);
    }
    let other = agent.signed(net, &[transfer(payer.account, [7; 32], 1)], Some(&payer));
    let input = relay_input(&bindings, &other, allowed.clone());
    assert_eq!(code(&bindings.call(relay, input).await), "limit-exceeded");

    // Gross spend at 144 counts through 287 and expires at 288.
    advance_to(&bindings, 143, payout);
    let fill = agent.signed(
        net,
        &[transfer(payer.account, NACRE, LIMIT - 100_000)],
        Some(&payer),
    );
    let input = relay_input(&bindings, &fill, allowed.clone());
    let reply = bindings.call(relay, input).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let receipts = bindings.node(|node, data| land_queued(node, data, payout));
    assert_eq!(receipts[0].outcome, Outcome::Success);
    assert_eq!(bindings.node(|node, _| head(node).height), 144);
    agent.nonce += 1;
    payer.landed();
    advance_to(&bindings, 286, payout);
    let late = agent.signed(
        net,
        &[transfer(payer.account, NACRE, 150_000)],
        Some(&payer),
    );
    let input = relay_input(&bindings, &late, allowed.clone());
    assert_eq!(
        code(&bindings.call(relay, input).await),
        "limit-exceeded",
        "the 144 spend still counts at 287"
    );
    bindings.node(|node, _| {
        assert_eq!(ring_used(node, &agent, 287), LIMIT - 100_000);
        assert_eq!(ring_used(node, &agent, 288), 0);
    });
    advance_to(&bindings, 287, payout);
    let input = relay_input(&bindings, &late, allowed.clone());
    assert_eq!(
        bindings.call(relay, input).await["ok"],
        true,
        "freed at 288"
    );
    let receipts = bindings.node(|node, data| land_queued(node, data, payout));
    assert_eq!(receipts[0].outcome, Outcome::Success);
    agent.nonce += 1;
    payer.landed();

    // A self-paid relay that reverts during execution leaves only its fee in the ring.
    let principal = 300_000;
    let paid = agent.signed(net, &[transfer(payer.account, NACRE, principal)], None);
    let input = relay_input(&bindings, &paid, allowed.clone());
    assert_eq!(bindings.call(relay, input).await["ok"], true);
    // Leave exactly the principal, so reserving the fee makes the relay unfunded.
    let drain = bindings.node(|node, _| {
        let probe = tx(
            net,
            owner.participant(),
            Signer::Master,
            None,
            &[transfer(payer.account, NACRE, 1)],
            10_000,
        );
        let pin = node.0.read(Select::Head).unwrap();
        let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
        let tx = UnsignedTx::read(&probe, policy).unwrap();
        let quote = fees::quote(&pin, &tx, policy).unwrap();
        let (opening, _) = pin.transaction_opening().unwrap();
        let spendable = opening.spendable(owner.account).unwrap();
        // Spec 07 rounds the base fee up per million billed work units.
        let fee = base_fee(quote.base_rate, quote.units).unwrap() + quote.tip;
        spendable - fee - principal
    });
    bindings.node(|node, _| {
        let core = tx(
            net,
            owner.participant(),
            Signer::Master,
            None,
            &[transfer(payer.account, NACRE, drain)],
            10_000,
        );
        let pin = node.0.read(Select::Head).unwrap();
        let (_, master) = sign(&pin, &core, &owner.secret).unwrap();
        let parent = pin.at().block_id;
        let block = node.0.fixture_payment(parent, payout, &[master]).unwrap();
        node.0.stage(block).unwrap();
        node.0.follow([]).unwrap();
    });
    owner.landed();
    let (before, ring_before, height) = bindings.node(|node, _| {
        let next = head(node).height + 1;
        (
            account(node, owner.account).balance,
            ring_used(node, &agent, next),
            next,
        )
    });
    assert_eq!(before, principal);
    let receipts = bindings.node(|node, data| land_queued(node, data, payout));
    assert_eq!(receipts[0].outcome, Outcome::Reverted(0));
    agent.nonce += 1;
    let fee = bindings.node(|node, _| {
        let pin = node.0.read(Select::Height(height - 1)).unwrap();
        base_fee(pin.ledger().state().base_rate, receipts[0].units).unwrap() + receipts[0].tip
    });
    assert!(
        receipts[0].units < UNITS,
        "revert bills only attempted work"
    );
    let (after, ring_after) = bindings.node(|node, _| {
        (
            account(node, owner.account).balance,
            ring_used(node, &agent, height),
        )
    });
    assert_eq!(after, before - fee);
    assert_eq!(ring_after, ring_before + fee);

    // Retry limits: "operator" used its requests on the four relays, and
    // the replay and refusals above charged nothing.
    let spare = agent.signed(net, &[transfer(payer.account, NACRE, 1)], Some(&payer));
    let input = relay_input(&bindings, &spare, allowed.clone());
    assert_eq!(code(&bindings.http_call(relay, &input)), "limit-exceeded");

    // Revocation ends the key for every client. The drained owner's
    // revoke is sponsored, and rewriting the ringed record needs 1M units.
    bindings.node(|node, data| {
        let core = tx_units(
            net,
            owner.participant(),
            Signer::Master,
            Some(payer.participant()),
            &[AuthorityAction::RevokeSessionKey {
                account: owner.account,
                key_id: 0,
            }
            .encode_to_vec()],
            10_000,
            1_000_000,
        );
        let proof = |purpose, secret: &HybridSecretKey| {
            let message = SigningMessage::from_core(net, purpose, &core).unwrap();
            Proof::new(vec![secret.sign(&message).unwrap()]).unwrap()
        };
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(&core);
        proof(SigningPurpose::Tx, &owner.secret).encode(&mut signed);
        signed.push(1);
        proof(SigningPurpose::TxSponsor, &payer.secret).encode(&mut signed);
        assert_eq!(
            submit(node, data, &signed, payout).outcome,
            Outcome::Success
        );
    });
    payer.landed();
    owner.landed();
    let input = relay_input(&bindings, &spare, allowed);
    assert_eq!(
        code(&bindings.call(relay, input).await),
        "permission-denied"
    );
    let listed = bindings
        .call(
            "wallet/session-keys",
            json!({"account": hex(owner.account)}),
        )
        .await;
    assert_eq!(listed["data"]["items"], json!([]));
}

/// The node holds the approved session key's ML-DSA and Ed25519 seeds.
fn provision_key(launcher: &Launcher, account: Hash, key_id: u32, seed: u8) {
    let mut bytes = vec![seed; 32];
    bytes.extend([2u8; 32]);
    let name = format!("key-{}-{key_id}.seed", hex(account));
    write_session_file(launcher, &name, &bytes, false);
}

fn submit_input(at: At, agent: &Agent, budget: &serde_json::Value) -> serde_json::Value {
    json!({"at": at_json(at), "sender": hex(agent.account), "lane": agent.lane,
        "nonce": agent.nonce.to_string(), "max_base_fee": "1", "tip": "0",
        "unit_limit": "600000", "valid_until": "10000", "sponsor": null,
        "payer_proof": null, "memo": "", "budget": budget})
}

fn wire_action(action: &[u8]) -> serde_json::Value {
    json!(URL_SAFE_NO_PAD.encode(action))
}

pub(in crate::local) fn batch(asset: Hash, outputs: &[(Hash, u128)]) -> Vec<u8> {
    let mut action = vec![1];
    asset.encode(&mut action);
    VarU64(outputs.len() as u64).encode(&mut action);
    for (to, amount) in outputs {
        to.encode(&mut action);
        amount.encode(&mut action);
    }
    action
}

#[tokio::test]
async fn transfer_batch() {
    let Funded {
        _tree,
        launcher,
        node,
        lock,
        net,
        sender,
        sponsor,
    } = funded();
    let mut owner = Party::from_funded(sender);
    let payer = Party::from_funded(sponsor);
    let payout = payer.account;
    let third = Party::new(key(61)).account;
    let outsider = Party::new(key(63)).account;
    approve(&launcher, net, owner.account, 0, [40, 40]);
    provision_key(&launcher, owner.account, 0, 62);
    let mut bindings = Bindings::open(
        launcher,
        node,
        lock,
        net,
        &["wallet/actions", "wallet/batch-send", "wallet/send"],
    );
    bindings.node(|node, _| fund(node, owner.account, 8_000_000));
    let mut recipients = vec![payer.account, third];
    recipients.sort_unstable();
    let grant = SessionGrant {
        key: Box::new(key(62).public_key().unwrap()),
        co_key: None,
        expiry_height: 10_000,
        max_per_day: List::new(vec![AssetLimit {
            asset: NACRE,
            limit: 5_000_000,
        }])
        .unwrap(),
        recipients: Some(SortedSet::new(recipients).unwrap()),
        actions: 0b11,
        lane: 1,
        calls: SortedSet::new(Vec::new()).unwrap(),
    };
    let mut agent = install(&bindings, net, &mut owner, payout, grant, key(62));
    let budget = budget(owner.account, agent.key_id, 10_000);

    // A unique asset exists on the checked head.
    let unique = bindings.node(|node, _| {
        let mut action = vec![32];
        nacre_ledger::AssetKind::Unique { cap: None }.encode(&mut action);
        Some(owner.account).encode(&mut action);
        [5u8; 32].encode(&mut action);
        let core = tx(net, owner.participant(), Signer::Master, None, &[action], 10_000);
        let message = SigningMessage::from_core(net, SigningPurpose::Tx, &core).unwrap();
        let signed = crate::local::human_tx::op39::tests::signed(
            &core,
            owner.secret.sign(&message).unwrap(),
        );
        let parent = head(node).block_id;
        let block = node.0.fixture_payment(parent, payout, &[signed]).unwrap();
        node.0.stage(block).unwrap();
        node.0.follow([]).unwrap();
        let id = nacre_state::object_id(
            &nacre_codec::h(nacre_codec::HashContext::Tx, &core),
            0,
            0,
            10,
        );
        let pin = node.0.read(Select::Head).unwrap();
        let asset = pin.ledger().ledger().get(&LedgerKey::Asset(id)).unwrap();
        assert!(
            matches!(asset, Some(LedgerLeaf::Asset(entry)) if matches!(entry.body.kind, AssetKind::Unique { .. }))
        );
        id
    });
    owner.landed();

    let request = |bindings: &Bindings, agent: &Agent, field: &str, value: serde_json::Value| {
        let at = bindings.node(|node, _| head(node));
        let mut input = json!({ "submit": submit_input(at, agent, &budget) });
        input[field] = value;
        input
    };
    let land = |bindings: &Bindings, agent: &mut Agent| {
        let receipts = bindings.node(|node, data| land_queued(node, data, payout));
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].outcome, Outcome::Success);
        agent.nonce += 1;
    };

    // Scoped outputs: the node signs one exact session Tx per request.
    let mut send = request(
        &bindings,
        &agent,
        "action",
        wire_action(&transfer(third, NACRE, 200_000)),
    );
    let refused = bindings.http_call("wallet/send", &send);
    assert_eq!(code(&refused), "limit-exceeded");
    send["submit"].as_object_mut().unwrap().remove("unit_limit");
    let reply = bindings.call("wallet/send", send).await;
    assert_eq!(reply["ok"], true, "{reply}");
    let queued = bindings.node(|node, data| {
        let pin = node.0.read(Select::Head).unwrap();
        crate::local::human_tx::pending(data, &pin)
            .unwrap()
            .payments
    });
    assert_eq!(queued.len(), 1, "identical signed bytes from every client");
    land(&bindings, &mut agent);
    let both = request(
        &bindings,
        &agent,
        "action",
        wire_action(&batch(NACRE, &[(payer.account, 1), (third, 1)])),
    );
    let reply = bindings.call("wallet/batch-send", both).await;
    assert_eq!(reply["ok"], true, "{reply}");
    land(&bindings, &mut agent);

    // Every output is checked, including a forbidden last recipient.
    let last = request(
        &bindings,
        &agent,
        "action",
        wire_action(&batch(
            NACRE,
            &[(payer.account, 1), (third, 1), (outsider, 1)],
        )),
    );
    assert_eq!(
        code(&bindings.call("wallet/batch-send", last).await),
        "permission-denied"
    );
    let nested = request(
        &bindings,
        &agent,
        "actions",
        json!([
            wire_action(&transfer(payer.account, NACRE, 1)),
            wire_action(&transfer(outsider, NACRE, 1)),
        ]),
    );
    assert_eq!(
        code(&bindings.call("wallet/actions", nested).await),
        "permission-denied"
    );

    // 257 outputs and 65 actions exceed the declared bounds.
    let wide: Vec<(Hash, u128)> = (0..257).map(|_| (payer.account, 1)).collect();
    let wide = request(
        &bindings,
        &agent,
        "action",
        wire_action(&batch(NACRE, &wide)),
    );
    let refused = bindings.call("wallet/batch-send", wide).await;
    assert_eq!(code(&refused), "too-large", "{refused}");
    let many: Vec<_> = (0..65)
        .map(|_| wire_action(&transfer(payer.account, NACRE, 1)))
        .collect();
    let many = request(&bindings, &agent, "actions", json!(many));
    assert_eq!(
        code(&bindings.call("wallet/actions", many).await),
        "too-large"
    );
    let mismatch = request(
        &bindings,
        &agent,
        "action",
        wire_action(&batch(NACRE, &[(payer.account, 1)])),
    );
    assert_eq!(
        code(&bindings.call("wallet/send", mismatch).await),
        "invalid-argument"
    );

    // A privilege change cannot ride in a batch: the sole-action rule
    // refuses it with the request. A unique ID needs H.
    let set_auth = AuthorityAction::SetAuth(nacre_ledger::AuthRule::Single(Box::new(
        key(62).public_key().unwrap(),
    )))
    .encode_to_vec();
    let privileged = request(
        &bindings,
        &agent,
        "actions",
        json!([
            wire_action(&transfer(payer.account, NACRE, 1)),
            wire_action(&set_auth)
        ]),
    );
    assert_eq!(
        code(&bindings.call("wallet/actions", privileged).await),
        "invalid-argument"
    );
    let item = request(
        &bindings,
        &agent,
        "action",
        wire_action(&transfer(payer.account, unique, 1)),
    );
    assert_eq!(
        code(&bindings.call("wallet/send", item).await),
        "human-action-required"
    );

    // Disclosure is never bypassed: missing consent is invalid, and with
    // consent the sole exam post still needs the human path.
    let mut seal = vec![56];
    seal.extend([0u8; 81]);
    let undisclosed = request(&bindings, &agent, "actions", json!([wire_action(&seal)]));
    assert_eq!(
        code(&bindings.call("wallet/actions", undisclosed.clone()).await),
        "invalid-argument"
    );
    let mut disclosed = undisclosed;
    disclosed["disclose"] = json!(true);
    assert_eq!(
        code(&bindings.call("wallet/actions", disclosed).await),
        "human-action-required"
    );

    // An atomic batch of scoped transfers lands as one transaction.
    let atomic = request(
        &bindings,
        &agent,
        "actions",
        json!([
            wire_action(&transfer(payer.account, NACRE, 5)),
            wire_action(&transfer(third, NACRE, 6)),
        ]),
    );
    let reply = bindings.call("wallet/actions", atomic).await;
    assert_eq!(reply["ok"], true, "{reply}");
    land(&bindings, &mut agent);
    let landed = bindings.node(|node, _| {
        let pin = node.0.read(Select::Head).unwrap();
        pin.ledger().ledger().spendable(third).unwrap()
    });
    assert!(landed >= 7);
}

mod accrual;

#[test]
fn persisted_session_queue_rejects_mixed_payment_kinds() {
    use crate::local::human_tx::QueuedTx;

    let policy = AuthorityPolicy::default();
    let agent = Agent {
        secret: key(62),
        account: [1; 32],
        key_id: 0,
        lane: 1,
        nonce: 0,
    };
    let mut close = vec![39];
    [2u8; 32].encode(&mut close);
    let mut claim = vec![20];
    [3u8; 32].encode(&mut claim);
    let send = transfer([4; 32], NACRE, 1);
    for (actions, accepted) in [
        (vec![send.clone(), close.clone()], true),
        (vec![send, claim.clone()], true),
        (vec![close, claim], false),
    ] {
        let bytes = agent.signed(Net::new(1, 0).unwrap(), &actions, None);
        let (id, _) = super::super::signed_tx(&bytes, policy).unwrap().identity();
        let result = QueuedTx::read(&bytes, &hex(id), policy);
        if accepted {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err(), Some(Code::Unverified));
        }
    }
}

#[test]
fn only_sole_founding_claims_take_the_claim_relay() {
    let founding = AuthorityPolicy {
        safety: true,
        ..AuthorityPolicy::default()
    };
    for tag in [15, 27, 29, 38, 55] {
        assert!(founding_claim(founding, &[tag]), "tag {tag}");
        // Other profiles keep these on the human path.
        assert!(
            !founding_claim(AuthorityPolicy::default(), &[tag]),
            "tag {tag}"
        );
        // A claim is a sole action, never batched with a payment.
        assert!(!founding_claim(founding, &[0, tag]), "tag {tag}");
        assert!(!relays(&[tag]), "tag {tag}");
    }
    // Exit, register, transfer, retarget and early release stay Master.
    for tag in [14, 25, 26, 28, 30, 31, 43] {
        assert!(!founding_claim(founding, &[tag]), "tag {tag}");
    }
}
