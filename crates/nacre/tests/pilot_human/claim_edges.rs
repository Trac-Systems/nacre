use nacre_codec::{HashContext, h};
use nacre_ledger::{
    AuthorityPolicy, LedgerKey, LedgerLeaf, Proof, Signer, TxParticipant, TxSender,
};

use super::*;

fn at(node: &Coordinator<Source>) -> At {
    node.read(Select::Head).unwrap().at()
}

fn signed_open(
    node: &Coordinator<Source>,
    primary: &HybridSecretKey,
    payee: Hash,
    arbiter: Hash,
    deadline: u64,
    initial: Option<AuthRule>,
    nonce: u64,
) -> Vec<u8> {
    let pin = node.read(Select::Head).unwrap();
    let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
    let version = policy.transaction_version();
    let rule = AuthRule::Single(Box::new(primary.public_key().unwrap()));
    let sender = h(HashContext::Account, &rule.encode_to_vec());
    let mut core = version.encode_to_vec();
    NETWORK.encode(&mut core);
    0u32.encode(&mut core);
    TxSender {
        participant: TxParticipant {
            account: sender,
            lane: 0,
            nonce,
            initial,
        },
        signer: Signer::Master,
    }
    .encode_with_caps(policy.caps, &mut core)
    .unwrap();
    1u128.encode(&mut core);
    0u128.encode(&mut core);
    300_000u64.encode(&mut core);
    (pin.at().height + 1).encode(&mut core);
    core.extend([0, 1, 13]);
    [0u8; 32].encode(&mut core);
    50_000u128.encode(&mut core);
    payee.encode(&mut core);
    arbiter.encode(&mut core);
    deadline.encode(&mut core);
    core.push(0);
    let net = Net::new(NETWORK, 0).unwrap();
    let message =
        SigningMessage::from_core_version(net, SigningPurpose::Tx, version, &core).unwrap();
    let mut signed = version.encode_to_vec();
    signed.extend(core);
    Proof::new(vec![primary.sign(&message).unwrap()])
        .unwrap()
        .encode(&mut signed);
    signed.push(0);
    signed
}

fn land(node: &mut Coordinator<Source>, signed: Vec<u8>) -> Hash {
    let pin = node.read(Select::Head).unwrap();
    let policy = AuthorityPolicy::from_table(pin.parameters()).unwrap();
    let tx = nacre_ledger::SignedTx::read(&mut Reader::new(&signed), policy).unwrap();
    let id = h(HashContext::Tx, tx.core);
    let (opening, height) = pin.transaction_opening().unwrap();
    tx.quote(
        &opening,
        Net::new(NETWORK, 0).unwrap(),
        height,
        pin.ledger().state().base_rate,
        policy,
    )
    .expect("fixture escrow transaction quotes successfully");
    let block = node
        .fixture_payment(pin.at().block_id, PRODUCER, &[signed])
        .unwrap();
    node.stage(block).unwrap();
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    let [receipt] = pin.receipts() else {
        panic!("expected one escrow receipt")
    };
    assert_eq!(receipt.outcome, nacre_ledger::Outcome::Success);
    id
}

fn escrow_present(node: &Coordinator<Source>, id: Hash) -> bool {
    matches!(
        node.read(Select::Head)
            .unwrap()
            .ledger()
            .ledger()
            .get(&LedgerKey::Escrow(id))
            .unwrap(),
        Some(LedgerLeaf::Escrow(_))
    )
}

fn request(at: At, sender: Hash, tag: u8, id: Hash, nonce: u64) -> (String, String) {
    let terms = json!({
        "at":{"network":at.network,"fork":at.fork,"height":at.height.to_string(),"block_id":hex(at.block_id)},
        "sender":hex(sender),"lane":0,"nonce":nonce.to_string(),
        "max_base_fee":"1","tip":"0","unit_limit":"300000","valid_until":(at.height+1).to_string(),
        "sponsor":null,"payer_proof":null,"memo":"",
        "budget":{"account":hex(sender),"key_id":0,"fee_cap":"300000",
            "spend_cap":"1000000","expiry":(at.height+2).to_string(),"requests":1}
    });
    (
        terms.to_string(),
        URL_SAFE_NO_PAD.encode([&[tag][..], &id].concat()),
    )
}

#[test]
fn claim_edges_human() {
    let scratch = Scratch::new();
    let table = fixture_table()
        .with_values(&[(8, "state_deposit_per_byte", 1)])
        .unwrap();
    drop(fixture_with_table(&scratch, &table));
    let mut node = open_checked_archive(&scratch, &table);
    let data = scratch.data();
    let data_path = data.to_str().unwrap();
    let cli = scratch.home().join(".nacre/cli.json");
    File::create(&cli).unwrap();
    fs::set_permissions(&cli, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        &cli,
        json!({"version":1,"principal":"fixture","network":NETWORK,"fork":0}).to_string(),
    )
    .unwrap();

    let mut created = TerminalDouble::start(
        &scratch,
        &["wallet", "create", "--data", data_path, "--json"],
    );
    created.account_prompt(false);
    created.type_line(b"yes");
    created.expect(b"Keystore password: ");
    created.type_line(PASSWORD);
    let response = envelope(&created.finish(), 0);
    let arbiter = parse_hash(response["data"]["account"].as_str().unwrap()).unwrap();
    let primary = HybridSecretKey::from_seeds(&[35; 32], &[2; 32]).unwrap();
    let initial = AuthRule::Single(Box::new(primary.public_key().unwrap()));
    let creator = h(HashContext::Account, &initial.encode_to_vec());
    let payee = [73; 32];
    for (account, blocks) in [(creator, 8), (arbiter, 8), (payee, 1), (PRODUCER, 25)] {
        let mut parent = at(&node).block_id;
        for _ in 0..blocks {
            parent = node.stage_fixture_payment(parent, account).unwrap();
        }
        node.follow([]).unwrap();
    }

    let deadline = at(&node).height + 12;
    let first = signed_open(&node, &primary, payee, arbiter, deadline, Some(initial), 0);
    let first = nacre_state::object_id(&land(&mut node, first), 0, 0, 5);
    let second = signed_open(&node, &primary, payee, arbiter, deadline, None, 1);
    let second = nacre_state::object_id(&land(&mut node, second), 0, 0, 5);
    assert!(escrow_present(&node, first) && escrow_present(&node, second));

    for (method, tag, role, id) in [
        ("escrow-release", 14, payee, first),
        ("escrow-refund", 15, creator, second),
    ] {
        let (terms, wire) = request(at(&node), role, tag, id, 0);
        let args = [
            "wallet", method, "--data", data_path, "--submit", &terms, "--action", &wire, "--json",
        ];
        expect_error(
            &TerminalDouble::start(&scratch, &args).finish(),
            3,
            "permission-denied",
        );
    }
    let queue = data.join("wallet-pending");
    assert!(!queue.exists());
    for (method, tag, id, nonce) in [
        ("escrow-release", 14, first, 0),
        ("escrow-refund", 15, second, 1),
    ] {
        let (terms, wire) = request(at(&node), arbiter, tag, id, nonce);
        let args = [
            "wallet", method, "--data", data_path, "--submit", &terms, "--action", &wire, "--json",
        ];
        let review = || {
            let mut terminal = TerminalDouble::start(&scratch, &args);
            terminal.expect(b"Keystore password: ");
            terminal.type_line(PASSWORD);
            terminal.expect(b"Type yes to confirm. ");
            terminal.type_line(b"yes");
            let to = if tag == 14 { payee } else { creator };
            terminal.expect(hex(to).as_bytes());
            terminal.expect(b"Approve signing and queueing this escrow transaction.");
            terminal.expect(b"Type yes to confirm. ");
            terminal
        };
        if tag == 14 {
            let mut declined = review();
            declined.type_line(b"no");
            expect_error(&declined.finish(), 3, "cancelled");
            assert!(!queue.exists());
        }
        let mut approved = review();
        approved.type_line(b"yes");
        let reply = envelope(&approved.finish(), 0);
        let tx = reply["data"]["id"].as_str().unwrap();
        let signed = fs::read(queue.join(tx)).unwrap();
        assert_eq!(hex(land(&mut node, signed)), tx);
        assert!(!escrow_present(&node, id));
    }
}
