use std::{fs, path::Path};

use nacre_codec::{Decode, Encode, HashContext, ListProof, Reader, h};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_ledger::{AuthRule, AuthorityPolicy, LedgerKey, Proof, SignedTx, SigningContext};
use nacre_order::node::Select;
use serde_json::{Value, json};

use crate::{
    checked_archive,
    clients::Fixture,
    error,
    fixture::{atomic_write, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_finalized},
    matrix::Clients,
};

use super::checked_payments::short_definition;

pub(super) const STATE: &str = "verify/state";
pub(super) const TRANSACTION: &str = "verify/transaction";
pub(super) const RECEIPT: &str = "verify/receipt";
pub(super) const ANCESTRY: &str = "verify/ancestry";
const SCOPE: &[&str] = &[
    "jobs/import",
    "jobs/status",
    ANCESTRY,
    RECEIPT,
    STATE,
    TRANSACTION,
    "wallet/balance",
];

fn check(
    clients: &mut Clients<'_, '_>,
    operation: &str,
    at: &Value,
    proof: &Value,
    status: u16,
) -> Value {
    let input = json!({"at":at,"proof":proof});
    let http = clients.http(operation, &input, status);
    let at_arg = at.to_string();
    let proof_arg = proof.to_string();
    let args = ["--at", &at_arg, "--proof", &proof_arg];
    assert_eq!(
        clients.cli(operation, &args, if status == 200 { 0 } else { 3 }),
        http,
        "CLI {operation}"
    );
    assert_eq!(clients.tool(operation, &input), http, "MCP {operation}");
    http
}

fn import(
    clients: &mut Clients<'_, '_>,
    data: &Path,
    name: &str,
    (kind, tag): (&str, u8),
    raw: &[u8],
    outcome: Result<&Value, &str>,
) -> Value {
    fs::write(data.join(name), raw).unwrap();
    let mut hasher = nacre_p2p::gossip::transport_hasher(tag).unwrap();
    hasher.update(raw);
    let id = hash_text(hasher.finalize());
    let bytes = raw.len().to_string();
    let input = json!({"path":name,"type":kind,"bytes":bytes,"digest":id});
    let status = |job: Value| match outcome {
        Ok(at) => {
            assert_eq!(job["data"]["state"], "complete", "{name}: {job}");
            assert_eq!(&job["data"]["at"], at, "{name}: {job}");
            assert!(job["data"]["error"].is_null(), "{name}: {job}");
        }
        Err(code) => {
            assert_eq!(job["data"]["state"], "failed", "{name}: {job}");
            assert_eq!(job["data"]["error"], code, "{name}: {job}");
        }
    };
    for id in clients.http_jobs("jobs/import", &input) {
        status(clients.http_status(&id));
    }
    let args = [
        "--path", name, "--type", kind, "--bytes", &bytes, "--digest", &id,
    ];
    let cli = clients.cli("jobs/import", &args, 0);
    status(clients.cli_status(cli["data"]["job_id"].as_str().unwrap()));
    let mcp = clients.tool("jobs/import", &input);
    assert_eq!(mcp["ok"], true, "MCP import: {}", mcp["error"]["code"]);
    status(clients.mcp_status(mcp["data"]["job_id"].as_str().unwrap()));
    json!({"type":kind,"bytes":bytes,"id":id})
}

/// Offset of the witness path, following the signed transaction and its tx path.
fn witness_offset(raw: &[u8], policy: AuthorityPolicy) -> usize {
    let mut reader = Reader::new(&raw[34..]);
    SignedTx::read(&mut reader, policy).unwrap();
    ListProof::decode(&mut reader).unwrap();
    raw.len() - reader.remaining()
}

/// Fund an ephemeral fixture account and put two transfers at the same
/// checked point so a genuine witness path can be swapped with its neighbor.
fn payment_chain(
    data: &Path,
) -> nacre_order::node::Coordinator<impl nacre_exam::CatalogSource + Clone + use<>> {
    write_node_definition(data);
    copy_tokenizer(data);
    let (bundle, table) = short_definition(data);
    let mut node = checked_archive::open(data, &bundle, &table);
    let genesis = node.read(Select::Head).unwrap().at();
    let net = Net::new(genesis.network, genesis.fork).unwrap();
    let key = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let sender = h(HashContext::Account, &rule.encode_to_vec());
    let mut parent = genesis.block_id;
    let height = 37u64;
    for _ in 1..height {
        parent = node.stage_fixture_payment(parent, sender).unwrap();
    }

    let transfer = |nonce: u64, height: u64| {
        let mut core = vec![1, 0];
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        sender.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0); // Master.
        (nonce == 0).then_some(&rule).encode(&mut core);
        1u128.encode(&mut core); // Maximum base fee.
        0u128.encode(&mut core); // Tip.
        300_000u64.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1, 0]); // No sponsor, one transfer.
        [0x51u8; 32].encode(&mut core);
        [0u8; 32].encode(&mut core);
        1u128.encode(&mut core);
        core.push(0); // Empty memo.
        let purpose = SigningPurpose::Tx;
        let context =
            SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
        let mut wire = vec![1, 0];
        wire.extend(core);
        Proof::new(vec![key.sign(context.message()).unwrap()])
            .unwrap()
            .encode(&mut wire);
        wire.push(0); // No payer proof.
        wire
    };
    let transfers = [0, 1].map(|nonce| transfer(nonce, height));
    let block = node.fixture_payment(parent, sender, &transfers).unwrap();
    let parent = node.stage(block).unwrap();
    let tip = node
        .fixture_payment(parent, sender, &[transfer(2, height + 1)])
        .unwrap();
    node.stage(tip).unwrap();
    node.follow([]).unwrap();
    node
}

/// Exercise the direct proof operations if the foreground daemon can bind.
pub(super) fn exercise(fixture: &Fixture<'_>) -> Option<()> {
    let data = fixture.data();
    let node = payment_chain(&data);
    let pin = node.read(Select::Head).unwrap();
    let head = pin.at();
    let finalized = pin.finalized().unwrap().height;
    let origin = pin.ancestor(0).unwrap();
    let ancestry = pin.ancestry_page(origin).unwrap();
    let (head_tx, head_receipt) = pin.settlement_proofs(0).unwrap();
    let absence = pin.balance_proof(&LedgerKey::Account([0xa3; 32])).unwrap();
    let historical = node.read(Select::Height(head.height - 1)).unwrap();
    let previous = historical.at();
    let historical_balance = historical
        .balance_proof(&LedgerKey::Account([0xa3; 32]))
        .unwrap();
    let historical_ancestry = historical.ancestry_page(origin).unwrap();
    let (transaction, receipt) = historical.settlement_proofs(0).unwrap();
    let receipt_path_start = 2 + transaction.len() + historical.receipts()[0].encode_to_vec().len();
    let (second, _) = historical.settlement_proofs(1).unwrap();
    let policy = AuthorityPolicy::from_table(historical.transaction_parameters().unwrap()).unwrap();
    drop(node);

    atomic_write(
        &fixture.config().join("approvals.json"),
        json!({"version":1,"data":data,"import":data})
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let cli_scope: Vec<_> = ["chain/head"]
        .into_iter()
        .chain(SCOPE.iter().copied())
        .collect();
    fixture.grants(&cli_scope, SCOPE);
    let (_daemon, endpoints) = start_finalized(fixture, head, finalized)?;
    let mut clients = Clients::new(fixture, endpoints, SCOPE);
    let at = point(head.network, head.height, head.block_id);
    let previous_at = point(previous.network, previous.height, previous.block_id);
    let genesis_at = point(origin.network, origin.height, origin.block_id);

    let account = hash_text([0xa3; 32]);
    let asset = hash_text([0; 32]);
    let balance = clients.same(
        "wallet/balance",
        &["--account", &account, "--asset", &asset, "--source", "0"],
        json!({"account":account,"asset":asset,"source":{"height":"0"}}),
    );
    let published = &balance["data"]["proof"];
    let proven = check(&mut clients, STATE, &genesis_at, published, 200);
    assert_eq!(
        proven["data"],
        json!({"at":genesis_at,"valid":true,"detail":"Verified state absence."})
    );

    let mut allowed = Vec::new();
    for (operation, name, kind, raw, expected) in [
        (
            STATE,
            "previous-state.nbe",
            ("BalanceProof", 54),
            &historical_balance,
            &previous_at,
        ),
        (
            ANCESTRY,
            "previous-ancestry.nbe",
            ("Ancestry", 56),
            &historical_ancestry,
            &previous_at,
        ),
        (
            TRANSACTION,
            "previous-tx.nbe",
            ("TxProof", 67),
            &transaction,
            &previous_at,
        ),
        (
            RECEIPT,
            "previous-receipt.nbe",
            ("ReceiptProof", 55),
            &receipt,
            &previous_at,
        ),
        (STATE, "state.nbe", ("BalanceProof", 54), &absence, &at),
        (TRANSACTION, "tx.nbe", ("TxProof", 67), &head_tx, &at),
        (
            RECEIPT,
            "receipt.nbe",
            ("ReceiptProof", 55),
            &head_receipt,
            &at,
        ),
        (ANCESTRY, "ancestry.nbe", ("Ancestry", 56), &ancestry, &at),
    ] {
        let proof = import(&mut clients, &data, name, kind, raw, Ok(expected));
        let result = check(&mut clients, operation, expected, &proof, 200);
        assert_eq!(&result["data"]["at"], expected);
        assert_eq!(result["data"]["valid"], true, "{operation}: {result}");
        if expected == &previous_at {
            assert_eq!(
                check(&mut clients, operation, &at, &proof, 404),
                error("not-found")
            );
        }
        allowed.push((operation, proof, expected));
    }

    for (operation, name, kind, mut raw) in [
        (
            STATE,
            "off-branch-state.nbe",
            ("BalanceProof", 54),
            historical_balance,
        ),
        (
            TRANSACTION,
            "off-branch.nbe",
            ("TxProof", 67),
            transaction.clone(),
        ),
    ] {
        raw[2..34].copy_from_slice(&[0x42; 32]);
        let refused = import(&mut clients, &data, name, kind, &raw, Err("unverified"));
        assert_eq!(
            check(&mut clients, operation, &previous_at, &refused, 404),
            error("not-found")
        );
    }

    let wrong = point(head.network, head.height, [0x42; 32]);
    for (operation, proof, _) in &allowed {
        let rejected = check(&mut clients, operation, &wrong, proof, 409);
        assert_eq!(rejected["error"]["code"], "wrong-branch");
    }

    let mut wrong_state = absence.clone();
    wrong_state[36] ^= 1; // Ledger root inside the complete State.
    let witness = witness_offset(&transaction, policy);
    let mut wrong_witness = transaction.clone();
    *wrong_witness.last_mut().unwrap() ^= 1; // Same path shape, different witness root.
    let wrong_receipt = {
        let mut raw = receipt.clone();
        *raw.last_mut().unwrap() ^= 1; // Its transaction and witness remain valid.
        raw
    };
    for (operation, name, kind, raw, expected) in [
        (
            STATE,
            "wrong-state.nbe",
            ("BalanceProof", 54),
            wrong_state,
            &at,
        ),
        (
            TRANSACTION,
            "wrong-witness.nbe",
            ("TxProof", 67),
            wrong_witness,
            &previous_at,
        ),
        (
            RECEIPT,
            "wrong-receipt.nbe",
            ("ReceiptProof", 55),
            wrong_receipt,
            &previous_at,
        ),
    ] {
        let proof = import(&mut clients, &data, name, kind, &raw, Ok(expected));
        let rejected = check(&mut clients, operation, expected, &proof, 200);
        assert_eq!(rejected["data"]["valid"], false, "{rejected}");
    }

    // Structurally invalid proof objects fail at import, before a reference
    // can name them. Their exact locators remain unavailable to the reads.
    let swapped_witness = [
        &transaction[..witness],
        &second[witness_offset(&second, policy)..],
    ]
    .concat();
    let mut bad_receipt_count = receipt[..receipt_path_start].to_vec();
    ListProof::new(0, 1, vec![])
        .unwrap()
        .encode(&mut bad_receipt_count);
    let mut broken = ancestry;
    broken[2] ^= 1; // The claimed ancestor no longer matches the first header's parent.
    for (operation, name, kind, raw) in [
        (
            TRANSACTION,
            "swapped-index.nbe",
            ("TxProof", 67),
            swapped_witness,
        ),
        (
            RECEIPT,
            "bad-count.nbe",
            ("ReceiptProof", 55),
            bad_receipt_count,
        ),
        (ANCESTRY, "broken-link.nbe", ("Ancestry", 56), broken),
    ] {
        let proof = import(
            &mut clients,
            &data,
            name,
            kind,
            &raw,
            Err("invalid-argument"),
        );
        assert_eq!(
            check(&mut clients, operation, &at, &proof, 404),
            error("not-found")
        );
    }

    fixture.grants(&["chain/head"], &["chain/head"]);
    for (operation, proof, expected) in allowed {
        assert_eq!(
            check(&mut clients, operation, expected, &proof, 403),
            error("permission-denied")
        );
    }
    clients.mcp.close();
    Some(())
}
