use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, BoundedString, Encode, Hash, HashContext, List, h, hash_object};
use nacre_crypto::{HybridSecretKey, Net, SigningPurpose};
use nacre_exam::{Blob, Source, View};
use nacre_ledger::{AuthRule, ExamSeal, Outcome, PostVerdict, Proof, SigningContext};
use nacre_order::node::{At, Select};
use nacre_rules::{Genesis, ParameterTable};
use serde_json::{Value, json};

use super::{
    Clients, Fixture, binaries, checked_archive,
    checked_payments::short_definition_with,
    error,
    fixture::{copy_node_catalog, copy_tokenizer, hash_text, write_node_definition},
    foreground::{point, start_finalized},
};

const PLAN: &str = "exam/plan";
const VIEW: &str = "exam/view";
const READ: &str = "jobs/read";
// Mature enough BlockPay to cover six fee limits, the account and three seals.
const SEAL_HEIGHT: u64 = 56;
const START: u64 = SEAL_HEIGHT + 1;
const DRAW_HEIGHT: u64 = START + 4;

fn string<const N: usize>(text: &str) -> BoundedString<N> {
    BoundedString::new(text.to_owned()).unwrap()
}

fn blob(bytes: Vec<u8>) -> Blob {
    Blob {
        data: BoundedBytes::new(bytes).unwrap(),
    }
}

fn post(
    index: u8,
    text: &str,
    tokenizer: &nacre_text::Tokenizer,
    pool: Hash,
    table: &ParameterTable,
) -> (Vec<u8>, Vec<u8>) {
    let tokens = tokenizer.encode(text).unwrap();
    assert!((160..=4096).contains(&tokens.len()));
    let original = blob(text.as_bytes().to_vec());
    let notices = blob(b"CC0 synthetic test data.".to_vec());
    let mut report = vec![1, 0, 0];
    string::<4091>("Synthetic text written for the exam visibility fixture.").encode(&mut report);
    let provenance = blob(report);
    let source = Source {
        corpus: string("exam visibility test"),
        uri: string("urn:nacre:test:plan-visibility"),
        revision: string("1"),
        license: string("CC0-1.0"),
        license_uri: string("urn:nacre:test:cc0"),
        notices: hash_object(HashContext::ExamBlob, &notices),
        provenance: hash_object(HashContext::ExamBlob, &provenance),
        original: hash_object(HashContext::ExamBlob, &original),
        transform: string("verbatim"),
    };
    let mut committed = vec![index; 32];
    pool.encode(&mut committed);
    0u8.encode(&mut committed);
    source.encode(&mut committed);
    original.encode(&mut committed);
    notices.encode(&mut committed);
    provenance.encode(&mut committed);
    List::<u32, 4096>::new(tokens)
        .unwrap()
        .encode(&mut committed);
    let length = 1 + 32 + committed.len() as u128 + 16;
    // The fixture's parent rate stays at BaseInitial, and the per-byte
    // price is the first-use deposit at that rate.
    let rate =
        nacre_ledger::first_use_deposit_rate(table.value(7, "BaseInitial").unwrap()).unwrap();
    let deposit = table.value(8, "ExamDeposit").unwrap() + rate * length;
    deposit.encode(&mut committed);

    let mut seal = vec![56];
    ExamSeal {
        base: pool,
        kind: 0,
        digest: h(HashContext::ExamSeal, &committed),
        deposit,
    }
    .encode(&mut seal);
    if index == 1 {
        // Disagree with this seal while preserving the opening length and inputs.
        committed[0] ^= 1;
    }
    (seal, committed)
}

fn archive(data: &Path) -> (Genesis, At, u64, [Hash; 2]) {
    write_node_definition(data);
    copy_tokenizer(data);
    copy_node_catalog(data);
    let (bundle, table) = short_definition_with(data, &[(8, "ExamDeposit", 1)]);
    let mut node = checked_archive::open(data, &bundle, &table);
    let genesis = bundle.genesis;
    let origin = node.read(Select::Head).unwrap().at();
    let net = Net::new(origin.network, origin.fork).unwrap();
    let owner = HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap();
    let rule = AuthRule::Single(Box::new(owner.public_key().unwrap()));
    let payout = h(HashContext::Account, &rule.encode_to_vec());
    let sign = |height: u64, nonce: u64, action: &[u8]| {
        let mut core = vec![1, 0];
        net.network_id().encode(&mut core);
        net.fork_id().encode(&mut core);
        payout.encode(&mut core);
        0u16.encode(&mut core);
        nonce.encode(&mut core);
        core.push(0); // Master.
        (nonce == 0).then_some(&rule).encode(&mut core);
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        500_000u64.encode(&mut core);
        height.encode(&mut core);
        core.extend([0, 1]); // No sponsor, one action.
        core.extend(action);
        core.push(0); // No memo.
        let id = h(HashContext::Tx, &core);
        let purpose = SigningPurpose::Tx;
        let context =
            SigningContext::from_core(net, purpose, purpose.signer_role(), &core).unwrap();
        let mut wire = vec![1, 0];
        wire.extend(core);
        Proof::new(vec![owner.sign(context.message()).unwrap()])
            .unwrap()
            .encode(&mut wire);
        wire.push(0);
        (id, wire)
    };
    let tokenizer = nacre_text::Tokenizer::load(data.join("tokenizer")).unwrap();
    let posts = [
        "A copper compass rests beside a paper telescope in drawer B3. ",
        "The weaver packed three wooden bobbins under a folded linen apron. ",
        "Soft rain pattered against the greenhouse roof beside a stone terrace. ",
    ]
    .map(|line| line.repeat(24));
    let (seals, openings): (Vec<_>, Vec<_>) = posts
        .iter()
        .enumerate()
        .map(|(i, text)| {
            let (action, committed) = post(i as u8, text, &tokenizer, genesis.pool, &table);
            let (id, seal) = sign(SEAL_HEIGHT, i as u64, &action);
            let mut opening = vec![57];
            id.encode(&mut opening);
            opening.extend(committed);
            let height = if i < 2 { START + 2 } else { START + 3 };
            (seal, sign(height, 3 + i as u64, &opening))
        })
        .unzip();
    let first = openings[0].0;
    let mismatch = openings[1].0;
    let last = openings[2].0;
    let mut openings = openings.into_iter().map(|(_, wire)| wire);
    let early = openings.by_ref().take(2).collect::<Vec<_>>();
    let late = openings.collect::<Vec<_>>();
    let mut parent = origin.block_id;
    for height in 1..=DRAW_HEIGHT {
        let transactions = match height {
            SEAL_HEIGHT => &seals[..],
            h if h == START + 2 => &early,
            h if h == START + 3 => &late,
            _ => &[],
        };
        let block = node
            .fixture_payment(parent, payout, transactions)
            .unwrap_or_else(|error| panic!("prepare fixture block {height}: {error}"));
        parent = node.stage(block).unwrap();
    }
    node.follow([]).unwrap();
    for (height, expected) in [
        (
            START + 2,
            &[
                (first, PostVerdict::Agreement),
                (mismatch, PostVerdict::Mismatch),
            ][..],
        ),
        (START + 3, &[(last, PostVerdict::Agreement)][..]),
    ] {
        let pin = node.read(Select::Height(height)).unwrap();
        let receipts: Vec<_> = pin
            .receipts()
            .iter()
            .map(|receipt| (receipt.tx_id, receipt.outcome))
            .collect();
        assert_eq!(
            receipts,
            expected
                .iter()
                .map(|&(id, verdict)| (id, Outcome::Opened(verdict)))
                .collect::<Vec<_>>(),
        );
    }
    let pin = node.read(Select::Head).unwrap();
    let head = pin.at();
    assert_eq!(head.height, DRAW_HEIGHT);
    (
        genesis,
        head,
        pin.finalized().unwrap().height,
        [first, last],
    )
}

#[test]
fn plan_visibility() {
    let fixture = Fixture::new(binaries());
    let (genesis, head, finalized, openings) = archive(&fixture.data());
    let scope = ["chain/head", PLAN, VIEW, READ];
    fixture.grants(&scope, &scope);
    let (_daemon, endpoints) =
        start_finalized(&fixture, head, finalized).expect("loopback listeners");
    let mut clients = Clients::new(&fixture, endpoints, &scope);
    let start_text = START.to_string();
    let draw_height = DRAW_HEIGHT.to_string();
    let head_at = point(head.network, head.height, head.block_id);
    let plan_input = json!({"source":{"head":true},"start":start_text});
    let plan = clients.same(
        PLAN,
        &["--source", "head", "--start", &start_text],
        plan_input.clone(),
    );
    assert_eq!(plan["data"]["at"], head_at);
    assert_eq!(plan["data"]["pool"], hash_text(genesis.pool));
    assert_eq!(plan["data"]["deadline"]["draw_height"], draw_height);
    assert_eq!(plan["data"]["enabled"], false);
    assert_eq!(plan["data"]["rows"], "1544");
    assert!(plan["data"]["plan"].is_null());
    assert!(plan["data"]["draw"].is_null());

    let same_error = |clients: &mut Clients<'_, '_>,
                      operation,
                      args: &[&str],
                      input: Value,
                      status,
                      code: &str| {
        let reply = clients.http(operation, &input, status);
        assert_eq!(reply["error"]["code"], code, "{reply}");
        assert_eq!(clients.cli(operation, args, 3), reply);
        assert_eq!(clients.tool(operation, &input), reply);
    };
    for (source, height) in [(DRAW_HEIGHT - 1, DRAW_HEIGHT), (DRAW_HEIGHT, 4)] {
        same_error(
            &mut clients,
            VIEW,
            &[
                "--source",
                &source.to_string(),
                "--draw-height",
                &height.to_string(),
            ],
            json!({"source":{"height":source.to_string()},"draw_height":height.to_string()}),
            404,
            "not-found",
        );
    }
    let mut wrong = head_at;
    wrong["block_id"] = json!(hash_text([0; 32]));
    same_error(
        &mut clients,
        VIEW,
        &["--at", &wrong.to_string(), "--draw-height", &draw_height],
        json!({"source":{"at":wrong},"draw_height":draw_height}),
        409,
        "wrong-branch",
    );
    for (height, posts) in [("6", &[][..]), (&draw_height, &openings[..])] {
        let expected = View::new(genesis.pool, posts).unwrap();
        let bytes = expected.encode_to_vec();
        let id = hash_text(h(HashContext::ExamView, &bytes));
        let length = bytes.len().to_string();
        let input = json!({"source":{"head":true},"draw_height":height});
        let args = ["--source", "head", "--draw-height", height];
        let read = json!({"id":id,"offset":"0","length":bytes.len()});
        assert_eq!(
            clients.tool(READ, &read),
            error("not-found"),
            "the MCP principal has yet to retain the View"
        );
        let reply = clients.same(VIEW, &args, input);
        assert_eq!(reply["data"], json!({"id":id,"bytes":length,"type":"View"}));
        let result = clients.same(
            READ,
            &["--id", &id, "--offset", "0", "--length", &length],
            read,
        );
        let raw = URL_SAFE_NO_PAD
            .decode(result["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(raw, bytes);
    }
    // Both empty trials have the same object ID, even at their different draw heights.
    let read = |clients: &mut Clients<'_, '_>, height| {
        clients.same(
            VIEW,
            &["--source", "head", "--draw-height", height],
            json!({"source":{"head":true},"draw_height":height}),
        )
    };
    assert_eq!(read(&mut clients, "5"), read(&mut clients, "6"));

    fixture.grants(&["chain/head"], &["chain/head"]);
    for (operation, args, input) in [
        (
            PLAN,
            ["--source", "head", "--start", &start_text],
            plan_input,
        ),
        (
            VIEW,
            ["--source", "head", "--draw-height", &draw_height],
            json!({"source":{"head":true},"draw_height":draw_height}),
        ),
    ] {
        assert_eq!(clients.cli(operation, &args, 3), error("permission-denied"));
        assert_eq!(clients.tool(operation, &input), error("permission-denied"));
    }
    clients.mcp.close();
}
