use nacre_codec::{BoundedBytes, BoundedString, Encode, Hash, HashContext, List, Versioned, h};
use nacre_ledger::{ExamOpen, Outcome, PostVerdict};
use nacre_order::node::Select;

use super::{
    bounty::{proof, publish},
    payment::{Funded, core, funded_with_price},
    *,
};
use crate::local::{
    exam_post::{base, deposit, reconcile},
    human_tx::{hex, pending},
    obligations::{Enrollment, Kind, Progress},
};

fn blob(bytes: &[u8]) -> Versioned<BoundedBytes<8192>, 1> {
    Versioned(BoundedBytes::new(bytes.to_vec()).unwrap())
}

fn text<const MAX: usize>(value: &str) -> BoundedString<MAX> {
    BoundedString::new(value.into()).unwrap()
}

fn opening(tokenizer: &nacre_text::Tokenizer, base: Hash, variant: &str) -> Vec<u8> {
    let source_text =
        format!("A fixture document for checking {variant}, persistence and private release. ")
            .repeat(24);
    let original = blob(source_text.as_bytes());
    let notices = blob(b"Fixture author, CC0.");
    let mut report = vec![1, 0, 0];
    text::<4091>("Fixture only, synthetic source with recorded CC0 rights.").encode(&mut report);
    let provenance = blob(&report);
    let document = nacre_exam::Source {
        corpus: text("fixture"),
        uri: text(&format!("https://example.test/{variant}")),
        revision: text("fixture revision 1"),
        license: text("CC0-1.0"),
        license_uri: text("https://example.test/license"),
        notices: h(HashContext::ExamBlob, &notices.encode_to_vec()),
        provenance: h(HashContext::ExamBlob, &provenance.encode_to_vec()),
        original: h(HashContext::ExamBlob, &original.encode_to_vec()),
        transform: text("verbatim"),
    };
    let mut action = vec![57];
    [0u8; 32].encode(&mut action);
    [43u8; 32].encode(&mut action);
    base.encode(&mut action);
    0u8.encode(&mut action);
    document.encode(&mut action);
    original.encode(&mut action);
    notices.encode(&mut action);
    provenance.encode(&mut action);
    List::<u32, 4096>::new(tokenizer.encode(&source_text).unwrap())
        .unwrap()
        .encode(&mut action);
    0u128.encode(&mut action);
    action
}

#[test]
fn open_503_reconciles_checked_receipts_and_restart() {
    let Funded {
        _tree,
        launcher,
        mut node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(true);
    let payout = sponsor.1.account;
    let tokenizer = nacre_text::Tokenizer::load(launcher.data_path().join("tokenizer")).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let mut opening = opening(&tokenizer, base(&pin), "consent");
    let funded = deposit(&pin, opening.len()).unwrap();
    let length = opening.len();
    opening[length - 16..].copy_from_slice(&funded.to_le_bytes());
    let exam = ExamOpen::from_action(&opening).unwrap();
    assert!(node.0.verify_exam_candidate(pin.snapshot(), &exam).unwrap());
    let mut action = vec![56];
    exam.terms().encode(&mut action);
    let signed = |participant, action: &[u8]| {
        let core = core(net, participant, None, action);
        let id = h(HashContext::Tx, &core);
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(&core);
        signed.extend_from_slice(&proof(&sender.0, net, &core));
        signed.push(0);
        (id, signed)
    };
    let (seal, wire) = signed(sender.1.clone(), &action);
    opening[1..33].copy_from_slice(&seal);
    node.5
        .retain_exam(
            "operator",
            &pin,
            Enrollment {
                id: seal,
                submission: seal,
                kind: Kind::Exam,
                at: pin.at(),
            },
            &opening,
            100,
            true,
        )
        .unwrap();
    publish(&mut node, payout, &[wire]);
    assert_eq!(
        node.0.read(Select::Head).unwrap().receipts()[0].outcome,
        Outcome::Success
    );
    reconcile(&node.0, &mut node.5).unwrap();
    let (_, row, _) = node.5.exam_filings().next().unwrap();
    let p = row.inclusion.unwrap().height;
    assert!(row.assignment.is_none());
    publish(&mut node, payout, &[]);
    reconcile(&node.0, &mut node.5).unwrap();
    let (_, row, _) = node.5.exam_filings().next().unwrap();
    let window = row.assignment.unwrap();
    assert_eq!(window.deadline.heights.a, p + 1);
    let close = window.deadline.heights.c;

    drop(node);
    drop(lock);
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    assert_eq!(
        node.5
            .exam_filings()
            .next()
            .unwrap()
            .1
            .assignment
            .unwrap()
            .at,
        window.at
    );
    while node.checked_head().unwrap().height < close {
        publish(&mut node, payout, &[]);
    }

    let mut participant = sender.1;
    participant.initial = None;
    participant.nonce = 1;
    let mut mismatch = opening.clone();
    mismatch[65] ^= 1;
    let (_, bad) = signed(participant.clone(), &mismatch);
    publish(&mut node, payout, &[bad]);
    reconcile(&node.0, &mut node.5).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    assert_eq!(pin.receipts()[0].outcome, Outcome::Reverted(0));
    assert!(pin.ledger().ledger().seal(&seal).is_some());
    assert!(node.5.exam_filings().next().unwrap().1.progress == Progress::Included);

    participant.nonce = 2;
    let (id, signed) = signed(participant, &opening);
    let pin = node.0.read(Select::Head).unwrap();
    let queue = node.2.wallet_pending(true).unwrap();
    let name = hex(id);
    // Reviewed at an earlier parent; the last inclusion height has passed.
    let mut stored = vec![0];
    pin.ancestor(pin.at().height - 1)
        .unwrap()
        .block_id
        .encode(&mut stored);
    pin.at().height.encode(&mut stored);
    stored.extend_from_slice(&signed);
    private::replace(&queue, &name, &stored).unwrap();
    assert!(pending(&node.2, &pin).unwrap().exams.is_empty());
    assert_eq!(
        private::read(&queue, &name, stored.len() as u64)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );

    // Reviewed at an earlier parent with its window still open: the copy
    // stays queued for the new parent instead of waiting for a new review.
    stored[33..41].copy_from_slice(&(pin.at().height + 1).to_le_bytes());
    private::replace(&queue, &name, &stored).unwrap();
    let queued = pending(&node.2, &pin).unwrap();
    assert_eq!(queued.exams, [signed]);
    assert!(queued.payments.is_empty());
    let preview = node
        .0
        .prepare_transaction_block(
            pin.snapshot(),
            payout,
            pin.next_training_block_time().unwrap(),
            [],
            queued.exams.iter().map(Vec::as_slice),
        )
        .unwrap();
    assert_eq!(
        preview.transactions.receipts[0].outcome,
        Outcome::Opened(PostVerdict::Agreement)
    );

    publish(&mut node, payout, &queued.exams);
    reconcile(&node.0, &mut node.5).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    assert_eq!(
        pin.receipts()[0].outcome,
        Outcome::Opened(PostVerdict::Agreement)
    );
    assert!(pin.ledger().ledger().seal(&seal).is_none());
    let (_, events) = pin.wallet_events(pin.at().height).unwrap();
    let event = events
        .iter()
        .find(|event| event.kind == nacre_ledger::WalletKind::ExamReturn)
        .unwrap();
    assert_eq!(event.id, Some(seal));
    assert_eq!(event.amount, funded);
    assert_eq!(event.unlock, Some(window.deadline.heights.b + 25));
}

#[tokio::test]
async fn exam_inventory_pages_include_agreed_openings_for_overlapping_starts() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};

    const OPERATIONS: &[&str] = &["exam/inventory", "jobs/read"];
    let Funded {
        _tree,
        launcher,
        mut node,
        lock,
        net,
        sender,
        sponsor,
    } = funded_with_price(true);
    let payout = sponsor.1.account;
    let tokenizer = nacre_text::Tokenizer::load(launcher.data_path().join("tokenizer")).unwrap();
    let mut openings = Vec::new();
    let mut starts = Vec::new();
    let signed = |nonce, action: &[u8]| {
        let mut participant = sender.1.clone();
        participant.nonce = nonce;
        if nonce != 0 {
            participant.initial = None;
        }
        let core = core(net, participant, None, action);
        let id = h(HashContext::Tx, &core);
        let mut signed = 1u16.encode_to_vec();
        signed.extend_from_slice(&core);
        signed.extend_from_slice(&proof(&sender.0, net, &core));
        signed.push(0);
        (id, signed)
    };
    for (nonce, variant) in ["forests", "waterways"].into_iter().enumerate() {
        let pin = node.0.read(Select::Head).unwrap();
        let mut opening = opening(&tokenizer, base(&pin), variant);
        let value = deposit(&pin, opening.len()).unwrap();
        let extent = opening.len();
        opening[extent - 16..].copy_from_slice(&value.to_le_bytes());
        let mut seal = vec![56];
        ExamOpen::from_action(&opening)
            .unwrap()
            .terms()
            .encode(&mut seal);
        let (id, wire) = signed(nonce as u64, &seal);
        opening[1..33].copy_from_slice(&id);
        publish(&mut node, payout, &[wire]);
        let pin = node.0.read(Select::Head).unwrap();
        assert_eq!(pin.receipts()[0].outcome, Outcome::Success);
        starts.push(pin.at().height + 1);
        openings.push(opening);
    }
    let mut draws = Vec::new();
    for (index, (start, opening)) in starts.into_iter().zip(openings).enumerate() {
        let pin = node.0.read(Select::Head).unwrap();
        let deadline = pin.training_trial(start).unwrap().heights;
        draws.push(deadline.s);
        while node.checked_head().unwrap().height < deadline.c {
            publish(&mut node, payout, &[]);
        }
        let (_, wire) = signed(2 + index as u64, &opening);
        publish(&mut node, payout, &[wire]);
        assert_eq!(
            node.0.read(Select::Head).unwrap().receipts()[0].outcome,
            Outcome::Opened(PostVerdict::Agreement)
        );
    }
    while node.checked_head().unwrap().height < draws[1] {
        publish(&mut node, payout, &[]);
    }
    let pin = node.0.read(Select::Head).unwrap();
    let release = pin.release();
    let at = json!({"network":net.network_id(),"fork":net.fork_id(),
        "height":pin.at().height.to_string(),"block_id":hex(pin.at().block_id)});
    let base_count = pin
        .contributor_base_documents()
        .map(|(_, loss)| loss.document)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let root = launcher.root(RootKind::Data).unwrap();
    private::replace(launcher.config(), "grants.json",
        json!({"version":1,"grants":[{"client":"cli","principal":"operator","network":at["network"],
            "fork":at["fork"],"operations":OPERATIONS}]}).to_string().as_bytes()).unwrap();
    let auth = Auth::start_locked(root, launcher.config().clone(), net, lock).unwrap();
    let admission = Admission::new(
        auth,
        Journal::open(root).unwrap(),
        node,
        Hosting::Standalone,
    );
    let handle = super::harness::attach(&admission, &launcher, OPERATIONS).await;

    let response = async |operation: &str, body: serde_json::Value| {
        request(
            &admission,
            &format!("/v1/{operation}"),
            &handle,
            body.to_string().as_bytes(),
        )
        .await
    };
    let collect = async |limit| {
        let mut rows = Vec::new();
        let mut body = json!({"at":at,"limit":limit});
        loop {
            let page = response("exam/inventory", body.clone()).await;
            assert_eq!(page["ok"], true, "{page}");
            let page = &page["data"];
            rows.extend(page["items"].as_array().unwrap().iter().cloned());
            if page["next_cursor"].is_null() {
                break;
            }
            assert_eq!(page["items"].as_array().unwrap().len(), limit);
            body["cursor"] = page["next_cursor"].clone();
        }
        rows
    };
    let rows = collect(3).await;
    assert_eq!(rows, collect(100).await);
    assert_eq!(rows.len(), base_count + 2);
    let binding = &rows[0]["binding"];
    assert_eq!(binding["at"], at);
    assert_eq!(binding["manifest"], hex(release.point.model));
    assert_eq!(binding["release"], hex(release.id()));
    assert_eq!(binding["total"], rows.len().to_string());
    let hash = |value: &serde_json::Value| {
        *blake3::Hash::from_hex(value.as_str().unwrap())
            .unwrap()
            .as_bytes()
    };
    let mut sha = Sha256::new();
    sha.update(1u16.to_le_bytes());
    for key in ["rules", "pool", "tokenizer"] {
        sha.update(hash(&binding[key]));
    }
    sha.update((rows.len() as u64).to_le_bytes());
    let mut previous = None;
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(&row["binding"], binding);
        assert_eq!(row["index"], index.to_string());
        assert_eq!(row["kind"], 26);
        assert_eq!(row["document"]["type"], "Document");
        let id = hash(&row["document"]["id"]);
        assert!(previous.is_none_or(|old| old < id));
        previous = Some(id);
        let size: u64 = row["document"]["bytes"].as_str().unwrap().parse().unwrap();
        sha.update(id);
        sha.update(size.to_le_bytes());
        sha.update([26]);
        sha.update(hash(&row["sha256"]));
        let tokens = row["token_count"].as_u64().unwrap() as u32;
        sha.update(tokens.to_le_bytes());
        let kinds = row["loss_kinds"].as_array().unwrap();
        sha.update([kinds.len() as u8]);
        sha.update(
            kinds
                .iter()
                .map(|kind| kind.as_u64().unwrap() as u8)
                .collect::<Vec<_>>(),
        );
        let base = row["base"].as_bool().unwrap();
        sha.update([u8::from(base)]);
        if !base {
            let part = response(
                "jobs/read",
                json!({
                    "id":row["document"]["id"],"length":65536,"offset":"0"
                }),
            )
            .await;
            let raw = URL_SAFE_NO_PAD
                .decode(part["data"].as_str().unwrap())
                .unwrap();
            assert_eq!(raw.len() as u64, size);
            assert_eq!(h(HashContext::ExamDocument, &raw), id);
            assert_eq!(hex(Sha256::digest(&raw).into()), row["sha256"]);
        }
    }
    assert_eq!(hex(sha.finalize().into()), binding["digest"]);
    let page = response("exam/inventory", json!({"at":at,"limit":1})).await;
    let cursor = &page["data"]["next_cursor"];
    assert!(cursor.is_string());
    let bad_limit = response("exam/inventory", json!({"at":at,"limit":2,"cursor":cursor})).await;
    assert_eq!(bad_limit["error"]["code"], "stale-cursor");
    admission
        .update(|_, node| publish(node, payout, &[]))
        .unwrap();
    let first = response("exam/inventory", json!({"at":at,"limit":1})).await;
    assert_eq!(first["error"]["code"], "stale-reference");
    let next = response("exam/inventory", json!({"at":at,"limit":1,"cursor":cursor})).await;
    assert_eq!(next["error"]["code"], "stale-cursor");
}
