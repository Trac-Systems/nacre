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

fn opening(tokenizer: &nacre_text::Tokenizer, base: Hash) -> Vec<u8> {
    let source_text =
        "A fixture document for checking consent, persistence and private release. ".repeat(24);
    let original = blob(source_text.as_bytes());
    let notices = blob(b"Fixture author, CC0.");
    let mut report = vec![1, 0, 0];
    text::<4091>("Fixture only, synthetic source with recorded CC0 rights.").encode(&mut report);
    let provenance = blob(&report);
    let document = nacre_exam::Source {
        corpus: text("fixture"),
        uri: text("https://example.test/fixture"),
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
    let mut opening = opening(&tokenizer, base(&pin));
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
