//! Advance the disposable checked branch around the human opening commands.
//!
//! Every archive open replays and work-checks each stored block, so one
//! child launch runs a whole list of steps on one open node.

use std::{io, io::BufRead, path::Path};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as WIRE};
use nacre_codec::{Decode, Encode, Hash, HashContext, h};
use nacre_crypto::{HybridSecretKey, RecoverySeed, SigningPurpose};
use nacre_ledger::{
    AuthRule, AuthorityPolicy, ExamOpen, ExamSeal, Outcome, PostVerdict, Proof, Signer,
    SigningContext, TxParticipant, TxSender, WalletKind,
};
use nacre_order::node::{At, Select};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{INVOKER, event, host_config};
use crate::local::{
    agent::exam_candidates,
    branch::at_value,
    codec::encode_document,
    daemon::{Headroom, Node, Options, object, open},
    exam_post::{draft, reconcile},
    human_tx::{hex, openings, pending},
    launcher::Launcher,
    obligations::{Enrollment, Kind},
    roots::Root,
};

const PAYOUT: Hash = [72; 32];

#[derive(Deserialize)]
#[serde(tag = "step", rename_all = "kebab-case")]
enum Request {
    Prepare,
    /// Block pay through `funded` goes to the exam account, later pay
    /// elsewhere. Every queued opening must have been refused.
    Advance {
        height: u64,
        funded: u64,
    },
    /// Land four seals in the next block: both drafts and one more seal for
    /// each draft under another salt.
    Seal {
        actions: [String; 2],
    },
    /// Import the opening of the escrowed seal for this draft digest, as
    /// the next transaction of the exam account.
    Import {
        digest: String,
        nonce: u64,
        proof: Option<String>,
    },
    /// Land the one locally approved opening in the next block, followed by
    /// the given directly signed openings.
    Open {
        #[serde(default)]
        failures: Vec<String>,
    },
    /// Land the one payment approved by the private terminal.
    LandWalletPayment,
    LandExamSeal,
    ScheduledExam {
        #[serde(default)]
        land: bool,
    },
}

pub(super) fn run(root: &Path) {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).unwrap();
    let requests: Vec<Request> = serde_json::from_str(&line).unwrap();
    let path = root.join("data");
    let config = Root::test_approved(&host_config(root));
    let launcher = Launcher::from_config(&config, &path).unwrap();
    let options = Options::from_fields(&object([])).unwrap();
    let (mut node, _lock) = open(&launcher, &options, &Headroom(u128::MAX)).unwrap();
    let seed = RecoverySeed::from_entropy(&[0; 32], "").unwrap();
    let key = seed.derive_hybrid(0, 0).unwrap();
    let rule = AuthRule::Single(Box::new(key.public_key().unwrap()));
    let account = h(HashContext::Account, &rule.encode_to_vec());
    let replies: Vec<_> = requests
        .into_iter()
        .map(|request| match request {
            Request::Prepare => {
                let candidates = exam_candidates(
                    &launcher,
                    [
                        &"An amber tidepool sheltered limpets beneath a shelf of basalt. "
                            .repeat(24),
                        &"Cedar shavings collected by the wheel as the carpenter shaped a violin. "
                            .repeat(24),
                    ],
                );
                json!({"account": hex(account), "candidates": candidates.map(hex)})
            }
            Request::Advance { height, funded } => {
                let pin = node.0.read(Select::Head).unwrap();
                assert!(
                    pending(&node.2, &pin).unwrap().exams.is_empty(),
                    "a refused opening reached the producer"
                );
                advance_empty(&mut node, height, |height| {
                    if height <= funded { account } else { PAYOUT }
                });
                head(&mut node, account)
            }
            Request::Seal { actions } => {
                seal(&launcher, &mut node, &key, rule.clone(), account, actions)
            }
            Request::Import {
                digest,
                nonce,
                proof,
            } => import(&launcher, &mut node, account, id(&digest), nonce, proof),
            Request::Open { failures } => open_next(&mut node, &key, account, failures),
            Request::LandExamSeal => {
                let pin = node.0.read(Select::Head).unwrap();
                let exams = pending(&node.2, &pin).unwrap().exams;
                assert_eq!(exams.len(), 1);
                land(&mut node, &exams);
                let pin = node.0.read(Select::Head).unwrap();
                let [receipt] = pin.receipts() else {
                    panic!("expected one seal receipt");
                };
                assert_eq!(receipt.outcome, Outcome::Success);
                json!({"id":hex(receipt.tx_id)})
            }
            Request::ScheduledExam { land: include } => {
                let pin = node.0.read(Select::Head).unwrap();
                let mut available = pending(&node.2, &pin).unwrap();
                openings::release(&node.0, &pin, &node.5, &mut available).unwrap();
                if include {
                    assert_eq!(available.exams.len(), 1);
                    land(&mut node, &available.exams);
                    let pin = node.0.read(Select::Head).unwrap();
                    let [receipt] = pin.receipts() else {
                        panic!("expected one opening receipt");
                    };
                    assert_eq!(receipt.outcome, Outcome::Opened(PostVerdict::Agreement));
                }
                json!(available.exams.len())
            }
            Request::LandWalletPayment => {
                let pin = node.0.read(Select::Head).unwrap();
                let payments = pending(&node.2, &pin).unwrap().payments;
                assert_eq!(payments.len(), 1);
                land(&mut node, &payments);
                let pin = node.0.read(Select::Head).unwrap();
                let [receipt] = pin.receipts() else {
                    panic!("expected one payment receipt");
                };
                assert_eq!(receipt.outcome, Outcome::Success);
                let tx = hex(receipt.tx_id);
                assert!(pending(&node.2, &pin).unwrap().payments.is_empty());
                json!({"id":tx})
            }
        })
        .collect();
    event(Value::Array(replies));
}

fn id(text: &str) -> Hash {
    *blake3::Hash::from_hex(text).unwrap().as_bytes()
}

fn document(value: &crate::local::codec::Value, shape: &str) -> Value {
    serde_json::from_slice(&encode_document(value, shape).unwrap()).unwrap()
}

/// Reconcile the exam records, then report the head, the seals still in
/// escrow there and the exam account's spendable balance there and one
/// block earlier.
fn head(node: &mut Node, account: Hash) -> Value {
    reconcile(&node.0, &mut node.5).unwrap();
    let pin = node.0.read(Select::Head).unwrap();
    let escrowed: Vec<_> = node
        .5
        .exam_filings()
        .map(|(_, row, _)| row.enrollment.id)
        .filter(|id| pin.ledger().ledger().seal(id).is_some())
        .map(hex)
        .collect();
    let parent = node
        .0
        .read_on(pin.snapshot(), Select::Height(pin.at().height - 1))
        .unwrap();
    let spendable = |pin: &nacre_order::node::ReadPin<'_>| {
        pin.ledger()
            .ledger()
            .spendable(account)
            .unwrap()
            .to_string()
    };
    json!({
        "at": document(&at_value(pin.at()), "At"),
        "finalized": pin.finalized().unwrap().height,
        "escrowed": escrowed,
        "spendable": spendable(&pin),
        "previous_spendable": spendable(&parent),
    })
}

fn advance_empty(node: &mut Node, to: u64, payout: impl Fn(u64) -> Hash) {
    let at = node.0.read(Select::Head).unwrap().at();
    let mut parent = at.block_id;
    for height in at.height + 1..=to {
        parent = node
            .0
            .stage_fixture_payment(parent, payout(height))
            .unwrap();
    }
    node.0.follow([]).unwrap();
    assert_eq!(node.0.read(Select::Head).unwrap().at().height, to);
}

fn core(at: At, account: Hash, nonce: u64, initial: Option<AuthRule>, action: &[u8]) -> Vec<u8> {
    let mut bytes = 1u16.encode_to_vec();
    at.network.encode(&mut bytes);
    at.fork.encode(&mut bytes);
    TxSender {
        participant: TxParticipant {
            account,
            lane: 0,
            nonce,
            initial,
        },
        signer: Signer::Master,
    }
    .encode_with_caps(AuthorityPolicy::default().caps, &mut bytes)
    .unwrap();
    1u128.encode(&mut bytes);
    7u128.encode(&mut bytes);
    500_000u64.encode(&mut bytes);
    (at.height + 1).encode(&mut bytes);
    bytes.extend([0, 1]); // No sponsor, one action.
    bytes.extend(action);
    bytes.push(0); // No memo.
    bytes
}

fn signed(core: &[u8], proof: &[u8]) -> Vec<u8> {
    let mut bytes = 1u16.encode_to_vec();
    bytes.extend(core);
    bytes.extend(proof);
    bytes.push(0); // No sponsor proof.
    bytes
}

fn sign(key: &HybridSecretKey, at: At, core: &[u8]) -> Vec<u8> {
    let net = nacre_crypto::Net::new(at.network, at.fork).unwrap();
    let purpose = SigningPurpose::Tx;
    let ctx = SigningContext::from_core(net, purpose, purpose.signer_role(), core).unwrap();
    let proof = Proof::new(vec![key.sign(ctx.message()).unwrap()]).unwrap();
    signed(core, &proof.encode_to_vec())
}

fn seal(
    launcher: &Launcher,
    node: &mut Node,
    key: &HybridSecretKey,
    rule: AuthRule,
    account: Hash,
    actions: [String; 2],
) -> Value {
    let [first, second] = actions.map(|action| {
        let bytes = WIRE.decode(action).unwrap();
        assert_eq!(bytes[0], 56);
        draft(
            launcher,
            ExamSeal::decode_exact(&bytes[1..]).unwrap(),
            [0; 32],
        )
        .unwrap()
    });
    let extra = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        bytes[33] ^= 1; // An extra commitment to the same content, with a different salt.
        bytes
    };
    let reverted = extra(&first);
    let mismatch = extra(&second);
    let pin = node.0.read(Select::Head).unwrap();
    let at = pin.at();
    let mut transactions = Vec::new();
    let mut seals = Vec::new();
    let mut failures = Vec::new();
    for (nonce, mut opening) in [first, second, reverted, mismatch].into_iter().enumerate() {
        let terms = ExamOpen::from_action(&opening).unwrap().terms();
        let mut action = vec![56];
        terms.encode(&mut action);
        let core = core(
            at,
            account,
            nonce as u64,
            (nonce == 0).then(|| rule.clone()),
            &action,
        );
        let seal = h(HashContext::Tx, &core);
        opening[1..33].copy_from_slice(&seal);
        node.5
            .retain_exam(
                INVOKER.principal,
                &pin,
                Enrollment {
                    id: seal,
                    submission: seal,
                    kind: Kind::Exam,
                    at,
                },
                &opening,
                at.height + 1,
                true,
            )
            .unwrap();
        transactions.push(sign(key, at, &core));
        seals.push(hex(seal));
        if nonce == 2 {
            // This content will duplicate the first checked opening.
            failures.push(WIRE.encode(opening));
        } else if nonce == 3 {
            // The terms and length match, but the salt does not match the digest.
            opening[33] ^= 1;
            failures.push(WIRE.encode(opening));
        }
    }
    land(node, &transactions);
    let pin = node.0.read(Select::Head).unwrap();
    assert_eq!(pin.at().height, at.height + 1);
    assert_eq!(pin.receipts().len(), 4);
    assert!(
        pin.receipts()
            .iter()
            .all(|receipt| receipt.outcome == Outcome::Success)
    );
    let mut reply = head(node, account);
    reply["seals"] = json!(seals);
    reply["failures"] = json!(failures);
    reply
}

fn import(
    launcher: &Launcher,
    node: &mut Node,
    account: Hash,
    digest: Hash,
    nonce: u64,
    proof: Option<String>,
) -> Value {
    let pin = node.0.read(Select::Head).unwrap();
    let (seal, terms) = node
        .5
        .exam_filings()
        .find_map(|(_, row, _)| {
            let id = row.enrollment.id;
            let escrow = pin.ledger().ledger().seal(&id)?;
            (escrow.terms.digest == digest).then_some((id, escrow.terms))
        })
        .expect("an escrowed seal for the draft");
    let action = draft(launcher, terms, seal).unwrap();
    let core = core(pin.at(), account, nonce, None, &action);
    let (kind, bytes) = match proof {
        Some(proof) => ("SignedTx", signed(&core, &WIRE.decode(proof).unwrap())),
        None => ("Tx", core.clone()),
    };
    // The node's job store holds the object store's writer lock.
    let reference = node
        .7
        .publisher_mut()
        .scoped(INVOKER.principal, &pin, None)
        .publish(kind, bytes.len() as u64, &mut bytes.as_slice())
        .unwrap();
    json!({
        "seal": hex(seal),
        "reference": document(&reference.into_value(), &format!("Ref<{kind}>")),
        "action": WIRE.encode(action),
        "id": hex(h(HashContext::Tx, &core)),
    })
}

fn land(node: &mut Node, transactions: &[Vec<u8>]) {
    let parent = node.0.read(Select::Head).unwrap().at().block_id;
    let block = node
        .0
        .fixture_payment(parent, PAYOUT, transactions)
        .unwrap();
    let block_id = node.0.stage(block).unwrap();
    node.0.follow([]).unwrap();
    assert_eq!(node.0.read(Select::Head).unwrap().at().block_id, block_id);
}

/// The receipts and native wallet events of the opening block, as the
/// producer would include it from the local queue.
fn open_next(
    node: &mut Node,
    key: &HybridSecretKey,
    account: Hash,
    failures: Vec<String>,
) -> Value {
    let pin = node.0.read(Select::Head).unwrap();
    let at = pin.at();
    let mut transactions = pending(&node.2, &pin).unwrap().exams;
    assert_eq!(transactions.len(), 1, "one locally approved opening");
    for (nonce, action) in (5..).zip(failures) {
        let action = WIRE.decode(action).unwrap();
        transactions.push(sign(key, at, &core(at, account, nonce, None, &action)));
    }
    land(node, &transactions);
    let pin = node.0.read(Select::Head).unwrap();
    let outcomes: Vec<_> = pin
        .receipts()
        .iter()
        .map(|receipt| match receipt.outcome {
            Outcome::Opened(PostVerdict::Agreement) => "agreement".to_owned(),
            Outcome::Opened(PostVerdict::Mismatch) => "mismatch".to_owned(),
            outcome => format!("{outcome:?}"),
        })
        .collect();
    let (_, events) = pin.wallet_events(at.height + 1).unwrap();
    let returns: Vec<_> = events
        .iter()
        .filter(|event| event.kind == WalletKind::ExamReturn)
        .map(|event| {
            json!({
                "id": event.id.map(hex),
                "account": hex(event.account),
                "amount": event.amount.to_string(),
                "unlock": event.unlock.map(|height| height.to_string()),
            })
        })
        .collect();
    let mut reply = head(node, account);
    reply["outcomes"] = json!(outcomes);
    reply["returns"] = json!(returns);
    reply
}
