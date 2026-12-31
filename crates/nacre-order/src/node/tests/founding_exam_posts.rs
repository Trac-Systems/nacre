//! Sealed exam posts on the production founding profile: block version 8,
//! OutcomeEnabled 0, Pool 4 policy 3, Tx and SignedTx 3. Each agreed core
//! decodes under the rules of its inclusion block (08 §5), so the View of
//! its trial holds exactly the outcome-0 IDs (05 One View per trial).
//!
//! A producer and a full checker record the idle draw; a competing branch
//! that omits the opening, and the return to the original branch, restore
//! the View from the winning history; the landing height disposes of every
//! seal; a restarted checker rebuilds the same View from its archive. A
//! mismatch and a reverted opening never enter the View.

use super::founding_network::*;
use super::founding_text_policy::text_bundle;
use super::*;
use nacre_codec::{BoundedBytes, BoundedString, List, hash_object};
use nacre_exam::{Blob, Public, View};
use nacre_ledger::PostVerdict;
use nacre_rules::SafetyMoney;

const KIND: u8 = 0;
const UNITS: u64 = 8_000_000;

type Node = FoundingNode<Public>;

struct TextNet {
    genesis: nacre_rules::GenesisBundle,
    table: ParameterTable,
    source: FoundingSource,
    tokenizer: Arc<Tokenizer>,
}

impl TextNet {
    fn new() -> Self {
        let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
        assert_eq!(table.founding_policy(), Some(3));
        let (bundle, source) = text_bundle(&table);
        let genesis = nacre_rules::GenesisBundle {
            genesis: bundle.genesis.clone(),
            rules: bundle.rules.clone(),
            state: bundle.state.clone(),
            upgrade: bundle.upgrade.clone(),
            zero_model: bundle.zero_model.clone(),
            initial_target: bundle.initial_target,
        };
        let tokenizer = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
            .expect("NACRE_TEXT_TOKENIZER_DIR must point to the tokenizer bundle");
        Self {
            genesis,
            table,
            source,
            tokenizer: Arc::new(Tokenizer::load(tokenizer).unwrap()),
        }
    }

    fn open(&self, dir: &Temp, check: Check) -> Node {
        let mut node = Coordinator::open(
            &dir.0,
            &self.genesis,
            &self.table,
            self.tokenizer.clone(),
            self.source.clone(),
            vec![],
            check,
        )
        .unwrap();
        node.env.tokenizer = Some(self.tokenizer.clone());
        node
    }
}

fn string<const N: usize>(text: &str) -> BoundedString<N> {
    BoundedString::new(text.to_owned()).unwrap()
}

fn blob(data: Vec<u8>) -> Blob {
    Blob {
        data: BoundedBytes::new(data).unwrap(),
    }
}

/// The 56 action and the committed bytes from salt through deposit. With
/// `tamper` the sealed token array differs from the pinned encoding of the
/// original, so its opening is a mismatch.
fn exam_post(node: &Node, text: &str, salt: u8, tamper: bool) -> (Vec<u8>, Vec<u8>) {
    let tip = node.tip();
    let base = tip.exams.active().pins().pool;
    let mut ids = node.env.tokenizer.as_deref().unwrap().encode(text).unwrap();
    assert!((160..=4096).contains(&ids.len()));
    if tamper {
        ids.reverse();
    }
    let original = blob(text.as_bytes().to_vec());
    let notices = blob(b"Private synthetic test fixture.".to_vec());
    let mut provenance = vec![1, 0, 0]; // Format 1, origin 0.
    string::<4091>("Synthetic text written for the founding exam test.").encode(&mut provenance);
    let provenance = blob(provenance);
    let source = nacre_exam::Source {
        corpus: string("nacre-order founding exam fixture"),
        uri: string("urn:nacre:test:founding-exam-posts"),
        revision: string("1"),
        license: string("CC0-1.0"),
        license_uri: string("urn:nacre:test:cc0"),
        notices: hash_object(HashContext::ExamBlob, &notices),
        provenance: hash_object(HashContext::ExamBlob, &provenance),
        original: hash_object(HashContext::ExamBlob, &original),
        transform: string("verbatim"),
    };
    let mut committed = [salt; 32].to_vec();
    base.encode(&mut committed);
    KIND.encode(&mut committed);
    source.encode(&mut committed);
    original.encode(&mut committed);
    notices.encode(&mut committed);
    provenance.encode(&mut committed);
    List::<u32, 4096>::new(ids).unwrap().encode(&mut committed);
    let length = 1 + Hash::MIN_ENCODED_LEN + committed.len() + u128::MIN_ENCODED_LEN;
    assert!(length <= nacre_ledger::EXAM_POST_BYTES);
    let rate = nacre_ledger::first_use_deposit_rate(tip.ledger.state().base_rate).unwrap();
    let deposit = tip.rules.order.value(8, "ExamDeposit") + rate * length as u128;
    deposit.encode(&mut committed);
    let mut seal = vec![56];
    ExamSeal {
        base,
        kind: KIND,
        digest: h(HashContext::ExamSeal, &committed),
        deposit,
    }
    .encode(&mut seal);
    (seal, committed)
}

fn signed_id(node: &Node, signed: &[u8]) -> Hash {
    let policy = node.tip().rules.terms.authority_policy();
    assert_eq!(policy.transaction_version(), 3, "founding Tx version");
    nacre_ledger::SignedTx::read(&mut Reader::new(signed), policy)
        .unwrap()
        .identity()
        .0
}

fn opening(seal_id: Hash, committed: &[u8]) -> Vec<u8> {
    let mut action = vec![57];
    seal_id.encode(&mut action);
    action.extend_from_slice(committed);
    action
}

/// Stage the produced input on every listed node and require one state.
fn stage_all(nodes: &mut [&mut Node], input: &BlockInput) -> Hash {
    let mut staged = None;
    for node in nodes.iter_mut() {
        let id = node.stage(input.clone()).unwrap();
        assert_eq!(*staged.get_or_insert(id), id);
        node.follow([]).unwrap();
        assert_eq!(node.tip().release.block_id, id);
    }
    staged.unwrap()
}

fn outcomes(node: &Node) -> Vec<(Hash, Outcome)> {
    node.tip()
        .receipts
        .iter()
        .map(|receipt| (receipt.tx_id, receipt.outcome))
        .collect()
}

/// The View recorded for `start` on the selected branch, its ID and the
/// draw of one fixed seed.
fn recorded(node: &Node, start: u64) -> (Vec<Hash>, Hash, Hash) {
    let head = node.read(Select::Head).unwrap();
    let state = &head.entry.state;
    let window = &state.windows[&start];
    let view = state.trial_exams[&start]
        .view(window.exam_trial())
        .unwrap_or_else(|| panic!("no View for start {start}"));
    let posts = view.view().posts().to_vec();
    let base = state.exams.catalog_at(start - 1);
    assert_eq!(
        view.view().hash(),
        View::new(base.pins().pool, &posts).unwrap().hash()
    );
    assert_eq!(
        view.count(KIND).unwrap() as usize,
        base.bucket(KIND).unwrap().len() + posts.len()
    );
    let draw = window.draw(view, [0x5e; 32]).unwrap();
    assert_eq!(draw.items().len(), 1000);
    (posts, view.view().hash(), draw.hash())
}

#[test]
fn founding_text_openings_decode_under_tx3_through_draw_reorg_landing_and_restart() {
    let _work = crate::work::test_work();
    let _funds = fixture_funds(250_000_000);
    let net = TextNet::new();
    let dirs = [Temp::new(), Temp::new(), Temp::new()];
    let mut a = net.open(&dirs[0], Check::Sample);
    let mut b = net.open(&dirs[1], Check::All);
    let mut c = net.open(&dirs[2], Check::Sample);
    let producer = [0x73; 32];

    // The fixture funds the sender after height 1.
    let (input, _) = produce(&a, producer, &[]);
    stage_all(&mut [&mut a, &mut b, &mut c], &input);

    // Three seals at p = 2 target the trial starting at 3: an honest post,
    // a post whose sealed tokens differ from the original, and one whose
    // opening comes too early.
    let honest = "A copper compass rests beside a paper telescope in drawer B3. ".repeat(24);
    let tampered = "Seven glass marbles roll along the oak shelf near the window. ".repeat(24);
    let early = "Four brass keys hang from a hook behind the pantry door today. ".repeat(24);
    let posts = [
        (&honest, 17, false),
        (&tampered, 18, true),
        (&early, 19, false),
    ]
    .map(|(text, salt, tamper)| exam_post(&a, text, salt, tamper));
    let seals: Vec<Vec<u8>> = posts
        .iter()
        .enumerate()
        .map(|(nonce, (seal, _))| signed_tx3(&a, nonce as u64, 80, UNITS, &[seal]))
        .collect();
    let seal_ids: [Hash; 3] = std::array::from_fn(|i| signed_id(&a, &seals[i]));
    let (input, outcome) = produce(&a, producer, &seals);
    assert_eq!(outcome.included, seal_ids);
    stage_all(&mut [&mut a, &mut b, &mut c], &input);
    assert_eq!(a.tip().ledger.height(), 2);
    assert!(outcomes(&a).iter().all(|(_, o)| *o == Outcome::Success));

    let tip = a.tip().release.block_id;
    let trial = a.cursors[&tip].trial_at(3).unwrap();
    let heights = trial.heights;
    assert_eq!((heights.a, heights.c, heights.s), (3, 4, 7));

    let (input, _) = produce(&a, producer, &[]);
    stage_all(&mut [&mut a, &mut b, &mut c], &input);
    // An opening at c is early: it reverts and keeps its seal pending.
    let early_open = signed_tx3(&a, 3, 80, UNITS, &[&opening(seal_ids[2], &posts[2].1)]);
    let early_id = signed_id(&a, &early_open);
    let (input, outcome) = produce(&a, producer, &[early_open]);
    assert_eq!(outcome.included, [early_id]);
    let fork = stage_all(&mut [&mut a, &mut b, &mut c], &input);
    assert!(matches!(outcomes(&a)[..], [(id, Outcome::Reverted(_))] if id == early_id));

    // Height 5 opens the honest post and the tampered one, both in Tx 3.
    let opens = [0, 1].map(|i| {
        signed_tx3(
            &a,
            4 + i as u64,
            80,
            UNITS,
            &[&opening(seal_ids[i], &posts[i].1)],
        )
    });
    let open_ids = opens.each_ref().map(|tx| signed_id(&a, tx));
    let (input, outcome) = produce(&a, producer, &opens);
    assert_eq!(outcome.included, open_ids);
    stage_all(&mut [&mut a, &mut b], &input);
    assert_eq!(
        outcomes(&a),
        [
            (open_ids[0], Outcome::Opened(PostVerdict::Agreement)),
            (open_ids[1], Outcome::Opened(PostVerdict::Mismatch)),
        ]
    );
    // The producer's preview at the draw carries the opening's Tx version.
    for _ in 6..=heights.s {
        let (input, _) = produce(&a, producer, &[]);
        stage_all(&mut [&mut a, &mut b], &input);
    }
    assert_eq!(a.tip().ledger.height(), heights.s);
    let drawn = recorded(&a, heights.a);
    assert_eq!(drawn.0, [open_ids[0]], "only the agreement enters the View");
    assert_eq!(recorded(&b, heights.a), drawn);
    // Completed openings consumed their escrows; the reverted one waits.
    let pending = |node: &Node| seal_ids.map(|id| node.tip().ledger.ledger().seal(&id).is_some());
    assert_eq!(pending(&a), [false, false, true]);

    // A competing branch from height 4 omits the openings and outgrows the
    // original: the checker's View becomes empty.
    assert_eq!(c.tip().release.block_id, fork);
    for _ in 5..=heights.s + 1 {
        let (input, _) = produce(&c, producer, &[]);
        stage_all(&mut [&mut c], &input);
        b.stage(input).unwrap();
        b.follow([]).unwrap();
    }
    assert_eq!(b.tip().release.block_id, c.tip().release.block_id);
    let omitted = recorded(&b, heights.a);
    assert!(omitted.0.is_empty());
    assert_ne!(omitted.1, drawn.1);

    // The original branch outgrows it again and restores the same View.
    for _ in 0..2 {
        let (input, _) = produce(&a, producer, &[]);
        stage_all(&mut [&mut a], &input);
        b.stage(input).unwrap();
        b.follow([]).unwrap();
    }
    assert_eq!(b.tip().release.block_id, a.tip().release.block_id);
    assert_eq!(recorded(&b, heights.a), drawn);
    assert_eq!(a.tip().ledger.state(), b.tip().ledger.state());

    // A restarted checker replays its archive, both branches included,
    // under the same rules and rebuilds the same View.
    let (tip, state) = (b.tip().release.block_id, b.tip().ledger.state().clone());
    drop(b);
    let mut b = net.open(&dirs[1], Check::All);
    assert_eq!(b.tip().release.block_id, tip);
    assert_eq!(b.tip().ledger.state(), &state);
    assert_eq!(recorded(&b, heights.a), drawn);

    // Through the landing height every seal is disposed of exactly once.
    while a.tip().ledger.height() < heights.b {
        let (input, _) = produce(&a, producer, &[]);
        stage_all(&mut [&mut a, &mut b], &input);
    }
    assert_eq!(a.tip().ledger.height(), heights.b);
    assert_eq!(a.tip().ledger.state(), b.tip().ledger.state());
    assert_eq!(a.tip().receipts, b.tip().receipts);
    // The unopened deposit burned at b.
    assert_eq!(pending(&a), [false; 3]);
    assert_eq!(pending(&b), [false; 3]);
}
