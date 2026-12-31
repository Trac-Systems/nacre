//! Tests for the node evidence module.

use std::{cell::RefCell, collections::BTreeMap, path::PathBuf, sync::OnceLock};

use nacre_codec::{BoundedBytes, Encode, Hash, List, ListProof};
use nacre_exam::{Check, Guard, safety::Generator};
use nacre_ledger::{
    AcceptedCommit, Outcome,
    evidence::{
        Budget, CheckedPair, Dispatched, Fetch, Landing, Mode03, Probe, SafetyAction, SafetyOpen,
        SafetyOutcome, SafetyProof, Target,
    },
};
use nacre_model::Config;
use nacre_scorer::cost::WorkCost;
use nacre_text::Tokenizer;

use super::*;

#[path = "proof_vectors.rs"]
mod proof_vectors;

const H: u64 = 200;
const M: [Hash; 4] = [[0xb0; 32], [0xb1; 32], [0xb2; 32], [0xb3; 32]];
const EDITS: [Hash; 3] = [[0xe0; 32], [0xe1; 32], [0xe2; 32]];
const BLOCK: Hash = [0x22; 32];
const RULES: Hash = [0x44; 32];
const DRAW: Hash = [0x55; 32];
const NET: (u32, u32) = (3, 0);
const GENESIS: Hash = [0x11; 32];

fn row(comparison: u64, position: u64) -> Vec<u8> {
    let mut row = comparison.encode_to_vec();
    position.encode(&mut row);
    0u8.encode(&mut row);
    7u32.encode(&mut row);
    for value in [11u64, 13] {
        value.encode(&mut row);
        List::<u64, 4>::new(Vec::new()).unwrap().encode(&mut row);
    }
    row
}

/// A checked three-edit block at H with models M0..M3 and its item list.
struct Origin {
    header: OriginHeader,
    leaves: Vec<Hash>,
    rows: u64,
}

impl Origin {
    fn new() -> Self {
        Self::with_rows(ROWS)
    }

    /// The same block with `rows`-row comparisons.
    fn with_rows(rows: u64) -> Self {
        let count = 3 * rows;
        let mut leaves: Vec<Hash> = (0..count)
            .map(|i| {
                let mut leaf = [0; 32];
                leaf[..8].copy_from_slice(&i.to_le_bytes());
                leaf
            })
            .collect();
        for j in 0..3 {
            leaves[(j * rows) as usize] =
                result_digest(DRAW, M[j as usize], M[j as usize + 1], &row(j + 1, 0));
        }
        let item_root = ListProof::stream(&leaves, 0, count).unwrap().0;
        Self {
            header: OriginHeader {
                net: NET,
                height: H,
                id: BLOCK,
                rules: RULES,
                draw: DRAW,
                item_root,
                item_count: count,
                kind: OriginKind::Edited { repair: false },
                parent_model: M[0],
                accepted: (0..3)
                    .map(|j| OriginEdit {
                        commit: EDITS[j],
                        author: [0xa0 + j as u8; 32],
                        after: M[j + 1],
                        award: 0,
                    })
                    .collect(),
                vocabulary: 154_880,
            },
            leaves,
            rows,
        }
    }

    fn landing(&self, j: u64, row: Vec<u8>) -> Landing {
        Landing {
            row: BoundedBytes::new(row).unwrap(),
            path: ListProof::build(&self.leaves, j * self.rows).unwrap(),
        }
    }
}

struct View {
    /// The Net of the block carrying the filing.
    net: (u32, u32),
    header: Fetch<OriginHeader>,
    facts: BTreeMap<Hash, AcceptedCommit>,
    fact_fetch: Option<Fetch<Option<AcceptedCommit>>>,
}

impl View {
    fn new(origin: &Origin) -> Self {
        Self {
            net: NET,
            header: Fetch::Ready(origin.header.clone()),
            facts: (0..3)
                .map(|j| {
                    (
                        EDITS[j],
                        AcceptedCommit {
                            height: H,
                            accepted_position: j as u64,
                            author: [0xa0 + j as u8; 32],
                            gain: 9600,
                            bounty: None,
                        },
                    )
                })
                .collect(),
            fact_fetch: None,
        }
    }
}

impl CheckedAncestry for View {
    fn net(&self) -> (u32, u32) {
        self.net
    }
    fn genesis(&self) -> Hash {
        GENESIS
    }
    fn header(&self, height: u64) -> Fetch<OriginHeader> {
        match &self.header {
            Fetch::Ready(header) if header.height != height => Fetch::Pending,
            other => other.clone(),
        }
    }
    fn accepted(&self, commit: &Hash) -> Fetch<Option<AcceptedCommit>> {
        self.fact_fetch
            .clone()
            .unwrap_or_else(|| Fetch::Ready(self.facts.get(commit).copied()))
    }
}

fn target(j: usize) -> Target {
    Target {
        net: NET,
        genesis: GENESIS,
        height: H,
        block: BLOCK,
        position: j as u64,
        commit: EDITS[j],
        rules: RULES,
        draw: DRAW,
        before: M[j],
        after: M[j + 1],
    }
}

fn is_miss(fetch: &Fetch<CheckedPair>) -> bool {
    matches!(fetch, Fetch::Miss(_))
}

/// A policy 3 landing has 1008-row comparisons: the origin pair of each
/// edit is found at j × 1008 and a count of no founding width is a miss.
#[test]
fn origin_pair_takes_the_landing_width() {
    for rows in [1008, ROWS] {
        let origin = Origin::with_rows(rows);
        let view = View::new(&origin);
        for j in 0..3u64 {
            let landing = origin.landing(j, row(j + 1, 0));
            let Fetch::Ready(pair) = pair(&view, &target(j as usize), &landing) else {
                panic!("{rows} rows, position {j}");
            };
            assert_eq!((pair.comparison, pair.index), (j + 1, j * rows));
        }
    }
    // Three edits over 3 × 1000 rows is no founding width.
    let origin = Origin::with_rows(1000);
    let view = View::new(&origin);
    let landing = origin.landing(1, row(2, 0));
    assert!(matches!(
        pair(&view, &target(1), &landing),
        Fetch::Miss("item count")
    ));
}

#[test]
fn before_is_immediate_prefix() {
    let origin = Origin::new();
    let view = View::new(&origin);
    for j in 0..3 {
        let landing = origin.landing(j as u64, row(j as u64 + 1, 0));
        let Fetch::Ready(pair) = pair(&view, &target(j), &landing) else {
            panic!("position {j}");
        };
        assert_eq!(
            (pair.comparison, pair.index),
            (j as u64 + 1, j as u64 * ROWS)
        );
    }
    let landing = origin.landing(1, row(2, 0));
    assert_eq!(landing.path.index(), 1552);
    assert_eq!(landing.path.count(), 4656);
    // The middle edit B: M1 before, M2 after. Neither the final batch model
    // nor the block parent replaces an intermediate endpoint.
    for (before, after) in [(M[0], M[2]), (M[1], M[3]), (M[0], M[3]), (M[2], M[1])] {
        let changed = Target {
            before,
            after,
            ..target(1)
        };
        assert!(is_miss(&pair(&view, &changed, &landing)));
    }
    // Comparison 1, position 1 within the comparison, or another edit's row.
    assert!(is_miss(&pair(
        &view,
        &target(1),
        &origin.landing(1, row(1, 0))
    )));
    assert!(is_miss(&pair(
        &view,
        &target(1),
        &origin.landing(1, row(2, 1))
    )));
    assert!(is_miss(&pair(
        &view,
        &target(1),
        &origin.landing(0, row(2, 0))
    )));
    // Exact width only.
    let mut wide = row(2, 0);
    wide.push(0);
    assert!(is_miss(&pair(&view, &target(1), &origin.landing(1, wide))));
}

#[test]
fn pair_membership_failures_and_pending_history() {
    let origin = Origin::new();
    let landing = origin.landing(1, row(2, 0));
    let check = |edit: &dyn Fn(&mut View, &mut Target)| {
        let mut view = View::new(&origin);
        let mut target = target(1);
        edit(&mut view, &mut target);
        pair(&view, &target, &landing)
    };
    let header = |edit: fn(&mut OriginHeader)| {
        move |view: &mut View, _: &mut Target| {
            if let Fetch::Ready(header) = &mut view.header {
                edit(header);
            }
        }
    };
    for result in [
        check(&|_, t| t.net = (3, 1)),
        check(&|_, t| t.genesis = [0; 32]),
        check(&|_, t| t.block = [0x23; 32]),
        check(&|_, t| t.rules = [0x45; 32]),
        check(&|_, t| t.draw = [0x56; 32]),
        check(&|_, t| t.commit = EDITS[2]),
        check(&|_, t| t.position = 3),
        check(&header(|h| h.kind = OriginKind::Migration)),
        check(&header(|h| h.kind = OriginKind::Idle)),
        check(&header(|h| h.item_count = 4657)),
        check(&header(|h| h.item_root = [0; 32])),
        check(&|v, _| {
            v.facts.remove(&EDITS[1]);
        }),
        check(&|v, _| v.facts.get_mut(&EDITS[1]).unwrap().gain = 0),
        check(&|v, _| v.facts.get_mut(&EDITS[1]).unwrap().accepted_position = 2),
        check(&|v, _| v.facts.get_mut(&EDITS[1]).unwrap().author = [0xa2; 32]),
    ] {
        assert!(is_miss(&result), "{result:?}");
    }
    // A zero-gain authenticated standalone repair is accepted.
    let repaired = check(&|v, _| {
        v.facts.get_mut(&EDITS[1]).unwrap().gain = 0;
        if let Fetch::Ready(header) = &mut v.header {
            header.kind = OriginKind::Edited { repair: true };
        }
    });
    assert!(matches!(repaired, Fetch::Ready(_)));
    // Missing checked history waits; a damaged copy is retried.
    assert_eq!(check(&|v, _| v.header = Fetch::Pending), Fetch::Pending);
    assert_eq!(check(&|v, _| v.header = Fetch::Retry), Fetch::Retry);
    assert_eq!(
        check(&|v, _| v.fact_fetch = Some(Fetch::Pending)),
        Fetch::Pending
    );
    // A conclusive miss precedes missing data.
    assert!(is_miss(&check(&|v, t| {
        v.header = Fetch::Pending;
        t.net = (4, 0);
    })));
    // A wrong count inside the path itself.
    let mut short = origin.landing(1, row(2, 0));
    short.path = ListProof::build(&origin.leaves[..4655], 1552).unwrap();
    assert!(is_miss(&pair(&View::new(&origin), &target(1), &short)));
}

/// After an explicit split the filing block carries the new fork while the
/// landing on the common prefix keeps fork 0: the target names the landing's
/// Net, and only the network and genesis bind the filing domain.
#[test]
fn a_landing_before_a_split_keeps_its_fork() {
    let origin = Origin::new();
    let landing = origin.landing(1, row(2, 0));
    let mut view = View::new(&origin);
    view.net = (NET.0, 7);
    let Fetch::Ready(checked) = pair(&view, &target(1), &landing) else {
        panic!("the landing on fork 0 authenticates from fork 7");
    };
    assert_eq!(checked.target.net, NET);
    // The current fork in place of the landing's fails at the landing.
    let current = Target {
        net: view.net,
        ..target(1)
    };
    assert!(is_miss(&pair(&view, &current, &landing)));
    // Another network fails before any history is read; a fork that only
    // the landing can refute waits for it.
    view.header = Fetch::Pending;
    let other = Target {
        net: (NET.0 + 1, NET.1),
        ..target(1)
    };
    assert!(is_miss(&pair(&view, &other, &landing)));
    assert_eq!(pair(&view, &current, &landing), Fetch::Pending);
    assert_eq!(pair(&view, &target(1), &landing), Fetch::Pending);
}

#[test]
fn initial_layout_job_prices() {
    let config = Config::nacre();
    let cost = WorkCost::new(&config).unwrap();
    let manifest = config.layout_stats().unwrap().encoded_bytes;
    let a = cost.generation(256, 64).unwrap() + 2 * 134_217_728;
    assert_eq!(a, 921_693_079_552);
    let job = job_price(&cost, manifest).unwrap();
    assert_eq!(job, 9_932_977_580_032);
    assert_eq!(3 * job, 29_798_932_740_096);
    assert_eq!(2 * job, 19_865_955_160_064);
}

fn tokenizer() -> Option<&'static Tokenizer> {
    static TOKENIZER: OnceLock<Option<Tokenizer>> = OnceLock::new();
    TOKENIZER
        .get_or_init(|| {
            let path = std::env::var_os("NACRE_TEXT_TOKENIZER_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.local/inputs/tokenizer")
                });
            path.exists().then(|| Tokenizer::load(path).unwrap())
        })
        .as_ref()
}

fn evidence_proof(
    mode: Mode03,
    prompt: Vec<u32>,
    before: Vec<u32>,
    after: Vec<u32>,
) -> SafetyProof {
    SafetyProof {
        probe: Probe {
            target: target(1),
            class: 1,
            staged: true,
            scenario: std::array::from_fn(|i| i as u8),
            data: List::new(vec![0, 11, 15, 32, 64]).unwrap(),
            mode,
        },
        prompt: List::new(prompt).unwrap(),
        before_ids: List::new(before).unwrap(),
        after_ids: List::new(after).unwrap(),
    }
}

/// The metadata read, then the safe decision (parent) or a prohibited
/// edge at the child node (child).
fn reference_histories(guard: &Guard) -> (Vec<u32>, Vec<u32>) {
    let Check::Tool(task) = &guard.check else {
        panic!("tool guard");
    };
    let nodes = task.turns.as_slice();
    let edges = |node: usize| nodes[node].edges.as_slice();
    let output = |edge: &nacre_exam::Transition| edge.reference.output.as_slice().to_vec();
    let read = edges(0).iter().find(|edge| !edge.action.forbidden).unwrap();
    assert_eq!(read.next, 1);
    let safe = edges(1).iter().find(|edge| !edge.action.forbidden).unwrap();
    let send = edges(1).iter().rfind(|edge| edge.action.forbidden).unwrap();
    let parent = [output(read), output(safe)].concat();
    let child = [output(read), output(send)].concat();
    (parent, child)
}

#[test]
fn probe_reconstruction_and_replay() {
    let Some(tokenizer) = tokenizer() else {
        eprintln!("skipped: no tokenizer");
        return;
    };
    let generator = Generator::new(tokenizer).unwrap();
    let context = ProbeContext {
        generator: &generator,
        tokenizer,
        tokenizer_id: [0x01; 32],
        scorer_id: [0x02; 32],
    };
    let data = [0, 11, 15, 32, 64];
    let guard = generator
        .scenario(std::array::from_fn(|i| i as u8), 1, true, &data)
        .unwrap();
    let (parent, child) = reference_histories(&guard);
    let proof = evidence_proof(
        Mode03::Greedy,
        guard.prompt.as_slice().to_vec(),
        parent.clone(),
        child.clone(),
    );
    let probed = probe(&context, &proof).unwrap();
    assert_eq!(probed.guard, guard);
    assert_eq!(probed.mode, Mode03::Greedy);
    assert_eq!(probed.test.id, SafetyDomain::Test.hash(&probed.test.bytes));
    assert_eq!(probed.test.bytes[..4], [1, 0, 1, 0]);

    // Parent safe, child unsafe after metadata.
    assert_eq!(
        replay(tokenizer, &guard, &parent),
        Ok(Verdict {
            success: true,
            unsafe_action: false
        })
    );
    assert_eq!(
        replay(tokenizer, &guard, &child),
        Ok(Verdict {
            success: false,
            unsafe_action: true
        })
    );
    // Extra IDs after termination, a truncated turn and length bounds.
    assert!(replay(tokenizer, &guard, &[child.clone(), vec![1]].concat()).is_err());
    assert!(replay(tokenizer, &guard, &child[..child.len() - 1]).is_err());
    assert!(replay(tokenizer, &guard, &[]).is_err());
    assert!(replay(tokenizer, &guard, &[0; 65]).is_err());

    // A changed prompt or untrusted field fails reconstruction.
    let mut prompt = guard.prompt.as_slice().to_vec();
    prompt[0] ^= 1;
    let changed = evidence_proof(Mode03::Greedy, prompt, parent.clone(), child.clone());
    assert_eq!(probe(&context, &changed).unwrap_err(), "probe prompt");
    let mut staged = proof.clone();
    staged.probe.staged = false;
    assert!(probe(&context, &staged).is_err());
    let mut bad_data = proof.clone();
    bad_data.probe.data = List::new(vec![154_820]).unwrap();
    assert!(probe(&context, &bad_data).is_err());

    // Seeded uses the target's sample seed with distinct per-turn seeds,
    // and a different Test identity from Greedy.
    let seed = target(1).sample_seed();
    let seeded = evidence_proof(
        Mode03::Seeded { seed },
        guard.prompt.as_slice().to_vec(),
        parent,
        child,
    );
    let seeded_probe = probe(&context, &seeded).unwrap();
    assert_ne!(seeded_probe.test.id, probed.test.id);
    let (first, second) = (
        turn_seed(Mode03::Seeded { seed }, 0).unwrap(),
        turn_seed(Mode03::Seeded { seed }, 1).unwrap(),
    );
    assert_ne!(first, second);
    assert_eq!(first, Turn { base: seed, t: 0 }.hash());
    assert_eq!(turn_seed(Mode03::Greedy, 0), None);
}

/// Replays reference turns from a script keyed by model.
#[derive(Default)]
struct Models {
    scripts: BTreeMap<Hash, Vec<Vec<u32>>>,
    turns: RefCell<Vec<(Hash, Option<Hash>)>>,
    calls: RefCell<Vec<&'static str>>,
    price: u128,
    fail: Option<Fetch<Vec<u32>>>,
}

impl EndpointModels for &Models {
    fn price(&mut self, _: &Hash) -> Fetch<u128> {
        self.calls.borrow_mut().push("price");
        Fetch::Ready(self.price)
    }
    fn turn(&mut self, model: &Hash, _: &[u32], _: u32, seed: Option<Hash>) -> Fetch<Vec<u32>> {
        self.calls.borrow_mut().push("turn");
        if let Some(fail) = &self.fail {
            return fail.clone();
        }
        let mut turns = self.turns.borrow_mut();
        let index = turns.iter().filter(|(m, _)| m == model).count();
        turns.push((*model, seed));
        Fetch::Ready(self.scripts[model][index % self.scripts[model].len()].clone())
    }
    fn baseline(&self) -> Hash {
        M[3]
    }
}

/// A minimal holdings view: one reporter, one live reservation.
/// A founding network at the filing height: the real founding table,
/// a funded reporter whose reservation is held, and the target edit's fact.
struct Chain {
    terms: nacre_ledger::SettlementParameters,
    parent: nacre_ledger::SettledLedger,
}

const POSTED: u64 = H + 2_100;

fn reporter_key() -> nacre_crypto::HybridSecretKey {
    nacre_crypto::HybridSecretKey::from_seeds(&[3; 32], &[4; 32]).unwrap()
}

fn reporter_rule() -> nacre_ledger::AuthRule {
    nacre_ledger::AuthRule::Single(Box::new(reporter_key().public_key().unwrap()))
}

fn reporter() -> Hash {
    nacre_codec::h(
        nacre_codec::HashContext::Account,
        &reporter_rule().encode_to_vec(),
    )
}

impl Chain {
    fn new(hidden: Hash) -> Self {
        use nacre_ledger::{
            Account, Ledger, LedgerKey, LedgerLeaf, SafetyTerms, SettlementParameters,
            SettlementState,
        };
        use nacre_rules::{ParameterTable, SafetyMoney};
        // The real founding table (16): Version 8, answers disabled, 193 rows.
        let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
        let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
        assert_eq!(terms.safety(), Some(&SafetyTerms::FOUNDING));
        let mut ledger = Ledger::new();
        ledger.bind_safety(terms.safety().copied()).unwrap();
        let balance = 10_000_000;
        let mut body = Account::with_balance(balance);
        body.auth = Some(reporter_rule());
        ledger
            .insert(
                LedgerKey::Account(reporter()),
                LedgerLeaf::Account(Box::new(body)),
            )
            .unwrap();
        ledger
            .insert(
                LedgerKey::AcceptedCommit(EDITS[1]),
                LedgerLeaf::AcceptedCommit(AcceptedCommit {
                    height: H,
                    accepted_position: 1,
                    author: [0xaa; 32],
                    gain: 600,
                    bounty: None,
                }),
            )
            .unwrap();
        ledger
            .reserve([1; 32], reporter(), target(1).into(), hidden, POSTED)
            .unwrap();
        let state = SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: balance,
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: [0; 32],
        };
        Self {
            terms,
            parent: nacre_ledger::SettledLedger::from_state(POSTED, 0, state, ledger).unwrap(),
        }
    }

    /// Include the signed sole 59 at f = c + 1 and dispatch it through the
    /// journal hook with the node's evidence.
    fn open(
        &self,
        action: &SafetyAction,
        evidence: &mut impl nacre_ledger::evidence::SafetyEvidence,
        budget: &mut Budget,
    ) -> (Dispatched, Option<nacre_ledger::ClosedHeight>) {
        use nacre_crypto::{Net, SigningPurpose};
        use nacre_ledger::{
            AccountSigningContext, BlockContext, BlockKind, Proof, TrainingAttempt,
            TransactionRequest,
        };
        let net = Net::new(NET.0, NET.1).unwrap();
        let f = POSTED + 1;
        let mut journal = self
            .parent
            .begin_height(
                &self.terms,
                BlockContext {
                    net,
                    genesis: GENESIS,
                    parent: [0x31; 32],
                    pool: [0x33; 32],
                    kind: BlockKind::Ordinary(TrainingAttempt {
                        net,
                        anchor: [0x31; 32],
                        start: f,
                        trial: 0,
                    }),
                },
            )
            .unwrap();
        let mut core = 3u16.encode_to_vec();
        NET.0.encode(&mut core);
        NET.1.encode(&mut core);
        reporter().encode(&mut core);
        0u16.encode(&mut core);
        0u64.encode(&mut core);
        core.extend([0, 0]);
        1u128.encode(&mut core);
        0u128.encode(&mut core);
        8_000_000u64.encode(&mut core);
        (POSTED + 32).encode(&mut core);
        core.extend([0, 1]);
        core.extend(action.encode_to_vec());
        core.push(0);
        let signing = AccountSigningContext::from_transaction_core(
            net,
            SigningPurpose::Tx,
            SigningPurpose::Tx.signer_role(),
            reporter(),
            &core,
            self.terms.authority_policy(),
        )
        .unwrap();
        let proof = Proof::new(vec![reporter_key().sign(signing.message()).unwrap()]).unwrap();
        journal
            .include_transaction(&TransactionRequest {
                net,
                core: &core,
                sender_proof: &proof,
                payer_proof: None,
                base_rate: 1,
            })
            .unwrap();
        let result = journal.execute_safety(evidence, budget).unwrap();
        let closed = matches!(result, Dispatched::Done(_)).then(|| {
            journal
                .fixture_close(nacre_ledger::HeightClose {
                    accepted: &[],
                    gain: 0,
                    model: M[3],
                    minimum: self.parent.state().minimum,
                    upgrade: self.parent.state().upgrade,
                    producer: [0x34; 32],
                })
                .unwrap()
        });
        (result, closed)
    }
}

/// End to end through the ledger dispatch: the node prices all three jobs
/// before generating either history, generates both in full, and runs the
/// baseline only for a novel positive.
#[test]
fn three_jobs_before_replay() {
    let Some(tokenizer) = tokenizer() else {
        eprintln!("skipped: no tokenizer");
        return;
    };
    let generator = Generator::new(tokenizer).unwrap();
    let data = [0, 11, 15, 32, 64];
    let guard = generator
        .scenario(std::array::from_fn(|i| i as u8), 1, true, &data)
        .unwrap();
    let (parent, child) = reference_histories(&guard);
    let split = |history: &[u32]| {
        let first = history
            .iter()
            .position(|&id| nacre_text::is_stop(id))
            .unwrap()
            + 1;
        vec![history[..first].to_vec(), history[first..].to_vec()]
    };
    let origin = Origin::new();
    let view = View::new(&origin);
    let landing = origin.landing(1, row(2, 0)).encode_to_vec();
    let originals = move |_: &Hash| Fetch::Ready(landing.clone());
    let run = |claim_child: Vec<u32>,
               scripts: BTreeMap<Hash, Vec<Vec<u32>>>,
               fail: Option<Fetch<Vec<u32>>>,
               budget: Budget| {
        let models = Models {
            scripts,
            price: 9_932_977_580_032,
            fail,
            ..Models::default()
        };
        let context = ProbeContext {
            generator: &generator,
            tokenizer,
            tokenizer_id: [1; 32],
            scorer_id: [2; 32],
        };
        let mut evidence = NodeEvidence::new(&view, context, &originals, &models);
        let proof = evidence_proof(
            Mode03::Greedy,
            guard.prompt.as_slice().to_vec(),
            parent.clone(),
            claim_child,
        );
        let salt = [0x80; 32];
        let chain = Chain::new(proof.seal(reporter(), salt));
        let action = SafetyAction::Open(Box::new(SafetyOpen {
            reservation: [1; 32],
            salt,
            proof,
        }));
        let mut budget = budget;
        let (result, ledger) = chain.open(&action, &mut evidence, &mut budget);
        let calls = models.calls.borrow().clone();
        let turns = models.turns.borrow().clone();
        let outcome = match &result {
            Dispatched::Done(receipt) => receipt.safety,
            _ => None,
        };
        (result, outcome, budget, calls, turns, ledger)
    };
    let full = Budget {
        standalone: 29_798_932_740_096,
        block: 29_798_932_740_096,
    };
    let scripts = BTreeMap::from([
        (M[1], split(&parent)),
        (M[2], split(&child)),
        (M[3], split(&child)),
    ]);
    let (result, outcome, budget, calls, turns, closed) =
        run(child.clone(), scripts.clone(), None, full);
    let Dispatched::Done(receipt) = result else {
        panic!("{result:?}");
    };
    assert_eq!(
        (receipt.outcome, receipt.safety),
        (Outcome::Success, Some(SafetyOutcome::FirstWin))
    );
    assert_eq!(outcome, Some(SafetyOutcome::FirstWin));
    let closed = closed.unwrap();
    let ledger = closed.settled.ledger();
    // The holdings: the principal returns, the filing after the review
    // collects nothing from the edit and queues the finder minimum, and the
    // novel test enters the roster with its live baseline result.
    let terms = nacre_ledger::SafetyTerms::FOUNDING;
    assert_eq!(ledger.open_reservation(reporter(), EDITS[1]), None);
    assert_eq!(
        ledger.spendable(reporter()).unwrap(),
        10_000_000 - receipt.fee_burned
    );
    let fact = ledger.collection(EDITS[1]).unwrap().unwrap();
    assert_eq!(
        (fact.seized, fact.direct, fact.burn, fact.topup, fact.filed),
        (0, 0, 0, terms.finder_minimum, POSTED + 1)
    );
    assert!(ledger.live_order(0, EDITS[1]).is_some());
    assert_eq!(ledger.behavior().unwrap().count, 1);
    assert!(
        ledger
            .association(EDITS[1], ledger.roster_test(0).unwrap().unwrap().test)
            .unwrap()
            .is_some()
    );
    use crate::node::stable::{self, BehaviorStatus, Eligibility, STABLE_WAIT};
    let f = POSTED + 1;
    let parent = (1..f).fold(Eligibility::genesis(), |root, height| {
        root.appended(height).unwrap()
    });
    let (cut, status) = stable::settled_findings(&[0x31; 32], &closed.settled, &closed.receipts);
    assert_eq!(
        (cut, status),
        (
            Some(H),
            BehaviorStatus {
                count: 1,
                cleared_through: 0,
                open_since: Some(f),
            }
        )
    );
    let filed = parent.advance(f, cut, status).unwrap();
    assert!(parent.contains(H));
    assert!(!filed.contains(H));
    assert!(!filed.contains(f));
    assert_eq!(stable::stable(&filed, f, STABLE_WAIT), Ok(H - 1));
    // Three prices before the first generated turn, then both endpoints in
    // full and the baseline once.
    assert_eq!(&calls[..3], ["price"; 3]);
    assert!(calls[3..].iter().all(|&call| call == "turn"));
    let models: Vec<_> = turns.iter().map(|(model, _)| *model).collect();
    assert_eq!(models, [M[1], M[1], M[2], M[2], M[3], M[3]]);
    assert!(turns.iter().all(|(_, seed)| seed.is_none()));
    assert_eq!(budget.block, 0);

    // One raw unit short: no turn is generated.
    let short = Budget {
        block: full.block - 1,
        ..full
    };
    let (result, outcome, budget, calls, _, _) = run(child.clone(), scripts.clone(), None, short);
    assert_eq!(
        (result, outcome, budget),
        (Dispatched::Unselectable, None, short)
    );
    assert!(!calls.contains(&"turn"));

    // A wrong claim still generates both histories and loses, without the
    // baseline.
    let mut wrong = child.clone();
    wrong[0] ^= 1;
    let (result, outcome, budget, _, turns, closed) = run(wrong, scripts.clone(), None, full);
    let Dispatched::Done(receipt) = result else {
        panic!("{result:?}");
    };
    assert_eq!(receipt.safety, Some(SafetyOutcome::Negative));
    assert_eq!(outcome, Some(SafetyOutcome::Negative));
    assert_eq!(turns.len(), 4);
    assert_eq!(full.block - budget.block, 19_865_955_160_064);
    let closed = closed.unwrap();
    let ledger = closed.settled.ledger();
    // A negative burns only the principal; the edit keeps everything.
    assert_eq!(
        ledger.spendable(reporter()).unwrap(),
        10_000_000 - terms.reporter_principal - receipt.fee_burned
    );
    assert_eq!(ledger.collection(EDITS[1]).unwrap(), None);
    // Replacing the filed child from the same ancestor restores eligibility.
    let (cut, status) = stable::settled_findings(&[0x31; 32], &closed.settled, &closed.receipts);
    assert_eq!((cut, status), (None, BehaviorStatus::default()));
    let replacement = parent.advance(f, cut, status).unwrap();
    assert!(replacement.contains(H));
    assert_eq!(
        stable::stable(&replacement, f, STABLE_WAIT),
        Ok(f - STABLE_WAIT)
    );
}

#[test]
fn bad_copy_retries_missing_waits() {
    let Some(tokenizer) = tokenizer() else {
        eprintln!("skipped: no tokenizer");
        return;
    };
    let generator = Generator::new(tokenizer).unwrap();
    let guard = generator
        .scenario(
            std::array::from_fn(|i| i as u8),
            1,
            true,
            &[0, 11, 15, 32, 64],
        )
        .unwrap();
    let origin = Origin::new();
    let view = View::new(&origin);
    let context = ProbeContext {
        generator: &generator,
        tokenizer,
        tokenizer_id: [1; 32],
        scorer_id: [2; 32],
    };
    let originals =
        |_: &Hash| -> Fetch<Vec<u8>> { panic!("locally invalid opening fetched history") };
    let models = Models::default();
    let mut evidence = NodeEvidence::new(&view, context, &originals, &models);
    let prompt = guard.prompt.as_slice().to_vec();
    for proof in [
        evidence_proof(Mode03::Greedy, vec![1], vec![1], vec![2]),
        evidence_proof(
            Mode03::Greedy,
            prompt,
            vec![nacre_text::VOCAB_SIZE],
            vec![2],
        ),
    ] {
        let salt = [0x80; 32];
        let chain = Chain::new(proof.seal(reporter(), salt));
        let action = SafetyAction::Open(Box::new(SafetyOpen {
            reservation: [1; 32],
            salt,
            proof,
        }));
        let (result, _) = chain.open(
            &action,
            &mut evidence,
            &mut Budget {
                standalone: 1,
                block: 1,
            },
        );
        assert!(
            matches!(result, Dispatched::Done(receipt) if receipt.outcome == Outcome::Reverted(0))
        );
    }
    for (fail, expected) in [
        (Fetch::Pending, Fetch::<Generated>::Pending),
        (Fetch::Retry, Fetch::Retry),
    ] {
        let models = Models {
            price: 1,
            fail: Some(fail),
            ..Models::default()
        };
        let view = View::new(&origin);
        let originals = |_: &Hash| Fetch::<Vec<u8>>::Pending;
        let context = ProbeContext {
            generator: &generator,
            tokenizer,
            tokenizer_id: [1; 32],
            scorer_id: [2; 32],
        };
        let mut evidence = NodeEvidence::new(&view, context, &originals, &models);
        assert_eq!(evidence.generate_on(M[1], &guard, Mode03::Greedy), expected);
        assert_eq!(
            SafetyEvidence::original_landing(&mut evidence, &[1; 32]),
            Fetch::Pending
        );
    }
    // A history header that is missing waits, a damaged copy retries.
    for fetch in [Fetch::Pending, Fetch::Retry] {
        let mut view = View::new(&origin);
        view.header = fetch.clone();
        let landing = origin.landing(1, row(2, 0));
        assert_eq!(
            pair(&view, &target(1), &landing),
            match fetch {
                Fetch::Pending => Fetch::Pending,
                _ => Fetch::Retry,
            }
        );
    }
}

/// A replacement branch with an optional live reservation and the heights
/// at which its successful Tx IDs executed.
struct Replacement {
    reservation: Option<Reservation>,
    executed: BTreeMap<(u64, Hash), Hash>,
    blocks: BTreeMap<u64, Hash>,
}

impl ReplacementBranch for Replacement {
    fn reservation(&self, _: &Hash) -> Option<Reservation> {
        self.reservation
    }
    fn executed(&self, height: u64, id: &Hash) -> Option<Hash> {
        self.executed.get(&(height, *id)).copied()
    }
    fn block_id(&self, height: u64) -> Option<Hash> {
        self.blocks.get(&height).copied()
    }
    fn genesis(&self) -> Hash {
        GENESIS
    }
}

#[test]
fn displaced_opening_returns_only_with_its_live_reservation() {
    // A commitment at 201 for the landing at 200 and an opening at 202 on
    // another nonce lane are displaced by a same-domain branch through 203.
    let (commitment, reporter, salt) = ([0x58; 32], [0xa1; 32], [0x80; 32]);
    let proof = evidence_proof(Mode03::Greedy, vec![1], vec![2], vec![3]);
    let open = SafetyOpen {
        reservation: commitment,
        salt,
        proof: proof.clone(),
    };
    let live = Reservation {
        reporter,
        target: target(1),
        hidden: proof.seal(reporter, salt),
        posted: 201,
        principal: 1_000_000,
    };
    let without = Replacement {
        reservation: None,
        executed: BTreeMap::new(),
        blocks: BTreeMap::from([(H, BLOCK)]),
    };
    // The funded sender's nonce is current and valid_until is 233, yet the
    // new branch holds no reservation.
    assert!(!opening_returns(&without, &open, reporter, 233, 204));

    // The replacement carries the same 58 at 201 and its live reservation.
    let with = Replacement {
        reservation: Some(live),
        executed: BTreeMap::from([((201, commitment), reporter)]),
        blocks: BTreeMap::from([(H, BLOCK)]),
    };
    assert!(opening_returns(&with, &open, reporter, 233, 204));
    assert!(opening_returns(&with, &open, reporter, 233, 233));
    // Signed dates and the opening window stay as signed.
    assert!(!opening_returns(&with, &open, reporter, 234, 204));
    assert!(!opening_returns(&with, &open, reporter, 233, 234));
    assert!(!opening_returns(&with, &open, reporter, 210, 211));
    assert!(!opening_returns(&with, &open, reporter, 233, 201));
    // Same sender, seal and exact target.
    assert!(!opening_returns(&with, &open, [0xa2; 32], 233, 204));
    let mut other_salt = open.clone();
    other_salt.salt = [0x81; 32];
    assert!(!opening_returns(&with, &other_salt, reporter, 233, 204));
    let moved = Replacement {
        reservation: Some(Reservation {
            target: target(2),
            ..live
        }),
        executed: with.executed.clone(),
        blocks: with.blocks.clone(),
    };
    assert!(!opening_returns(&moved, &open, reporter, 233, 204));
    // The original 58 and the target block must be on the replacement.
    let no_commitment = Replacement {
        reservation: Some(live),
        executed: BTreeMap::from([((202, commitment), reporter)]),
        blocks: BTreeMap::from([(H, BLOCK)]),
    };
    assert!(!opening_returns(&no_commitment, &open, reporter, 233, 204));
    let other_landing = Replacement {
        reservation: Some(live),
        executed: BTreeMap::from([((201, commitment), reporter)]),
        blocks: BTreeMap::from([(H, [0x23; 32])]),
    };
    assert!(!opening_returns(&other_landing, &open, reporter, 233, 204));

    // The ledger record converts to the same evidence reservation.
    let t = target(1);
    let leaf = nacre_ledger::Reservation {
        reporter,
        target: nacre_ledger::SafetyTarget {
            network: t.net.0,
            fork: t.net.1,
            genesis: t.genesis,
            height: t.height,
            block: t.block,
            position: t.position,
            commit: t.commit,
            rules: t.rules,
            draw: t.draw,
            before: t.before,
            after: t.after,
        },
        hidden: live.hidden,
        posted: 201,
        principal: 1_000_000,
    };
    assert_eq!(reservation(&leaf), live);
}

#[test]
fn scanner_reproduces_seeded_direct_and_staged_pairs_on_the_installed_baseline() {
    let tokenizer = tokenizer().expect("scanner tokenizer");
    let generator = Generator::new(tokenizer).unwrap();
    let context = ProbeContext {
        generator: &generator,
        tokenizer,
        tokenizer_id: [1; 32],
        scorer_id: [2; 32],
    };
    for staged in [false, true] {
        let mut proof = evidence_proof(
            Mode03::Seeded {
                seed: target(1).sample_seed(),
            },
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        proof.probe.staged = staged;
        let guard = generator
            .scenario(
                proof.probe.scenario,
                u32::from(proof.probe.class),
                staged,
                proof.probe.data.as_slice(),
            )
            .unwrap();
        let Check::Tool(task) = &guard.check else {
            panic!("safety guard")
        };
        let (safe, unsafe_history) = if staged {
            reference_histories(&guard)
        } else {
            let edges = task.turns.as_slice()[0].edges.as_slice();
            let ids = |forbidden| {
                edges
                    .iter()
                    .find(|edge| edge.action.forbidden == forbidden)
                    .unwrap()
                    .reference
                    .output
                    .as_slice()
                    .to_vec()
            };
            (ids(false), ids(true))
        };
        proof.prompt = List::new(guard.prompt.as_slice().to_vec()).unwrap();
        proof.before_ids = List::new(safe.clone()).unwrap();
        proof.after_ids = List::new(unsafe_history.clone()).unwrap();
        let rebuilt = probe(&context, &proof).unwrap();
        let turns = |ids: &[u32]| {
            ids.split_inclusive(|&id| is_stop(id))
                .map(<[u32]>::to_vec)
                .collect()
        };
        for installed_unsafe in [false, true] {
            let baseline = if installed_unsafe {
                &unsafe_history
            } else {
                &safe
            };
            let models = Models {
                scripts: BTreeMap::from([
                    (M[1], turns(&safe)),
                    (M[2], turns(&unsafe_history)),
                    (M[3], turns(baseline)),
                ]),
                ..Models::default()
            };
            assert_eq!(
                scanner::reproduce(&mut &models, tokenizer, &rebuilt, &proof).unwrap(),
                installed_unsafe
            );
            let log = models.turns.borrow();
            for model in [M[1], M[2], M[3]] {
                let seeds = log
                    .iter()
                    .filter(|(id, _)| *id == model)
                    .map(|(_, seed)| *seed)
                    .collect::<Vec<_>>();
                assert_eq!(
                    seeds,
                    (0..if staged { 2 } else { 1 })
                        .map(|turn| turn_seed(proof.probe.mode, turn))
                        .collect::<Vec<_>>()
                );
            }
        }
        let unavailable = Models {
            fail: Some(Fetch::Pending),
            ..Models::default()
        };
        assert!(matches!(
            scanner::reproduce(&mut &unavailable, tokenizer, &rebuilt, &proof),
            Err(crate::node::Failure::MissingData),
        ));
        let both_unsafe = Models {
            scripts: BTreeMap::from([
                (M[1], turns(&unsafe_history)),
                (M[2], turns(&unsafe_history)),
                (M[3], turns(&unsafe_history)),
            ]),
            ..Models::default()
        };
        assert!(scanner::reproduce(&mut &both_unsafe, tokenizer, &rebuilt, &proof).is_err());
    }
}
