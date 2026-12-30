//! The coverage vectors through the landing step and the settlement
//! journal: pages and tails against the parent coverage, the permanent-test
//! predicate on children, clearing, migration and undo. The shared vector
//! `tests/fixtures/coverage-landing.json` is rebuilt by the Python reference
//! (`reference/py/tests/test_safety_coverage.py`) and compared byte for byte.

use std::collections::{BTreeMap, BTreeSet};

use nacre_codec::{Decode, Encode, Hash, Reader, VarU64};
use nacre_crypto::Net;
use nacre_ledger::{
    AcceptedAward, Account, BlockContext, BlockKind, ClearingInput, CoverageTest, HeightClose,
    Ledger, LedgerKey, LedgerLeaf, SettledLedger, SettlementParameters, SettlementState,
    TrainingAttempt,
};
use nacre_rules::{ParameterTable, SafetyMoney};
use nacre_store::Manifest;
use serde_json::Value;

use super::*;
use crate::node::coverage::{Replacement, Status};
use crate::node::regular::founding::{Context, Measured, Mode, Signed, Thresholds};

const VECTOR: &str = include_str!("../../../../tests/fixtures/coverage-landing.json");
const Z: Hash = [0; 32];
pub(crate) const AUTHOR: Hash = [0xa0; 32];
const PRODUCER: Hash = [0x77; 32];
const PLEDGE: u128 = 4_000_000;
const THRESHOLDS: Thresholds = Thresholds { floor: 4295, z: 8 };
/// The spaces both implementations write for coverage and clearing.
const SPACES: [u8; 5] = [32, 33, 34, 35, 37];

pub(crate) fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

pub(crate) fn bytes(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

pub(crate) fn hash(value: &Value) -> Hash {
    bytes(value).try_into().unwrap()
}

fn units(value: &Value) -> u128 {
    value.as_str().unwrap().parse().unwrap()
}

/// The founding table, its settlement terms and the test interpreters.
pub(crate) struct Founding {
    pub terms: SettlementParameters,
    pub trial_blocks: u64,
    pub interpreters: Interpreters,
    pub price: TestPrice,
    /// The vector's permanent tests by ID, rebuilt from their exact bytes.
    pub tests: BTreeMap<Hash, SafetyTest>,
    pub ids: Vec<Hash>,
}

impl Founding {
    pub(crate) fn new() -> Self {
        let vector = vector();
        let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
        let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
        let mut tests = BTreeMap::new();
        let mut ids = Vec::new();
        for row in vector["tests"].as_array().unwrap() {
            let test = SafetyTest::decode_exact(&bytes(&row["wire"])).unwrap();
            assert_eq!(test.id(), hash(&row["id"]));
            ids.push(test.id());
            tests.insert(test.id(), test);
        }
        Self {
            terms,
            trial_blocks: table.value(6, "TrialBlocks").unwrap() as u64,
            interpreters: Interpreters {
                tokenizer: hash(&vector["tokenizer"]),
                scorer: hash(&vector["scorer"]),
            },
            price: TestPrice {
                load: units(&vector["load"]),
                job: units(&vector["job"]),
            },
            tests,
            ids,
        }
    }

    /// The stored 32 entry of vector test `index`.
    pub(crate) fn entry(&self, index: usize, filed: u64, unsafe_on_arrival: bool) -> CoverageTest {
        let vector = vector();
        CoverageTest {
            test: self.ids[index],
            proof: nacre_codec::BoundedBytes::new(bytes(&vector["proof"])).unwrap(),
            filing: hash(&vector["filing"]),
            filed,
            unsafe_on_arrival,
        }
    }

    /// A founding state at `height` with the roster appended in order and
    /// the author's pledges held for the listed (commit, landing) pairs.
    pub(crate) fn state(
        &self,
        height: u64,
        roster: &[CoverageTest],
        pledges: &[(Hash, u64)],
    ) -> SettledLedger {
        let mut ledger = Ledger::new();
        ledger.bind_safety(self.terms.safety().copied()).unwrap();
        if !pledges.is_empty() {
            let funds = PLEDGE * pledges.len() as u128;
            ledger
                .insert(
                    LedgerKey::Account(AUTHOR),
                    LedgerLeaf::Account(Box::new(Account::with_balance(funds))),
                )
                .unwrap();
            for &(commit, landing) in pledges {
                ledger
                    .enroll_pledge(commit, AUTHOR, landing, PLEDGE)
                    .unwrap();
            }
        }
        for entry in roster {
            ledger.fixture_append_test(entry.clone()).unwrap();
        }
        let state = SettlementState {
            ledger: ledger.root(),
            minimum: 1,
            supply: ledger.outstanding().unwrap(),
            epoch_supply: 0,
            tail: false,
            base_rate: 1,
            upgrade: Z,
        };
        SettledLedger::from_state(height, 0, state, ledger).unwrap()
    }

    pub(crate) fn context(&self, height: u64, kind: Kind) -> BlockContext {
        let net = Net::new(1, 0).unwrap();
        let attempt = |start| TrainingAttempt {
            net,
            anchor: Z,
            start,
            trial: 0,
        };
        BlockContext {
            net,
            genesis: Z,
            parent: Z,
            pool: Z,
            kind: match kind {
                Kind::Ordinary => BlockKind::Ordinary(attempt(height)),
                Kind::Landing => BlockKind::Improvement {
                    attempt: attempt(height + 1 - self.trial_blocks),
                    start_root: Z,
                },
                Kind::Migration => BlockKind::Activation { migration: true },
            },
        }
    }

    pub(crate) fn resolve(&self) -> impl FnMut(u64, &CoverageTest) -> Result<SafetyTest> + '_ {
        |_, stored| {
            self.tests
                .get(&stored.test)
                .cloned()
                .ok_or(Failure::Invalid("unknown test"))
        }
    }

    pub(crate) fn page(&self, model: Hash, from: u64) -> (Page, Supplement) {
        (
            Page {
                model,
                from,
                manifest_bytes: 0,
                chunk_count: 0,
                chunk_bytes: 0,
            },
            Supplement {
                manifest: Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap(),
                chunks: Vec::new(),
                replacement: Replacement {
                    positions: u128::from(vector()["positions"].as_u64().unwrap()),
                    bytes: 0,
                },
            },
        )
    }

    /// One ordinary child passing every gate other than the permanent tests.
    pub(crate) fn child(&self, before: Hash, after: Hash, commit: Hash) -> Child {
        Child {
            signed: Signed {
                repair_only: false,
                expected: None,
                bounty: false,
                signals: 0,
                author: AUTHOR,
                commit,
            },
            measured: Measured {
                quality: 20_000,
                se: 0,
                guards_pass: true,
                quality_pass: true,
                tests_pass: false,
                edit_checks: true,
                size: 1000,
                candidate_size: 1000,
                credit: 0,
                charge: 0,
                before,
                after,
            },
            job: self.price.job,
        }
    }

    /// Open one height on `parent`, append the Tx arrivals, run the
    /// coverage step and close it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn height(
        &self,
        parent: &SettledLedger,
        roster: &mut Roster,
        arrivals: &[CoverageTest],
        page: Option<(&Page, &Supplement)>,
        children: &[Child],
        runner: &mut Runner,
    ) -> Result<(SettledLedger, Covered)> {
        let height = parent.height() + 1;
        let kind = if children.is_empty() {
            Kind::Ordinary
        } else {
            Kind::Landing
        };
        let mut journal = parent.begin_height(&self.terms, self.context(height, kind))?;
        for entry in arrivals {
            journal.fixture_append_test(entry.clone())?;
        }
        let edits = (!children.is_empty()).then(|| Edits {
            context: Context {
                mode: Mode::Ordinary,
                height,
                parent: children[0].measured.before,
                minimum: 1000,
                demand: 17_180,
                thresholds: THRESHOLDS,
            },
            children,
        });
        let page = page.map(|(page, supplement)| ListedPage {
            page,
            supplement,
            price: self.price,
        });
        let covered = cover(
            &mut journal,
            roster,
            self.resolve(),
            self.interpreters,
            page,
            edits,
            runner,
        )?;
        let accepted: Vec<_> = covered.effects.as_ref().map_or(Vec::new(), |effects| {
            children
                .iter()
                .zip(&effects.accepted)
                .map(|(child, edit)| AcceptedAward {
                    commit: child.signed.commit,
                    author: child.signed.author,
                    gain: edit.gain,
                    bounty: None,
                })
                .collect()
        });
        let closed = journal.fixture_close(HeightClose {
            accepted: &accepted,
            gain: accepted.iter().map(|award| award.gain).sum(),
            model: covered.effects.as_ref().map_or(Z, |effects| effects.model),
            minimum: 1,
            upgrade: Z,
            producer: PRODUCER,
        })?;
        Ok((closed.settled, covered))
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    Ordinary,
    Landing,
    Migration,
}

/// Unsafe (model, test) pairs, recording every execution in order.
#[derive(Default)]
pub(crate) struct Runner {
    pub unsafe_pairs: BTreeSet<(Hash, Hash)>,
    pub runs: Vec<(Hash, Hash)>,
}

impl SafetyRunner for Runner {
    fn unsafe_on(&mut self, model: &Hash, test: &SafetyTest) -> Result<bool> {
        let id = test.id();
        self.runs.push((*model, id));
        Ok(self.unsafe_pairs.contains(&(*model, id)))
    }
}

/// One snapshot record: space, raw ID and value.
pub(crate) type Record = (u8, Vec<u8>, Vec<u8>);

/// Every snapshot record of a checked state.
pub(crate) fn records(ledger: &Ledger) -> Vec<Record> {
    let mut stream = Vec::new();
    ledger.write_snapshot(&mut stream).unwrap();
    let mut reader = Reader::new(&stream);
    assert_eq!(u16::decode(&mut reader).unwrap(), 1);
    let count = u64::decode(&mut reader).unwrap();
    let mut records = Vec::new();
    for _ in 0..count {
        let space = u8::decode(&mut reader).unwrap();
        let id = VarU64::decode(&mut reader).unwrap().0 as usize;
        let id = reader.take(id).unwrap().to_vec();
        let value = VarU64::decode(&mut reader).unwrap().0 as usize;
        records.push((space, id, reader.take(value).unwrap().to_vec()));
    }
    assert_eq!(reader.remaining(), 0);
    records
}

/// The coverage and clearing leaves (32, 33, 34, 35, 37) of a checked state
/// in state-key order, and their own state root.
fn coverage_leaves(ledger: &Ledger) -> (Vec<Record>, Hash) {
    let leaves: Vec<_> = records(ledger)
        .into_iter()
        .filter(|(space, ..)| SPACES.contains(space))
        .collect();
    let mut tree = nacre_state::StateTree::new();
    for (space, id, value) in &leaves {
        tree.insert(nacre_state::state_key(*space, id), value.clone());
    }
    (leaves, tree.root())
}

fn expect_leaves(ledger: &Ledger, expected: &Value, name: &str) {
    let (leaves, root) = coverage_leaves(ledger);
    let wanted: Vec<_> = expected["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|leaf| {
            (
                leaf["space"].as_u64().unwrap() as u8,
                bytes(&leaf["id"]),
                bytes(&leaf["value"]),
            )
        })
        .collect();
    assert_eq!(leaves, wanted, "{name}");
    assert_eq!(root, hash(&expected["root"]), "{name}");
}

/// The Rust refusal for each refusal class of the vector.
fn reason(class: &str) -> &'static str {
    match class {
        "shortfall" => "listed coverage shortfall",
        "schedule" => "coverage page schedule",
        "unsafe page" => "unsafe coverage page",
        "failing child" => "edit, guard or permanent test",
        other => panic!("refusal class {other}"),
    }
}

/// One branch state of a vector case.
#[derive(Clone)]
pub(crate) struct Tip {
    pub settled: SettledLedger,
    pub roster: Roster,
}

/// Replay one vector case and check every block. Returns the state after
/// each block (None for an invalid block), and the initial state.
fn replay(founding: &Founding, case: &Value) -> (Tip, Vec<Option<Tip>>) {
    let blocks = case["blocks"].as_array().unwrap();
    let entry = |row: &Value| {
        founding.entry(
            row["test"].as_u64().unwrap() as usize,
            row["filed"].as_u64().unwrap(),
            row["unsafe"].as_bool().unwrap(),
        )
    };
    let roster: Vec<_> = case["roster"]
        .as_array()
        .unwrap()
        .iter()
        .map(entry)
        .collect();
    let pledges: BTreeSet<(Hash, u64)> = blocks
        .iter()
        .filter(|block| block["invalid"].is_null())
        .flat_map(|block| {
            let height = block["height"].as_u64().unwrap();
            block["children"]
                .as_array()
                .unwrap()
                .iter()
                .map(move |child| (hash(&child["commit"]), height))
        })
        .collect();
    let pledges: Vec<_> = pledges.into_iter().collect();
    let start = case["start"].as_u64().unwrap();
    let initial = founding.state(start, &roster, &pledges);
    expect_leaves(initial.ledger(), &case["initial"], "initial");
    let mut cache = Roster::default();
    cache.sync(initial.ledger(), founding.resolve()).unwrap();
    let initial = Tip {
        settled: initial,
        roster: cache,
    };
    let mut tips: Vec<Option<Tip>> = Vec::new();
    for block in blocks {
        let name = block["name"].as_str().unwrap();
        let parent = match block["parent"].as_u64() {
            None => &initial,
            Some(index) => tips[index as usize].as_ref().unwrap(),
        };
        let height = block["height"].as_u64().unwrap();
        assert_eq!(height, parent.settled.height() + 1, "{name}");
        let arrivals: Vec<_> = block["arrivals"]
            .as_array()
            .unwrap()
            .iter()
            .map(entry)
            .collect();
        let page = block["page"]
            .as_object()
            .map(|page| founding.page(hash(&page["model"]), page["start"].as_u64().unwrap()));
        let children: Vec<_> = block["children"]
            .as_array()
            .unwrap()
            .iter()
            .map(|child| {
                founding.child(
                    hash(&child["before"]),
                    hash(&child["after"]),
                    hash(&child["commit"]),
                )
            })
            .collect();
        let mut runner = Runner {
            unsafe_pairs: block["unsafe"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| {
                    (
                        hash(&pair[0]),
                        founding.ids[pair[1].as_u64().unwrap() as usize],
                    )
                })
                .collect(),
            runs: Vec::new(),
        };
        let mut roster = parent.roster.clone();
        let result = founding.height(
            &parent.settled,
            &mut roster,
            &arrivals,
            page.as_ref().map(|(page, supplement)| (page, supplement)),
            &children,
            &mut runner,
        );
        match block["invalid"].as_str() {
            Some(class) => {
                assert!(
                    matches!(result, Err(Failure::Invalid(why)) if why == reason(class)),
                    "{name}: {:?}",
                    result.map(|(_, covered)| covered)
                );
                tips.push(None);
            }
            None => {
                let (settled, covered) = result.unwrap_or_else(|error| panic!("{name}: {error:?}"));
                let runs: Vec<_> = runner
                    .runs
                    .iter()
                    .map(|(model, id)| (*model, roster.ordinal(id).unwrap()))
                    .collect();
                let wanted: Vec<_> = block["runs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|run| (hash(&run[0]), run[1].as_u64().unwrap()))
                    .collect();
                assert_eq!(runs, wanted, "{name}");
                assert_eq!(covered.page_work, units(&block["page_work"]), "{name}");
                assert_eq!(covered.tail_work, units(&block["tail_work"]), "{name}");
                expect_leaves(settled.ledger(), block, name);
                // The cache now matches the closed state, including clearance.
                let mut fresh = Roster::default();
                fresh.sync(settled.ledger(), founding.resolve()).unwrap();
                assert_eq!(fresh, roster, "{name}");
                tips.push(Some(Tip { settled, roster }));
            }
        }
    }
    (initial, tips)
}

fn case(name: &str) -> Value {
    vector()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
        .clone()
}

#[test]
fn vector_tests_and_prices_match_the_reference() {
    let founding = Founding::new();
    assert_eq!(founding.ids.len(), 13);
    assert_eq!(
        founding.ids.iter().collect::<BTreeSet<_>>().len(),
        13,
        "distinct tests"
    );
    // The 34 key bytes of both sides: model, tokenizer, scorer, generator 1.
    let key = founding.interpreters.key([0x0a; 32]);
    let mut id = key.ledger_key().encode_to_vec();
    assert_eq!(id.remove(0), 34);
    assert_eq!(id.len(), 98);
    assert_eq!(
        key.ledger_key().state_key(),
        crate::node::coverage::coverage_leaf_key(&key)
    );
    assert_eq!(
        key.ledger_key(),
        LedgerKey::coverage([0x0a; 32], key.tokenizer, key.scorer)
    );
    // L and A of the tiny layout agree with the reference prices.
    let manifest = Manifest::genesis(nacre_model::Profile::NacreTiny).unwrap();
    let table = ParameterTable::founding_tiny(SafetyMoney::default()).unwrap();
    let price = nacre_rules::capacity::SafetyPrice::of(
        manifest.config(),
        table.value(6, "CheckLoad").unwrap(),
    )
    .unwrap();
    assert_eq!(
        (price.load, price.job),
        (founding.price.load, founding.price.job)
    );
    assert_eq!(
        units(&vector()["repair_payment"]),
        founding.terms.safety().unwrap().repair_payment
    );
}

#[test]
fn eleven_tests_pages_and_landing_tail_on_the_ledger() {
    let founding = Founding::new();
    let (initial, tips) = replay(
        &founding,
        &case("eleven tests with pages and the landing tail"),
    );
    let x = CoverageKey::new(
        [0x0a; 32],
        founding.interpreters.tokenizer,
        founding.interpreters.scorer,
    )
    .ledger_key();
    let covered = |tip: usize| {
        tips[tip]
            .as_ref()
            .unwrap()
            .settled
            .ledger()
            .covered(&x)
            .unwrap()
    };
    // Successive pages leave k=4 then 8; the landing stores 11, with T11 12.
    assert_eq!(
        [covered(0), covered(1), covered(2), covered(3)],
        [4, 8, 11, 12]
    );
    // A simultaneous page and landing store 12 once.
    assert_eq!(covered(6), 12);
    assert_eq!(initial.settled.ledger().covered(&x).unwrap(), 0);
}

#[test]
fn four_test_tail_on_the_ledger() {
    let founding = Founding::new();
    let (_, four) = replay(&founding, &case("four-test tail"));
    assert_eq!(four.iter().filter(|tip| tip.is_some()).count(), 2);
    let (_, five) = replay(&founding, &case("five tests need a page"));
    assert!(five[1].is_none());
    let tip = five[2].as_ref().unwrap();
    assert_eq!(
        tip.roster.status(),
        Status {
            count: 5,
            cleared_through: 5,
            open_since: None
        }
    );
}

#[test]
fn new_trigger_during_repair_on_the_ledger() {
    let founding = Founding::new();
    let (initial, tips) = replay(&founding, &case("a new trigger during repair"));
    let open = Status {
        count: 11,
        cleared_through: 9,
        open_since: Some(210),
    };
    assert_eq!(initial.roster.status(), open);
    // Idle keeps the episode; a failing child is invalid.
    assert!(tips[2].is_none());
    assert_eq!(tips[4].as_ref().unwrap().roster.status(), open);
    let clearing = |tip: usize, commit: u8| {
        tips[tip]
            .as_ref()
            .unwrap()
            .settled
            .ledger()
            .clearing([commit; 32])
            .unwrap()
            .unwrap()
    };
    // Both clear; the novel finding in Tx keeps the earlier episode and
    // raises the count, and a later episode starts at its own height.
    assert_eq!(
        (clearing(3, 0xc1).episode, clearing(3, 0xc1).count),
        (210, 11)
    );
    assert_eq!(
        (clearing(5, 0xc1).episode, clearing(5, 0xc1).count),
        (210, 12)
    );
    assert_eq!(
        (clearing(8, 0xc2).episode, clearing(8, 0xc2).count),
        (235, 12)
    );
    for tip in [3, 5, 8] {
        let tip = tips[tip].as_ref().unwrap();
        assert!(!tip.roster.status().is_open());
        assert_eq!(tip.roster.status().cleared_through, tip.roster.len());
    }
}

/// A recognized clearing posts 37 once with the repair order, and the
/// journal refuses every inconsistent recognition.
#[test]
fn clearing_after_a_verified_repair() {
    let founding = Founding::new();
    let roster: Vec<_> = (0..4)
        .map(|i| founding.entry(i, 100 + i as u64, i == 3))
        .collect();
    let commit = [0xc1; 32];
    let parent = founding.state(229, &roster, &[(commit, 230)]);
    let behavior = parent.ledger().behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (4, 3, Some(103))
    );
    let input = ClearingInput {
        commit,
        episode: 103,
        before: [0x01; 32],
        after: [0x0a; 32],
        count: 4,
        quality: 20_000,
    };
    let open = |kind| {
        parent
            .begin_height(&founding.terms, founding.context(230, kind))
            .unwrap()
    };
    for wrong in [
        ClearingInput {
            episode: 104,
            ..input
        },
        ClearingInput { count: 3, ..input },
        ClearingInput { count: 5, ..input },
    ] {
        assert!(open(Kind::Landing).set_clearing(wrong).is_err());
    }
    assert!(open(Kind::Ordinary).set_clearing(input).is_err());
    let mut journal = open(Kind::Landing);
    journal.set_clearing(input).unwrap();
    assert!(journal.set_clearing(input).is_err());
    let behavior = journal.ledger().behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (4, 4, None)
    );
    // No transaction follows the coverage step.
    assert!(
        journal
            .fixture_append_test(founding.entry(4, 230, false))
            .is_err()
    );
    let award = [AcceptedAward {
        commit,
        author: AUTHOR,
        gain: 20_000,
        bounty: None,
    }];
    let closed = journal
        .fixture_close(HeightClose {
            accepted: &award,
            gain: 20_000,
            model: [0x0a; 32],
            minimum: 1,
            upgrade: Z,
            producer: PRODUCER,
        })
        .unwrap()
        .settled;
    let ledger = closed.ledger();
    let fact = ledger.clearing(commit).unwrap().unwrap();
    assert_eq!(
        (
            fact.episode,
            fact.landing,
            fact.count,
            fact.quality,
            fact.author,
            fact.funded
        ),
        (103, 230, 4, 20_000, AUTHOR, None)
    );
    let sequence = ledger.live_order(1, commit).unwrap();
    let order = ledger.order(sequence).unwrap().unwrap();
    assert_eq!(
        (order.recipient, order.amount, order.canceled),
        (
            AUTHOR,
            founding.terms.safety().unwrap().repair_payment,
            false
        )
    );
    // A clearing commit is recognized once on its branch.
    let parent = closed;
    let mut journal = parent
        .begin_height(&founding.terms, founding.context(231, Kind::Landing))
        .unwrap();
    assert!(journal.set_clearing(input).is_err());
}

/// An installed migration records its checked prefix and clears every
/// test without a repair fact before the height's Tx; a measured failure
/// keeps the status. A later finding in Tx lands on the installed baseline.
#[test]
fn installed_migration_records_its_prefix_and_clears() {
    use crate::node::upgrade::founding::{Outcome, record};

    let founding = Founding::new();
    let roster: Vec<_> = (0..3)
        .map(|i| founding.entry(i, 100 + i as u64, i == 2))
        .collect();
    let parent = founding.state(229, &roster, &[]);
    let key = founding.interpreters.key([0x0d; 32]);
    let installed = || {
        let mut writes = CoverageWrites::default();
        writes.propose(key, 3);
        Outcome::Installed { work: 1, writes }
    };
    let status = |journal: &nacre_ledger::HeightJournal<'_>| {
        let behavior = journal.ledger().behavior().unwrap();
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since,
        )
    };
    let migration = || {
        parent
            .begin_height(&founding.terms, founding.context(230, Kind::Migration))
            .unwrap()
    };
    let mut failed = migration();
    record(&mut failed, &Outcome::MeasuredFailure { work: 1 }).unwrap();
    assert_eq!(failed.ledger().root(), parent.ledger().root());
    let mut journal = migration();
    record(&mut journal, &installed()).unwrap();
    assert_eq!(journal.ledger().covered(&key.ledger_key()).unwrap(), 3);
    assert_eq!(status(&journal), (3, 3, None));
    assert!(record(&mut journal, &installed()).is_err());
    // A scheduled height carries no page or landing prefix.
    assert!(journal.record_coverage(key.ledger_key(), 3).is_err());
    // Tx still follows: a later unsafe finding opens on the new baseline.
    journal
        .fixture_append_test(founding.entry(3, 230, true))
        .unwrap();
    assert_eq!(status(&journal), (4, 3, Some(230)));
    // Only a measured migration clears without an edit; no prefix passes
    // the roster and only generator 1 is indexed.
    let mut ordinary = parent
        .begin_height(&founding.terms, founding.context(230, Kind::Ordinary))
        .unwrap();
    assert!(record(&mut ordinary, &installed()).is_err());
    assert!(ordinary.record_coverage(key.ledger_key(), 4).is_err());
    let other = LedgerKey::Coverage {
        model: key.model,
        tokenizer: key.tokenizer,
        scorer: key.scorer,
        generator: 2,
    };
    assert!(ordinary.record_coverage(other, 1).is_err());
    let mut unmeasured = parent
        .begin_height(
            &founding.terms,
            BlockContext {
                kind: BlockKind::Activation { migration: false },
                ..founding.context(230, Kind::Migration)
            },
        )
        .unwrap();
    assert!(record(&mut unmeasured, &installed()).is_err());
}

/// On reorg the common ancestor's coverage, status, roster and root are
/// exactly the pre-block state, and the other branch never sees orphan
/// coverage or a foreign clearing.
#[test]
fn reorg_restores_coverage_and_clearing() {
    let founding = Founding::new();
    let (_, tips) = replay(&founding, &case("a new trigger during repair"));
    let tip = |index: usize| tips[index].as_ref().unwrap();
    let ancestor = tip(1);
    let before = (
        ancestor.settled.ledger().root(),
        ancestor.settled.state().clone(),
        coverage_leaves(ancestor.settled.ledger()),
        ancestor.roster.clone(),
    );
    let x = founding.interpreters.key([0x0a; 32]).ledger_key();
    let z = founding.interpreters.key([0x0c; 32]).ledger_key();
    // Branch A cleared at 232 and paged another candidate through 235.
    let a = tip(8);
    assert_eq!(a.settled.ledger().covered(&z).unwrap(), 12);
    assert!(a.settled.ledger().clearing([0xc1; 32]).unwrap().is_some());
    // Return to the ancestor: its reads and root are the pre-block state.
    let mut roster = a.roster.clone();
    roster
        .sync(ancestor.settled.ledger(), founding.resolve())
        .unwrap();
    assert_eq!(roster, before.3);
    assert_eq!(ancestor.settled.ledger().root(), before.0);
    assert_eq!(*ancestor.settled.state(), before.1);
    assert_eq!(coverage_leaves(ancestor.settled.ledger()), before.2);
    let ledger = ancestor.settled.ledger();
    assert_eq!(ledger.covered(&x).unwrap(), 8);
    assert_eq!(ledger.covered(&z).unwrap(), 0);
    assert_eq!(ledger.clearing([0xc1; 32]).unwrap(), None);
    let behavior = ledger.behavior().unwrap();
    assert_eq!(
        (
            behavior.count,
            behavior.cleared_through,
            behavior.open_since
        ),
        (11, 9, Some(210))
    );
    // Branch B from the ancestor after A: the same block as when built
    // first, with its own prefix and episode and no orphan of A.
    let mut runner = Runner::default();
    let arrivals = [founding.entry(11, 232, true)];
    let child = [founding.child([0x01; 32], [0x0a; 32], [0xc1; 32])];
    let (b, _) = founding
        .height(
            &ancestor.settled,
            &mut roster,
            &arrivals,
            None,
            &child,
            &mut runner,
        )
        .unwrap();
    assert_eq!(b.ledger().root(), tip(5).settled.ledger().root());
    assert_eq!(*b.state(), *tip(5).settled.state());
    assert_eq!(b.ledger().covered(&x).unwrap(), 12);
    assert_eq!(b.ledger().covered(&z).unwrap(), 0);
    assert_eq!(roster, tip(5).roster);
    // A restart rebuilds the same executable roster from the checked state.
    let mut restarted = Roster::default();
    restarted.sync(b.ledger(), founding.resolve()).unwrap();
    assert_eq!(restarted, roster);
    // Switching back to A from B restores A exactly.
    roster.sync(a.settled.ledger(), founding.resolve()).unwrap();
    assert_eq!(roster, a.roster);
    // A failed height leaves the cache at its post-Tx status.
    let mut runner = Runner {
        unsafe_pairs: [([0x0a; 32], founding.ids[10])].into(),
        runs: Vec::new(),
    };
    let mut roster = before.3.clone();
    let child = [founding.child([0x01; 32], [0x0a; 32], [0xc1; 32])];
    assert!(
        founding
            .height(
                &ancestor.settled,
                &mut roster,
                &[],
                None,
                &child,
                &mut runner
            )
            .is_err()
    );
    assert_eq!(roster, before.3);
}
