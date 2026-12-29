//! Policy-1 recovery through the node (06, Finality and recovery, and
//! 12 §§2 and 4, Storage and rollback and Sync and trust boundaries).
//!
//! The genesis state carries an active outcome clock, as a successful
//! enablement at genesis leaves it. Every later height replays one checked
//! record, and the Plan update runs at X = 168. A cold restart, an archive
//! copy taken at each boundary, a read-only inspection and a snapshot import
//! must rebuild the same branch: blocks, state, pin, clock records, Plan,
//! comparability boundary and retention extent. On Windows a byte copy is
//! refused, and each boundary copy is a snapshot import. Withheld or
//! damaged inputs wait, hold the head below the hole and heal only from
//! exact bytes.

use std::fs;

use nacre_codec::{ListProof, merkle_root};
use nacre_rules::{
    GenesisDocuments,
    outcome::{Difficulty, Family, Plan, Registry},
};

use super::super::*;
use crate::node::policy1::{
    close::{Measurement, OutcomeClock},
    recovery::{self, Dependency, Extent, GenesisOutcome, Hole, OutcomeExtent, Retention},
};

/// Heights around the first window boundary t = 144 and the first Plan
/// update X = t + 24.
const BOUNDARIES: [u64; 6] = [1, 143, 144, 167, 168, 169];

fn roster() -> Registry {
    Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: family.id == 0,
                ..family
            })
            .collect(),
    )
    .unwrap()
}

/// The measurement an active rule set installs: the active table, its
/// documents and the roster.
fn measurement(registry: &Registry) -> Measurement {
    let table = ParameterTable::active();
    let mut rules = tiny_genesis::genesis(&ParameterTable::private_tiny()).rules;
    rules.parameters = table.hash();
    let formats = GenesisDocuments::pinned().unwrap().formats().clone();
    Measurement::new(&table, Some(&(rules, formats)), registry).unwrap()
}

/// The clock a successful enablement at genesis leaves: the initial Plan,
/// comparable from height 1 and no record yet.
fn genesis_clock(registry: &Registry) -> OutcomeClock {
    OutcomeClock::test_state(
        measurement(registry),
        Difficulty::new(Plan::initial(registry), 1),
        0,
    )
}

/// Everything a rebuild must reproduce for the selected branch.
#[derive(Debug, PartialEq)]
struct Rebuilt {
    release: Release,
    chainwork: u128,
    state: nacre_ledger::SettlementState,
    pin: (u64, Hash),
    recorded: Option<(u64, u64)>,
    difficulty: Option<Difficulty>,
    measurement: Option<Measurement>,
    extent: Extent,
}

fn rebuilt<S: CatalogSource>(node: &Coordinator<S, Fixture>) -> Rebuilt {
    let tip = node.tip();
    let clock = tip.upgrades.outcome();
    Rebuilt {
        release: tip.release,
        chainwork: tip.chainwork,
        state: tip.ledger.state().clone(),
        pin: node.checkpoint(),
        recorded: clock.recorded(),
        difficulty: clock.difficulty().cloned(),
        measurement: clock.measurement().cloned(),
        extent: Extent::of(&tip).unwrap(),
    }
}

fn open(path: &Path) -> Result<Node> {
    let table = ParameterTable::private_tiny();
    Coordinator::fixture(
        path,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        Source,
        vec![],
    )
}

fn inspect(path: &Path, scratch: &Temp) -> Node {
    try_inspect(path, scratch).unwrap()
}

fn try_inspect(path: &Path, scratch: &Temp) -> Result<Node> {
    let table = ParameterTable::private_tiny();
    Coordinator::fixture_with_access(
        path,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
}

/// A byte copy is not a supported Windows restore. The redo records
/// bind each target's file ID and the copy has new ones, so a read-only
/// inspection reports the pending or replaced publication, and a writer
/// also refuses the copy.
#[cfg(windows)]
fn assert_byte_copy_refused(path: &Path, boundary: u64) {
    match try_inspect(path, &Temp::new()) {
        Err(Failure::Io(error)) => {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::WouldBlock,
                "byte copy at {boundary}: {error:?}"
            );
            assert_eq!(
                error.to_string(),
                "redo publication pending or target replaced; \
                 a byte copy of a Windows archive is not a supported restore",
                "byte copy at {boundary}"
            );
        }
        Err(other) => panic!("inspected byte copy at {boundary}: {other:?}"),
        Ok(_) => panic!("inspected byte copy at {boundary} opened"),
    }
    assert!(
        open(path).is_err(),
        "a writer opened the byte copy at {boundary}"
    );
}

/// Copy a closed archive byte for byte, keeping its directories private.
fn copy_tree(from: &Path, to: &Path) {
    #[cfg(windows)]
    crate::node::archive::private_dir(to).unwrap();
    #[cfg(not(windows))]
    fs::create_dir(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            assert!(kind.is_file(), "{:?}", entry.path());
            fs::copy(entry.path(), target).unwrap();
        }
    }
    #[cfg(not(windows))]
    fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
}

/// The first height of the selected branch whose journal record is not
/// available, through 06's walk over the branch's retained inputs.
fn journal_hole(node: &Node, order: &BlockHistory, from: u64) -> Option<Hole> {
    recovery::first_hole(order, from, |_, id| {
        recovery::availability(node.inputs.verify(&id), Dependency::Journal)
    })
    .unwrap()
}

/// A 12 §4.2 snapshot of the selected tip: ledger leaves, upgrade state and
/// model. An ordinary unfunded branch holds only the producer's account,
/// its immature credits with their due index and the permanent block facts.
struct Files {
    index: Vec<u8>,
    page: Vec<u8>,
    parts: [Vec<u8>; 3],
}

fn snapshot(node: &Node) -> Files {
    let tip = node.tip();
    let ledger = tip.ledger.ledger();
    let height = tip.release.point.height;
    let maturity = u64::try_from(node.env.rules.order.value(7, "Maturity")).unwrap();
    let producer = [1; 32];
    let mut keys = vec![LedgerKey::Account(producer)];
    for at in 1..=height {
        keys.push(LedgerKey::BlockFact { height: at });
        let unlock = at + maturity;
        let credit = LedgerKey::ImmatureCredit {
            unlock,
            account: producer,
        };
        keys.push(credit.due_key(unlock).unwrap());
        keys.push(credit);
    }
    keys.retain(|key| ledger.get(key).unwrap().is_some());
    keys.sort_by_key(LedgerKey::state_key);
    let mut leaves = vec![1, 0];
    (keys.len() as u64).encode(&mut leaves);
    for key in keys {
        let value = ledger.get(&key).unwrap().unwrap().encode_for(&key).unwrap();
        leaves.push(key.space());
        counted(&key.encode_to_vec()[1..], &mut leaves);
        counted(&value, &mut leaves);
    }
    let rules = node.nodes[&tip.release.block_id].header().unwrap().rules;
    let upgrade = UpgradeState::genesis(rules).encode_to_vec();
    let model = node
        .env
        .store
        .read_manifest(tip.release.point.model)
        .unwrap()
        .encode()
        .unwrap();
    let parts = [leaves, upgrade, model];
    let refs: Vec<_> = parts
        .iter()
        .enumerate()
        .map(|(i, part)| {
            let mut wire = vec![i as u8];
            0u64.encode(&mut wire);
            (part.len() as u32).encode(&mut wire);
            h(HashContext::SnapshotPart, part).encode(&mut wire);
            wire
        })
        .collect();
    let mut index = vec![2, 0];
    net().network_id().encode(&mut index);
    net().fork_id().encode(&mut index);
    height.encode(&mut index);
    tip.release.block_id.encode(&mut index);
    tip.ledger.state().encode(&mut index);
    tip.release.point.model.encode(&mut index);
    rules.encode(&mut index);
    merkle_root(&refs).encode(&mut index);
    3u64.encode(&mut index);
    let mut page = vec![1, 0];
    h(HashContext::SnapshotIndex, &index).encode(&mut page);
    0u64.encode(&mut page);
    page.push(3);
    for (i, item) in refs.iter().enumerate() {
        page.extend(item);
        ListProof::build(&refs, i as u64).unwrap().encode(&mut page);
    }
    Files { index, page, parts }
}

fn import(node: &mut Node, files: &Files, lookback: Vec<BlockInput>) -> Result<Switch> {
    let parts = files.parts.each_ref().map(Vec::as_slice);
    node.import_snapshot(&files.index, &[&files.page], &parts, lookback)
}

/// The selected inputs of heights `range` on `node`'s published branch.
fn inputs(node: &Node, range: std::ops::RangeInclusive<u64>) -> Vec<BlockInput> {
    let order = node.selected_order().unwrap();
    range
        .map(|height| node.retained_input(order.id_at(height).unwrap()).unwrap())
        .collect()
}

#[test]
fn cold_restart_and_boundary_copies_rebuild_the_branch() {
    let _work = crate::work::test_work();
    let registry = roster();
    let _clock = GenesisOutcome::hold(genesis_clock(&registry));
    let (dir, copies, scratch) = (Temp::new(), Temp::new(), Temp::new());
    fs::create_dir(&copies.0).unwrap();
    let mut node = dir.current_node();
    let genesis = rebuilt(&node);
    assert_eq!(genesis.recorded, Some((1, 0)));
    let mut expected = BTreeMap::from([(0, genesis)]);
    // A byte copy is not a supported Windows restore. There each
    // boundary is also taken as a snapshot with its lookback inputs.
    #[cfg(windows)]
    let mut restores = BTreeMap::new();
    let mut id = parent_id(&node);
    for boundary in BOUNDARIES {
        id = advance(&mut node, id, boundary, 1);
        node.follow([]).unwrap();
        expected.insert(boundary, rebuilt(&node));
        #[cfg(windows)]
        restores.insert(boundary, (snapshot(&node), inputs(&node, 1..=boundary)));
        drop(node);
        copy_tree(&dir.0, &copies.0.join(boundary.to_string()));
        // A cold restart at the boundary replays from genesis.
        node = dir.current_node();
        assert_eq!(rebuilt(&node), expected[&boundary], "restart at {boundary}");
    }
    // Only the update at X = 168 changed the Plan. The two windows ending
    // at t = 144 reach before genesis, so no level rises. Every record from
    // the comparability boundary through the tip is still held.
    let update = |height: u64| expected[&height].difficulty.as_ref().unwrap().last_update();
    assert_eq!(
        (update(167), update(168), update(169)),
        (None, Some(168), Some(168))
    );
    for (&height, rebuilt) in &expected {
        assert_eq!(rebuilt.recorded, Some((1, height)), "records at {height}");
        let outcome = rebuilt.extent.outcome.unwrap();
        assert_eq!(
            (outcome.records, outcome.measurement, outcome.anchor),
            (1, 1, None)
        );
        assert_eq!(rebuilt.extent.undo, (height + 1).saturating_sub(100));
        assert_eq!(rebuilt.extent.replay_from(), 0);
    }
    // An active branch exports its whole lookback from genesis.
    assert_eq!(node.export_checkpoint().unwrap().lookback_start, 0);

    // Each copy opens cold on its own, after the original moved on, as a
    // writer and as a read-only inspection. On Windows both opens refuse
    // the byte copy, so the copy is the boundary's snapshot imported into
    // a fresh directory, which then opens cold the same two ways.
    std::thread::scope(|scope| {
        let workers: Vec<_> = BOUNDARIES
            .iter()
            .map(|&boundary| {
                let path = copies.0.join(boundary.to_string());
                let clock = genesis_clock(&registry);
                #[cfg(windows)]
                let (files, lookback) = &restores[&boundary];
                scope.spawn(move || {
                    let _work = crate::work::test_work();
                    let _clock = GenesisOutcome::hold(clock);
                    let scratch = Temp::new();
                    #[cfg(windows)]
                    let (path, imported, _restored) = {
                        assert_byte_copy_refused(&path, boundary);
                        let restored = Temp::new();
                        let mut fresh = restored.current_node();
                        import(&mut fresh, files, lookback.clone()).unwrap();
                        (restored.0.clone(), rebuilt(&fresh), restored)
                    };
                    let read = rebuilt(&inspect(&path, &scratch));
                    let written = rebuilt(&open(&path).unwrap());
                    #[cfg(windows)]
                    assert_eq!(imported, written, "imported copy at {boundary}");
                    (boundary, read, written)
                })
            })
            .collect();
        for worker in workers {
            let (boundary, read, written) = worker.join().unwrap();
            assert_eq!(read, expected[&boundary], "inspected copy at {boundary}");
            assert_eq!(written, expected[&boundary], "reopened copy at {boundary}");
        }
    });
    let reader = inspect(&dir.0, &scratch);
    assert!(!reader.inspection_incomplete());
    assert_eq!(rebuilt(&reader), expected[&169]);
    drop(reader);

    // Import the state at X = 168 on a fresh node. The snapshot carries no
    // level, Plan or record: the clock comes from the replayed lookback.
    // On Windows the copy at 168 is the snapshot taken there.
    #[cfg(not(windows))]
    let files = {
        let copy = open(&copies.0.join("168")).unwrap();
        (snapshot(&copy), inputs(&copy, 1..=168))
    };
    #[cfg(windows)]
    let files = restores.remove(&168).unwrap();
    let (files, lookback) = files;
    let fresh_dir = Temp::new();
    let mut fresh = fresh_dir.current_node();
    let before = archive_sizes(&fresh_dir.0);
    // A suffix without the first height is not enough to rebuild anything.
    assert!(matches!(
        import(&mut fresh, &files, lookback[1..].to_vec()),
        Err(Failure::Pending)
    ));
    assert_eq!(archive_sizes(&fresh_dir.0), before);
    assert_eq!(rebuilt(&fresh), expected[&0]);
    import(&mut fresh, &files, lookback).unwrap();
    assert_eq!(rebuilt(&fresh), expected[&168]);
    // Validation continues from the import boundary.
    let next = inputs(&node, 169..=169).pop().unwrap();
    fresh.stage(next).unwrap();
    fresh.follow([]).unwrap();
    assert_eq!(rebuilt(&fresh), expected[&169]);
}

#[test]
fn withheld_journal_slots_hold_the_head_until_exact_repair() {
    let _work = crate::work::test_work();
    let registry = roster();
    let _clock = GenesisOutcome::hold(genesis_clock(&registry));
    let (dir, scratch) = (Temp::new(), Temp::new());
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let four = advance(&mut node, genesis, 4, 1);
    node.follow([]).unwrap();
    let at_four = rebuilt(&node);
    let five = node.stage(ordinary(&node, four, 1, &[]).unwrap()).unwrap();
    let twelve = advance(&mut node, five, 12, 1);
    node.follow([]).unwrap();
    let at_twelve = rebuilt(&node);
    // A lighter side branch from height 5 that the node keeps.
    let side = ordinary(&node, five, 2, &[]).unwrap();
    let side_id = node.stage(side.clone()).unwrap();
    assert_eq!(parent_id(&node), twelve);

    // Withhold the older journal slot at height 5.
    let path = super::super::spill::input_path(&dir, &node, five);
    let number = node.inputs.record(&five).unwrap().number;
    let exact = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let order = node.selected_order().unwrap().clone();
    let hole = journal_hole(&node, &order, 1).unwrap();
    assert_eq!(
        hole,
        Hole {
            height: 5,
            block: five,
            dependency: Dependency::Journal
        }
    );
    assert_eq!(hole.publishable(), 4);
    drop(node);

    // A writer cannot open past the hole. A reader publishes the last head
    // below it, with that head's rebuilt clock.
    assert!(matches!(open(&dir.0), Err(Failure::Pending)));
    let reader = inspect(&dir.0, &scratch);
    assert!(reader.inspection_incomplete());
    assert_eq!(reader.inspection_journal_slot(), Some(number));
    assert_eq!(rebuilt(&reader), at_four);
    drop(reader);

    // A different copy of the slot is refused and leaves it empty.
    let mut wrong = exact[..exact.len() - 32].to_vec();
    *wrong.last_mut().unwrap() ^= 1;
    crate::node::archive::seal_fixture(number, &mut wrong);
    for _ in 0..2 {
        assert!(matches!(
            crate::node::restore_journal_copy(&dir.0, number, wrong.as_slice()),
            Err(Failure::Pending)
        ));
        assert!(!path.exists());
    }
    crate::node::restore_journal_copy(&dir.0, number, exact.as_slice()).unwrap();
    assert_eq!(fs::read(&path).unwrap(), exact);
    // With unknown local capacity the repaired archive still waits, and
    // writes nothing.
    let before = archive_sizes(&dir.0);
    let unknown = Arc::new(CapacityFixture {
        disk: None,
        memory: None,
    });
    let table = ParameterTable::private_tiny();
    let measured = Coordinator::fixture_with_access(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Measured(Check::Sample, unknown),
    );
    assert!(
        matches!(
            measured,
            Err(Failure::CapacityPending(_) | Failure::Pending)
        ),
        "{:?}",
        measured.err()
    );
    assert_eq!(archive_sizes(&dir.0), before);
    let mut node = dir.current_node();
    assert_eq!(rebuilt(&node), at_twelve);

    // A known gap on the side branch holds a new head on the main branch
    // until the side input is back. Staging on the intact branch goes on.
    let thirteen = node
        .stage(ordinary(&node, twelve, 1, &[]).unwrap())
        .unwrap();
    let fourteen = ordinary(&node, thirteen, 1, &[]).unwrap();
    let side_path = super::super::spill::input_path(&dir, &node, side_id);
    let side_exact = fs::read(&side_path).unwrap();
    fs::remove_file(&side_path).unwrap();
    let side_order = node.prefix(side_id).unwrap();
    assert_eq!(
        journal_hole(&node, &side_order, 1),
        Some(Hole {
            height: 6,
            block: side_id,
            dependency: Dependency::Journal
        })
    );
    let pinned = node.tip();
    let before = archive_sizes(&dir.0);
    for _ in 0..2 {
        assert!(matches!(node.follow([]), Err(Failure::Pending)));
        assert!(Arc::ptr_eq(&pinned, &node.tip()));
        assert_eq!(archive_sizes(&dir.0), before);
    }
    let fourteen = node.stage(fourteen).unwrap();
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert!(Arc::ptr_eq(&pinned, &node.tip()));
    // A wrong side copy is no repair. The exact one is.
    let mut wrong_side = side.clone();
    wrong_side.body.push(1);
    assert!(matches!(node.stage(wrong_side), Err(Failure::Pending)));
    assert!(!side_path.exists());
    assert_eq!(node.stage(side).unwrap(), side_id);
    assert_eq!(fs::read(&side_path).unwrap(), side_exact);
    // A concurrent reader opened now keeps the published head at 12 while
    // the writer publishes 13 and 14.
    let reader = inspect(&dir.0, &scratch);
    assert_eq!(rebuilt(&reader), at_twelve);
    assert_eq!(node.follow([]).unwrap().attach, [thirteen, fourteen]);
    assert_eq!(rebuilt(&reader), at_twelve);
    drop(reader);
    let at_fourteen = rebuilt(&node);
    assert_eq!(at_fourteen.recorded, Some((1, 14)));
    // Retrying changes nothing, and a cold restart agrees.
    assert!(node.follow([]).unwrap().attach.is_empty());
    assert_eq!(rebuilt(&node), at_fourteen);
    drop(node);
    assert_eq!(rebuilt(&dir.current_node()), at_fourteen);
}

/// Set one retention term to a value.
type SetTerm = fn(&mut Retention, u64);

#[test]
fn retention_baseline_takes_the_largest_term() {
    let base = Retention {
        retain: 100,
        maturity: 100,
        finality: 24,
        trial_blocks: 18,
    };
    assert_eq!(
        Retention::from_table(&ParameterTable::private_tiny()).unwrap(),
        base
    );
    assert_eq!(
        Retention::from_table(&ParameterTable::active())
            .unwrap()
            .blocks()
            .unwrap(),
        100
    );
    assert_eq!(base.blocks().unwrap(), 100);
    // Each term decides at limit - 1, limit and limit + 1 independently.
    let low = Retention {
        retain: 1,
        maturity: 1,
        finality: 0,
        trial_blocks: 0,
    };
    let terms: [(u64, SetTerm); 4] = [
        (100, |r: &mut Retention, v: u64| r.retain = v),
        (100, |r: &mut Retention, v: u64| r.maturity = v),
        (25, |r: &mut Retention, v: u64| r.finality = v - 1),
        (42, |r: &mut Retention, v: u64| {
            r.finality = 24;
            r.trial_blocks = v - 24;
        }),
    ];
    for (limit, term) in terms {
        for value in [limit - 1, limit, limit + 1] {
            let mut terms = low;
            term(&mut terms, value);
            assert_eq!(terms.blocks().unwrap(), value, "{terms:?}");
        }
    }
    // Finality + 1 and TrialBlocks + Finality overflow separately.
    for terms in [
        Retention {
            finality: u64::MAX,
            ..low
        },
        Retention {
            finality: 1,
            trial_blocks: u64::MAX,
            ..low
        },
    ] {
        assert!(matches!(
            terms.blocks(),
            Err(Failure::Invalid("retention arithmetic"))
        ));
    }
    assert_eq!(
        Retention {
            finality: u64::MAX - 1,
            ..low
        }
        .blocks()
        .unwrap(),
        u64::MAX
    );
}

#[test]
fn extent_tracks_undo_windows_measurement_and_anchors() {
    let registry = roster();
    let retention = Retention::from_table(&ParameterTable::private_tiny()).unwrap();
    let policy0 = OutcomeClock::default();
    // Undo keeps the last 100 heights: limit - 1, limit and limit + 1.
    for (tip, undo) in [(0, 0), (98, 0), (99, 0), (100, 1), (101, 2)] {
        let extent = Extent::new(tip, retention, &policy0, []).unwrap();
        assert_eq!((extent.undo, extent.outcome), (undo, None), "tip {tip}");
        assert_eq!(extent.earliest(), undo);
        assert_eq!(extent.replay_from(), undo);
    }
    assert!(matches!(
        Extent::new(u64::MAX, retention, &policy0, []),
        Err(Failure::Invalid("retention height"))
    ));
    assert_eq!(
        Extent::new(u64::MAX - 1, retention, &policy0, [])
            .unwrap()
            .undo,
        u64::MAX - 100
    );

    // The next update at X reads records from X - 311. After the updates
    // at 168 and 312 the next is X = 456, which reads from 145.
    let at = |comparable: u64, updates: &[u64], tip: u64| {
        let clock = OutcomeClock::test_state(
            measurement(&registry),
            difficulty(&registry, comparable, updates),
            tip,
        );
        Extent::new(tip, retention, &clock, []).unwrap()
    };
    let outcome = |extent: Extent| extent.outcome.unwrap();
    assert_eq!(outcome(at(1, &[], 167)).records, 1);
    assert_eq!(outcome(at(1, &[168], 168)).records, 1);
    assert_eq!(outcome(at(1, &[168, 312], 312)).records, 145);
    assert_eq!(outcome(at(1, &[168, 312], 312)).measurement, 1);
    // The comparability boundary bounds it from below at 144, 145 and 146.
    for (comparable, records) in [(144, 145), (145, 145), (146, 146)] {
        let extent = outcome(at(comparable, &[168, 312], 312));
        assert_eq!((extent.records, extent.measurement), (records, comparable));
    }
    let active = at(1, &[168, 312], 400);
    assert_eq!(active.undo, 301);
    // The measurement boundary keeps its rules, not every input since.
    assert_eq!(active.earliest(), 145);
    // Levels have no State leaf: an active branch replays from genesis.
    assert_eq!(active.replay_from(), 0);

    // A live start's anchor extends the extent below the undo baseline.
    let clock = OutcomeClock::test_state(
        measurement(&registry),
        Difficulty::new(Plan::initial(&registry), 300),
        310,
    );
    for (anchor, earliest) in [(210, 210), (211, 211), (212, 211)] {
        let extent = Extent::new(310, retention, &clock, [anchor, 305]).unwrap();
        assert_eq!(extent.undo, 211);
        assert_eq!(
            extent.outcome,
            Some(OutcomeExtent {
                records: 300,
                measurement: 300,
                anchor: Some(anchor),
            })
        );
        assert_eq!(extent.earliest(), earliest);
    }
    for anchor in [310, 311] {
        assert!(matches!(
            Extent::new(310, retention, &clock, [anchor]),
            Err(Failure::Invalid("live start anchor"))
        ));
    }
}

/// A Plan comparable from `comparable` after idle updates at `updates`.
fn difficulty(registry: &Registry, comparable: u64, updates: &[u64]) -> Difficulty {
    updates.iter().fold(
        Difficulty::new(Plan::initial(registry), comparable),
        |difficulty, &height| {
            difficulty
                .update(registry, height, &held(height, comparable), &free())
                .unwrap()
        },
    )
}

/// A complete idle record set for the two windows ending at `update - 24`,
/// from the comparability boundary.
fn held(update: u64, comparable: u64) -> Vec<nacre_rules::outcome::CheckedHeight> {
    let end = update - 24;
    (end.saturating_sub(287).max(comparable)..=end)
        .map(|height| nacre_rules::outcome::CheckedHeight {
            height,
            regular_baseline: Vec::new(),
        })
        .collect()
}

/// Terms where no scale fits, so an update keeps scale zero.
fn free() -> nacre_rules::outcome::Price {
    nacre_rules::outcome::Price::new(&nacre_model::Config::nacre(), 0, 65_536, 1, 0).unwrap()
}

#[test]
fn a_short_suffix_never_yields_a_level() {
    let registry = roster();
    let measurement = measurement(&registry);
    let clock = |comparable: u64, updates: &[u64], through: u64| {
        OutcomeClock::test_state(
            measurement.clone(),
            difficulty(&registry, comparable, updates),
            through,
        )
    };
    // At genesis the clock holds every record it needs: none.
    recovery::check_rebuilt(&clock(1, &[], 0), 0).unwrap();
    // A clock that ends at another height than its tip is corrupted.
    for tip in [1, u64::MAX] {
        assert!(matches!(
            recovery::check_rebuilt(&clock(1, &[], 0), tip),
            Err(Failure::Invalid("outcome clock height"))
        ));
    }
    // A clock fed through 5 binds tip 5 only: 4, 5 and 6.
    let mut fed = clock(1, &[], 0);
    for height in 1..=5 {
        fed = fed
            .check_height(height, Some(Vec::new()), || unreachable!())
            .unwrap();
    }
    for (tip, bound) in [(4, false), (5, true), (6, false)] {
        let result = recovery::check_rebuilt(&fed, tip);
        assert_eq!(result.is_ok(), bound, "tip {tip}");
        if !bound {
            assert!(matches!(
                result,
                Err(Failure::Invalid("outcome clock height"))
            ));
        }
    }
    // A clock at 200 without records needs 1..=200 replayed first. Its next
    // update at 312 reads from 1, or from a later comparability boundary.
    // A suffix that starts one height late, or later, waits.
    for (comparable, updates) in [(1, &[168][..]), (199, &[]), (200, &[])] {
        assert!(matches!(
            recovery::check_rebuilt(&clock(comparable, updates, 200), 200),
            Err(Failure::Pending)
        ));
    }
    // From a boundary at 201 or later it holds all it needs.
    for comparable in [201, 202] {
        recovery::check_rebuilt(&clock(comparable, &[], 200), 200).unwrap();
    }
    // Feeding the short suffix forward cannot close the windows at 312:
    // the update waits instead of inferring a level.
    let mut suffix = clock(1, &[168], 200);
    for height in 201..312 {
        suffix = suffix
            .check_height(height, Some(Vec::new()), || unreachable!())
            .unwrap();
    }
    assert!(matches!(
        suffix.check_height(312, Some(Vec::new()), || Ok(free())),
        Err(Failure::Pending)
    ));
    assert!(matches!(
        recovery::check_rebuilt(&suffix, 311),
        Err(Failure::Pending)
    ));
    // The complete history closes and keeps exactly the next windows.
    let mut full = clock(1, &[], 0);
    for height in 1..=312 {
        full = full
            .check_height(height, Some(Vec::new()), || Ok(free()))
            .unwrap();
    }
    assert_eq!(full.recorded(), Some((145, 312)));
    recovery::check_rebuilt(&full, 312).unwrap();
    // Policy 0 has no clock to check.
    recovery::check_rebuilt(&OutcomeClock::default(), 7).unwrap();
}

#[test]
fn first_hole_walks_the_branch_in_height_order() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let tip = advance(&mut node, genesis, 3, 1);
    let order = node.prefix(tip).unwrap();
    let mut visited = Vec::new();
    let none = recovery::first_hole(&order, 0, |height, id| {
        assert_eq!(order.id_at(height), Some(id));
        visited.push(height);
        Ok(None)
    })
    .unwrap();
    assert_eq!((none, visited), (None, vec![1, 2, 3]));
    // Every dependency kind is reported at its own height. A local error
    // is not a hole and propagates.
    for (at, dependency) in [
        (1, Dependency::Rule),
        (2, Dependency::Output),
        (3, Dependency::Baseline),
    ] {
        let hole = recovery::first_hole(&order, 1, |height, _| {
            Ok((height == at).then_some(dependency))
        })
        .unwrap()
        .unwrap();
        assert_eq!((hole.height, hole.dependency), (at, dependency));
        assert_eq!(hole.publishable(), at - 1);
    }
    assert!(matches!(
        recovery::first_hole(&order, 2, |_, _| Err(Failure::StagingCapacity("probe"))),
        Err(Failure::StagingCapacity("probe"))
    ));
    assert_eq!(
        recovery::first_hole(&order, 4, |_, _| Ok(Some(Dependency::Journal))).unwrap(),
        None
    );
    for (result, hole) in [
        (Ok(()), None),
        (Err(Failure::Pending), Some(Dependency::Journal)),
        (Err(Failure::MissingData), Some(Dependency::Journal)),
        (
            Err(Failure::Io(std::io::ErrorKind::NotFound.into())),
            Some(Dependency::Journal),
        ),
    ] {
        assert_eq!(
            recovery::availability(result, Dependency::Journal).unwrap(),
            hole
        );
    }
    assert!(matches!(
        recovery::availability(Err(Failure::StagingCapacity("probe")), Dependency::Journal),
        Err(Failure::StagingCapacity("probe"))
    ));
}

fn model_path(dir: &Temp, model: Hash) -> PathBuf {
    let name: String = model.iter().map(|byte| format!("{byte:02x}")).collect();
    dir.0.join("model/manifests").join(name)
}

/// Damage one retained file.
type Damage<'a> = Box<dyn Fn() + 'a>;

#[test]
fn withheld_rule_catalog_waits_and_outputs_rebuild() {
    let _work = crate::work::test_work();
    let registry = roster();
    let _clock = GenesisOutcome::hold(genesis_clock(&registry));
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    advance(&mut node, genesis, 3, 1);
    node.follow([]).unwrap();
    let expected = rebuilt(&node);
    let model = node.tip().release.point.model;
    drop(node);
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    // Peers that withhold every object or answer with a different copy.
    let withheld = |_: ObjectKey, _: usize| Ok(None);
    let different = |key: ObjectKey, max: usize| {
        let mut raw = Source.fetch(key, max)?;
        if let Some(raw) = &mut raw {
            raw[0] ^= 1;
        }
        Ok(raw)
    };
    let objects = dir.0.join("exam/objects.v1");
    let marker = dir.0.join("exam/length.v1");
    let (exact, length) = (fs::read(&objects).unwrap(), fs::read(&marker).unwrap());
    // The genesis rules pin the base catalog. Withheld or short committed
    // objects and a lost length marker all wait. No peer copy replaces an
    // established original, so even the exact source waits. (A damaged
    // object is refused by digest when it is read, then fetched again.)
    let damage: [(&str, Damage); 3] = [
        (
            "removed objects",
            Box::new(|| fs::remove_file(&objects).unwrap()),
        ),
        (
            "short objects",
            Box::new(|| fs::write(&objects, &exact[..exact.len() / 2]).unwrap()),
        ),
        (
            "removed marker",
            Box::new(|| crate::node::archive::remove_journal_fixture(&marker)),
        ),
    ];
    for (case, damage) in damage {
        damage();
        let before = archive_sizes(&dir.0);
        for _ in 0..2 {
            let results = [
                Coordinator::fixture(&dir.0, &bundle.genesis, &table, withheld, vec![]).err(),
                Coordinator::fixture(&dir.0, &bundle.genesis, &table, different, vec![]).err(),
                open(&dir.0).err(),
            ];
            for result in results {
                assert!(
                    matches!(result, Some(Failure::Pending)),
                    "{case}: {result:?}"
                );
            }
            assert_eq!(archive_sizes(&dir.0), before, "{case}");
        }
        fs::write(&objects, &exact).unwrap();
        fs::write(&marker, &length).unwrap();
        let node = open(&dir.0).unwrap();
        assert_eq!(rebuilt(&node), expected, "{case}");
        drop(node);
        assert_eq!(fs::read(&objects).unwrap(), exact);
    }

    // A model output is reproducible: replay rebuilds the exact manifest.
    let path = model_path(&dir, model);
    let manifest = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let node = open(&dir.0).unwrap();
    assert_eq!(rebuilt(&node), expected);
    assert_eq!(fs::read(&path).unwrap(), manifest);
}

/// Replace committed record `number` with `content`, sealed for its slot and
/// bound in the commit inventory, so the damage reaches record replay.
fn reseal(dir: &Temp, number: u64, mut content: Vec<u8>) {
    let path = dir.0.join("chain").join(format!("{number:020}.nbe"));
    crate::node::archive::seal_fixture(number, &mut content);
    fs::write(path, content).unwrap();
    crate::node::archive::replace_fixture_inventory_row(&dir.0, number);
}

#[test]
fn corrupted_head_metadata_waits_for_the_exact_record() {
    let _work = crate::work::test_work();
    let registry = roster();
    let _clock = GenesisOutcome::hold(genesis_clock(&registry));
    let (dir, scratch) = (Temp::new(), Temp::new());
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let two = advance(&mut node, genesis, 2, 1);
    node.follow([]).unwrap();
    let at_two = rebuilt(&node);
    advance(&mut node, two, 4, 1);
    node.follow([]).unwrap();
    let at_four = rebuilt(&node);
    let number = node.archive.last_record().unwrap();
    drop(node);
    let path = dir.0.join("chain").join(format!("{number:020}.nbe"));
    let exact = fs::read(&path).unwrap();
    let content = exact[..exact.len() - 32].to_vec();
    assert_eq!(content[0], 3, "head record");
    // Rebind the head's pin height and pin block in turn. Each copy has a
    // valid seal and inventory row, so only replay can refuse it.
    for offset in [33, 41] {
        let mut wrong = content.clone();
        wrong[offset] ^= 1;
        reseal(&dir, number, wrong);
        assert!(
            matches!(open(&dir.0), Err(Failure::Pending)),
            "offset {offset}"
        );
        let reader = inspect(&dir.0, &scratch);
        assert!(reader.inspection_incomplete());
        assert_eq!(rebuilt(&reader), at_two, "offset {offset}");
        drop(reader);
        fs::write(&path, &exact).unwrap();
        crate::node::archive::replace_fixture_inventory_row(&dir.0, number);
        assert_eq!(rebuilt(&open(&dir.0).unwrap()), at_four);
    }
}

#[test]
fn a_false_prior_verdict_is_rechecked_and_refused() {
    let _work = crate::work::test_work();
    let (dir, scratch) = (Temp::new(), Temp::new());
    let table = ParameterTable::private_tiny();
    let (mut node, input, _) = tiny_genesis::backed_candidate_from(dir.current_node(), &table);
    let id = node.stage(input).unwrap();
    node.follow([]).unwrap();
    let proof = node.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .proof(id, 0)
        .unwrap();
    // The valid row survives its complaint, and the verdict is journaled.
    assert!(!node.dispute([7; 32], &proof).unwrap());
    let head = node.tip().release;
    let number = node.archive.last_record().unwrap();
    drop(node);
    let path = dir.0.join("chain").join(format!("{number:020}.nbe"));
    let exact = fs::read(&path).unwrap();
    let mut content = exact[..exact.len() - 32].to_vec();
    assert_eq!(content[..2], [2, 0], "verdict record");
    // Claim the complaint was upheld. Recovery recomputes the verdict and
    // refuses the record instead of excluding the honest block.
    content[1] = 1;
    reseal(&dir, number, content);
    for _ in 0..2 {
        assert!(matches!(open(&dir.0), Err(Failure::Pending)));
    }
    let reader = inspect(&dir.0, &scratch);
    assert!(reader.inspection_incomplete());
    assert!(reader.inspection_journal_slot().is_some());
    // The reader keeps the head the forged record would have removed.
    assert!(!reader.excluded(id));
    assert_eq!(reader.tip().release, head);
    drop(reader);
    fs::write(&path, &exact).unwrap();
    crate::node::archive::replace_fixture_inventory_row(&dir.0, number);
    let node = open(&dir.0).unwrap();
    assert_eq!(node.tip().release, head);
    assert!(!node.excluded(id));
    assert!(!node.verdict(id, 0).unwrap().upheld);
}

#[test]
fn a_retained_pass_never_hides_a_policy1_mismatch() {
    use crate::node::policy1::journal::{
        self, Choice, FullCheck, HeldInputs, Outcome, SampleShape, Saved, Target,
    };
    use crate::{BlockVersion, ComparisonShape, HeaderEnvelope};
    use nacre_rules::outcome::SampleRate;

    let dir = Temp::new();
    crate::node::archive::private_dir(&dir.0).unwrap();
    let table = ParameterTable::private_tiny();
    let rules = Rules::new(&table).unwrap();
    let order = BlockHistory::new(&tiny_genesis::genesis(&table).genesis, &rules.order).unwrap();
    let archive = crate::node::archive::Archive::open(&dir.0, &order, Check::Sample).unwrap();
    let all = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| Family {
                enabled: true,
                ..family
            })
            .collect(),
    )
    .unwrap();
    let schedule = Plan::new(&all, 1, vec![0; 32])
        .unwrap()
        .schedule(&all)
        .unwrap();
    let items = ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 3).unwrap();
    let shape = SampleShape::new(items, Some(&schedule), SampleRate::POLICY_1, 2).unwrap();
    let target = |nonce| {
        let mut fields = crate::node::archive::tests::header();
        fields.height = 474;
        fields.bond = 1;
        fields.item_count = 3 * 2_104;
        fields.nonce = nonce;
        let header = HeaderEnvelope::new(BlockVersion::Active, fields);
        let held = HeldInputs {
            package_bytes: header.fields().package_bytes,
            endpoints: 4,
        };
        (Target::active(&header).unwrap(), held)
    };
    let room = FullCheck {
        required: 1,
        available: Some(1),
    };
    let memory = || capacity::MemoryAllowance::new(Some(u128::MAX));
    let (mined, held) = target(0);
    let (other, _) = target(1);
    let path = dir.0.join("chain").join(format!(
        "{}.sample",
        mined
            .id()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    let run = |differs: u64| {
        let mut scored = 0;
        let outcome = journal::check(
            &archive,
            &mined,
            &shape,
            Check::Sample,
            held,
            room,
            memory(),
            |_| panic!("a retained record is never redrawn"),
            |index| {
                assert_eq!(index, scored, "rows in order");
                scored += 1;
                Ok(index == differs)
            },
        )
        .unwrap();
        (outcome, scored)
    };
    // A sealed full pass for this mined ID is reloaded as a prior verdict,
    // yet every row is checked again and the last row's fault is found.
    let pass = shape.encode_all(&mined).unwrap();
    archive.publish_private_record(mined.id(), &pass).unwrap();
    assert_eq!(
        journal::saved(&archive, &mined, &shape, memory(), &mut None).unwrap(),
        Saved::Valid(Choice::All)
    );
    let last = 3 * 2_104 - 1;
    assert_eq!(run(last), (Outcome::Mismatch(last), last + 1));
    // A pass sealed for another mined ID, or with damaged bytes, is no
    // verdict for this block. Every row is checked, then the record for
    // this ID is retained exactly.
    let foreign = shape.encode_all(&other).unwrap();
    let mut damaged = pass.clone();
    damaged[40] ^= 1;
    for (wrong, reason) in [
        (foreign, "sample record block"),
        (damaged, "sample record seal"),
    ] {
        fs::write(&path, &wrong).unwrap();
        assert_eq!(
            journal::saved(&archive, &mined, &shape, memory(), &mut None).unwrap(),
            Saved::Unusable(reason)
        );
        assert_eq!(run(u64::MAX), (Outcome::Passed, last + 1));
        assert_eq!(fs::read(&path).unwrap(), pass);
        assert_eq!(run(7), (Outcome::Mismatch(7), 8));
    }
}
