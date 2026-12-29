use super::*;
use crate::node;
use std::fs;

pub(super) fn input_path<S, D>(dir: &Temp, node: &Coordinator<S, D>, id: Hash) -> PathBuf {
    let number = node.inputs.record(&id).unwrap().number;
    dir.0.join("chain").join(format!("{number:020}.nbe"))
}

fn inspect(dir: &Temp, scratch: &Temp) -> Node {
    try_inspect(dir, scratch).unwrap()
}

fn try_inspect(dir: &Temp, scratch: &Temp) -> Result<Node> {
    let table = ParameterTable::private_tiny();
    Coordinator::fixture_with_access(
        &dir.0,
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

fn id(input: &BlockInput) -> Hash {
    BlockHeader::decode_exact(&input.header).unwrap().id()
}

fn same_input(node: &Node, expected: &BlockInput) {
    let actual = node.retained_input(id(expected)).unwrap();
    assert_eq!(actual.header, expected.header);
    assert_eq!(actual.body, expected.body);
    assert_eq!(actual.payloads, expected.payloads);
}

#[test]
fn cold_replay_rejects_relabelled_sibling() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let sibling = ordinary(&node, genesis, 1, &[]).unwrap();
    let id = node.retain_sibling(sibling.clone()).unwrap();
    let path = input_path(&dir, &node, id);
    let original = fs::read(&path).unwrap();
    let mut bytes = original.clone();
    let number = node.inputs.record(&id).unwrap().number;
    assert_eq!(bytes[0], 5);
    bytes[0] = 1;
    fs::write(path, bytes).unwrap();
    assert!(matches!(node.inputs.load(&id), Err(Failure::Pending)));
    drop(node);

    let reader = inspect(&dir, &scratch);
    assert!(reader.inspection_incomplete());
    assert_eq!(parent_id(&reader), genesis);
    assert!(reader.inputs.load(&id).is_err());
    drop(reader);
    let table = ParameterTable::private_tiny();
    assert!(matches!(
        Coordinator::fixture(
            &dir.0,
            &tiny_genesis::genesis(&table).genesis,
            &table,
            Source,
            vec![]
        ),
        Err(Failure::Pending)
    ));
    node::restore_journal_copy(&dir.0, number, original.as_slice()).unwrap();
    let reopened = dir.current_node();
    assert_eq!(parent_id(&reopened), genesis);
    assert_eq!(reopened.inputs.load(&id).unwrap().header, sibling.header);
    assert!(!reopened.nodes.contains_key(&id));
}

#[test]
fn cold_replay_rejects_a_retained_sibling_on_the_wrong_fork() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let sibling = ordinary(&node, genesis, 1, &[]).unwrap();
    let sibling_id = node.retain_sibling(sibling.clone()).unwrap();
    let path = input_path(&dir, &node, sibling_id);
    let number = node.inputs.record(&sibling_id).unwrap().number;
    let original = fs::read(&path).unwrap();
    let mut damaged = original[..original.len() - 32].to_vec();
    let mut header = BlockHeader::decode_exact(&sibling.header).unwrap();
    header.fork ^= 1;
    let changed_id = header.id();
    let start = 1 + nacre_codec::VarU64(sibling.header.len() as u64)
        .encode_to_vec()
        .len();
    damaged[start..start + sibling.header.len()].copy_from_slice(&header.encode_to_vec());
    super::super::archive::seal_fixture(number, &mut damaged);
    drop(node);

    fs::write(&path, &damaged).unwrap();
    let reader = inspect(&dir, &scratch);
    assert_eq!(reader.inspection_journal_slot(), Some(number));
    assert_eq!(parent_id(&reader), genesis);
    assert!(matches!(
        reader.inputs.load(&sibling_id),
        Err(Failure::Pending)
    ));
    drop(reader);
    node::restore_journal_copy(&dir.0, number, original.as_slice()).unwrap();
    assert_eq!(
        dir.current_node().inputs.load(&sibling_id).unwrap().header,
        sibling.header
    );

    // Exercise replay validation too, using a fixture with matching metadata.
    fs::write(&path, damaged).unwrap();
    super::super::archive::replace_fixture_inventory_row(&dir.0, number);
    let reader = inspect(&dir, &scratch);
    assert!(
        matches!(reader.inspection_failure(), Some(Failure::MissingData)),
        "{:?}",
        reader.inspection_failure()
    );
    assert_eq!(parent_id(&reader), genesis);
    assert!(reader.inputs.load(&changed_id).is_err());
    assert!(!reader.nodes.contains_key(&changed_id));
    drop(reader);

    fs::write(path, original).unwrap();
    super::super::archive::replace_fixture_inventory_row(&dir.0, number);
    let node = dir.current_node();
    assert_eq!(
        node.inputs.load(&sibling_id).unwrap().header,
        sibling.header
    );
    assert_eq!(parent_id(&node), genesis);
    assert!(!node.nodes.contains_key(&sibling_id));
}

#[test]
fn missing_parent_blocks_staging_and_publication() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let first = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
    let first_id = node.stage(first.clone()).unwrap();
    node.follow([]).unwrap();
    let old = node.tip();
    let child = ordinary(&node, first_id, 2, &[]).unwrap();
    let path = input_path(&dir, &node, first_id);
    let exact = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        node.retained_input(first_id),
        Err(Failure::Pending)
    ));
    assert!(matches!(node.stage(child.clone()), Err(Failure::Pending)));
    fs::write(&path, &exact).unwrap();
    let child_id = node.stage(child).unwrap();

    fs::remove_file(&path).unwrap();
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert!(Arc::ptr_eq(&node.tip(), &old));
    fs::write(path, exact).unwrap();
    assert_eq!(node.follow([]).unwrap().attach, [child_id]);
    drop(node);
    assert_eq!(parent_id(&dir.current_node()), child_id);
}

#[test]
fn known_gap_on_another_branch_blocks_a_new_head() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let first = node
        .stage(ordinary(&node, genesis, 1, &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    let pin = node.tip();
    let other = ordinary(&node, genesis, 2, &[]).unwrap();
    let other_id = node.stage(other.clone()).unwrap();
    let child = node.stage(ordinary(&node, first, 3, &[]).unwrap()).unwrap();
    let path = input_path(&dir, &node, other_id);
    let exact = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        node.retained_input(other_id),
        Err(Failure::Pending)
    ));
    let before = archive_sizes(&dir.0);

    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert!(Arc::ptr_eq(&pin, &node.tip()));
    assert_eq!(archive_sizes(&dir.0), before);

    assert_eq!(node.stage(other).unwrap(), other_id);
    assert_eq!(fs::read(path).unwrap(), exact);
    assert_eq!(node.follow([]).unwrap().attach, [child]);
    drop(node);
    assert_eq!(parent_id(&dir.current_node()), child);
}

#[test]
fn redelivery_repairs_original_input_and_sibling_slots() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let first = ordinary(&node, genesis, 1, &[]).unwrap();
    let id = node.stage(first.clone()).unwrap();
    node.follow([]).unwrap();
    let path = input_path(&dir, &node, id);
    let exact = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    let mut wrong = first.clone();
    wrong.body.push(1);
    assert!(matches!(node.stage(wrong), Err(Failure::Pending)));
    assert!(!path.exists());
    assert_eq!(node.stage(first.clone()).unwrap(), id);
    assert_eq!(fs::read(path).unwrap(), exact);

    let sibling = ordinary(&node, genesis, 2, &[]).unwrap();
    let sibling_id = node.retain_sibling(sibling.clone()).unwrap();
    let path = input_path(&dir, &node, sibling_id);
    let exact = fs::read(&path).unwrap();
    fs::write(&path, b"incomplete sibling").unwrap();
    assert_eq!(node.retain_sibling(sibling.clone()).unwrap(), sibling_id);
    assert_eq!(fs::read(path).unwrap(), exact);
    // A concurrent fork can inherit the Unix lease descriptor.
    #[cfg(not(windows))]
    let inherited_descriptor = node.archive.duplicate_owner();
    drop(node);

    let slot = node::journal_recovery_slot(&dir.0).unwrap();
    assert_eq!(slot, None);
    let path = dir.0.join("chain/00000000000000000001.nbe");
    let backup = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(1));
    assert!(matches!(
        node::restore_journal_copy(&dir.0, 1, exact.as_slice()),
        Err(Failure::Pending)
    ));
    assert!(!path.exists());
    node::restore_journal_copy(&dir.0, 1, backup.as_slice()).unwrap();

    let cold = dir.current_node();
    assert_eq!(parent_id(&cold), id);
    same_input(&cold, &first);
    assert_eq!(cold.inputs.load(&sibling_id).unwrap().body, sibling.body);
    assert!(!cold.nodes.contains_key(&sibling_id));
    #[cfg(not(windows))]
    drop(inherited_descriptor);
}

#[test]
fn writer_capacity_probe_and_replay_hold_the_same_prefix() {
    struct CompetingWriter {
        dir: PathBuf,
        memory: u128,
        advanced: std::sync::atomic::AtomicBool,
    }

    impl capacity::Source for CompetingWriter {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            let table = ParameterTable::private_tiny();
            if let Ok(mut writer) = Coordinator::fixture(
                &self.dir,
                &tiny_genesis::genesis(&table).genesis,
                &table,
                Source,
                vec![],
            ) {
                let mut parent = parent_id(&writer);
                for _ in 0..4 {
                    let block = ordinary(&writer, parent, 9, &[]).unwrap();
                    parent = writer.stage(block).unwrap();
                }
                writer.follow([]).unwrap();
                self.advanced
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
            Some(self.memory)
        }
    }

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let first = node
        .stage(ordinary(&node, genesis, 1, &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    drop(node);
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let ample = CapacityFixture {
        disk: Some(u128::MAX),
        memory: Some(u128::MAX),
    };
    let memory = capacity::preflight_local(&dir.0, &genesis, &table, &ample)
        .unwrap()
        .additional_memory;
    let source = Arc::new(CompetingWriter {
        dir: dir.0.clone(),
        memory,
        advanced: std::sync::atomic::AtomicBool::new(false),
    });
    let recovered = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Measured(Check::Sample, source.clone()),
    )
    .unwrap();
    assert_eq!(parent_id(&recovered), first);
    assert!(!source.advanced.load(std::sync::atomic::Ordering::Relaxed));
}

#[test]
fn ordinary_stage_and_sibling_retention_wait_for_available_disk() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let input = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    assert!(matches!(
        node.stage(input.clone()),
        Err(Failure::CapacityPending(_))
    ));
    assert!(matches!(
        node.retain_sibling(input.clone()),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert_eq!(node.retain_sibling(input.clone()).unwrap(), id(&input));
    assert_eq!(node.stage(input.clone()).unwrap(), id(&input));
}

#[test]
fn sibling_retention_admits_reader_and_writer_buffers_together() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let input = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(0),
        disk: Some(u128::MAX),
    });
    let Err(Failure::CapacityPending(report)) = node.retain_sibling(input.clone()) else {
        panic!("sibling retention requires memory even for a rowless input");
    };
    assert_eq!(archive_sizes(&dir.0), before);
    let allowed = report.additional_memory;
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(allowed - 1),
        disk: Some(u128::MAX),
    });
    assert!(matches!(
        node.retain_sibling(input.clone()),
        Err(Failure::CapacityPending(_))
    ));
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(allowed),
        disk: Some(u128::MAX),
    });
    let id = id(&input);
    let (result, observed) = input_allocations::measure_heap(|| node.retain_sibling(input));
    assert_eq!(result.unwrap(), id);
    assert!(observed.peak <= allowed);
}

pub(super) fn sibling_intake() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, mut sibling, _) =
        tiny_genesis::backed_candidate_from(tiny_genesis::node(&dir, &table), &table);
    let mut header = BlockHeader::decode_exact(&sibling.header).unwrap();
    let key = node.prefix(header.parent).unwrap().next_work_key().unwrap();
    let bytes = sibling.header.len()
        + sibling.body.len()
        + sibling.payloads.values().map(Vec::len).sum::<usize>();
    let mut ids = Vec::new();
    let ((), usage) = input_allocations::measure_heap(|| {
        for _ in 0..16 {
            loop {
                header.nonce += 1;
                match header.verify_work(&key) {
                    Ok(()) => break,
                    Err(Error::InvalidValue("block puzzle")) => (),
                    Err(error) => panic!("test sibling work unavailable: {error}"),
                }
            }
            sibling.header = header.encode_to_vec();
            ids.push(node.retain_sibling(sibling.clone()).unwrap());
        }
    });
    assert!(
        usage.input_peak <= 3 * bytes as u128,
        "{}",
        usage.input_peak
    );
    let load_one_at_a_time = || {
        for id in &ids {
            let input = node.inputs.load(id).unwrap();
            assert_eq!(input.body, sibling.body);
            assert_eq!(input.payloads, sibling.payloads);
        }
    };
    let ((), sequential) = input_allocations::measure_heap(load_one_at_a_time);
    let (_, injected) = input_allocations::measure_heap(|| {
        ids.iter()
            .map(|id| node.inputs.load(id).unwrap())
            .collect::<Vec<_>>()
    });
    let ceiling = 3 * bytes as u128;
    assert!(sequential.input_peak <= ceiling);
    assert!(injected.input_peak >= 16 * bytes as u128);
    assert!(injected.input_peak > ceiling);
    println!(
        "16 siblings of {bytes} bytes, retention peak {}, sequential read peak {}, injected overlap {}",
        usage.input_peak, sequential.input_peak, injected.input_peak,
    );
}

pub(super) fn filing_retry() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let (mut node, sibling, payout) =
        tiny_genesis::backed_candidate_from(tiny_genesis::node(&dir, &table), &table);
    let header = BlockHeader::decode_exact(&sibling.header).unwrap();
    let parent = header.parent;
    node.follow([]).unwrap();
    let pin = node.tip();
    let (_, proof) = tiny_genesis::item_evidence(&node, parent, &sibling);
    let target = node.retain_sibling(sibling).unwrap();
    let action = [&[55][..], &proof].concat();
    assert_eq!(payout, SENDER);
    let tx = signed_at(net(), header.height, 1, &action);
    let replacement = payment(&node, parent, payout, std::slice::from_ref(&tx)).unwrap();
    let loaded = node.inputs.load_bytes(&target).unwrap();
    let before = archive_sizes(&dir.0);
    let order = node.prefix(parent).unwrap();
    let replay = |allowance| {
        node.env.replay(
            &node.service_branch(&order),
            &node.nodes[&parent].state,
            &replacement,
            &mut node.source.clone(),
            &node.inputs,
            None,
            capacity::MemoryAllowance::new(allowance),
        )
    };
    for available in [None, Some(loaded - 1), Some(loaded), Some(loaded + 1)] {
        let Err(Failure::CapacityPending(report)) = replay(available) else {
            panic!("nested filing needs the sibling copy and its decode workspace");
        };
        assert_eq!(report.available_memory, available);
        assert_eq!(archive_sizes(&dir.0), before);
        assert!(Arc::ptr_eq(&pin, &node.tip()));
        assert!(node.verdict(target, 0).is_none());
    }
    let checked = replay(Some(u128::MAX)).unwrap();
    assert_eq!(
        checked.state.receipts[0].outcome,
        nacre_ledger::Outcome::Success
    );
    let model = node.env.store.read_manifest(header.model).unwrap();
    let (digest, _) = model
        .fields()
        .iter()
        .find(|(digest, elements)| {
            **elements * 4 == 262_144 && node.env.store.chunk_path(**digest).is_file()
        })
        .unwrap();
    let field = node.env.store.chunk_path(*digest);
    let expected_field = fs::read(&field).unwrap();
    archive::remove_journal_fixture(&field);
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(262_143);
    let Err(Failure::CapacityPending(report)) = node.stage(replacement.clone()) else {
        panic!("one byte short must wait for field restoration");
    };
    assert_eq!(
        report.categories[&capacity::Category::CanonicalModel].additional_disk,
        262_144,
    );
    assert!(report.filesystems.iter().any(|fs| fs.shortfall == Some(1)));
    assert!(!field.exists());
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(Arc::ptr_eq(&pin, &node.tip()));
    assert!(node.verdict(target, 0).is_none());
    node.env.capacity_source = fixed_capacity(262_145);
    let _ = payment(&node, parent, payout, &[tx]).unwrap();
    assert_eq!(fs::read(&field).unwrap(), expected_field);
    archive::remove_journal_fixture(&field);
    node.env.capacity_source = fixed_capacity(262_144);
    let winner = node.stage(replacement).unwrap();
    assert_eq!(fs::read(field).unwrap(), expected_field);
    let new_pin = node.tip();
    assert!(Arc::ptr_eq(&pin, &new_pin));
    node.follow([]).unwrap();
    let tip = node.tip();
    assert_eq!(tip.release.block_id, winner);
    assert_eq!(tip.receipts, checked.state.receipts);
    assert_eq!(tip.release, checked.state.release);
    assert_eq!(pin.release.block_id, parent);
    let before = archive_sizes(&dir.0);
    for memory in [None, Some(0), Some(1)] {
        node.env.capacity_source = Arc::new(CapacityFixture {
            memory,
            disk: Some(u128::MAX),
        });
        assert!(matches!(
            node.dispute([7; 32], &proof),
            Err(Failure::CapacityPending(_))
        ));
        assert_eq!(archive_sizes(&dir.0), before);
        assert!(Arc::ptr_eq(&tip, &node.tip()));
    }
    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert!(!node.dispute([7; 32], &proof).unwrap());
    let alternate = ordinary(&node, parent, 91, &[]).unwrap();
    let alternate = node.stage(alternate).unwrap();
    let next = ordinary(&node, alternate, 91, &[]).unwrap();
    let next = node.stage(next).unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    assert!(matches!(node.follow([]), Err(Failure::CapacityPending(_))));
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(Arc::ptr_eq(&tip, &node.tip()));
    node.env.capacity_source = fixed_capacity(u128::MAX);
    let switch = node.follow([]).unwrap();
    assert_eq!(switch.detach, [winner]);
    assert_eq!(switch.attach, [alternate, next]);
    assert!(node.tip().receipts.is_empty());
    assert_eq!(tip.receipts, checked.state.receipts);
    assert!(!node.verdict(target, 0).unwrap().upheld);
    println!(
        "filing waited with {loaded} bytes for the retained read and 262143 bytes for the field, then restored exactly 262144 bytes. The alternate winner detached the filing while its pinned receipt and verdict remained readable."
    );
}

#[test]
fn head_publication_waits_for_space_and_unchanged_head_needs_no_write() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let input = ordinary(&node, genesis, 1, &[]).unwrap();
    let id = node.stage(input).unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    assert!(matches!(node.follow([]), Err(Failure::CapacityPending(_))));
    assert_eq!(parent_id(&node), genesis);
    assert_eq!(archive_sizes(&dir.0), before);

    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert_eq!(node.follow([]).unwrap().attach, [id]);
    let published = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    assert!(node.follow([]).unwrap().attach.is_empty());
    assert_eq!(archive_sizes(&dir.0), published);
}

#[test]
fn forward_publication_reserves_more_than_the_attached_ids() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let before = node.tip();
    let tip = advance(&mut node, before.release.block_id, 100, 1);
    let unchanged = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(100 * size_of::<Hash>() as u128),
        disk: Some(u128::MAX),
    });
    let Err(Failure::CapacityPending(report)) = node.follow([]) else {
        panic!("the attachment vector alone cannot cover publication");
    };
    assert!(Arc::ptr_eq(&node.tip(), &before));
    assert_eq!(archive_sizes(&dir.0), unchanged);
    let peak = report.additional_memory;
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(peak - 1),
        disk: Some(u128::MAX),
    });
    assert!(matches!(node.follow([]), Err(Failure::CapacityPending(_))));
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(peak),
        disk: Some(u128::MAX),
    });
    let (change, usage) = input_allocations::measure_heap(|| node.follow([]));
    assert_eq!(change.unwrap().attach.len(), 100);
    assert_eq!(parent_id(&node), tip);
    assert!(
        usage.peak <= peak,
        "{} bytes above entry, {} allowed",
        usage.peak,
        peak
    );
    let published = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    assert!(node.follow([]).unwrap().attach.is_empty());
    assert_eq!(archive_sizes(&dir.0), published);
}

#[test]
fn a_conflict_stops_advancement_while_the_stop_record_waits() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let selected = advance(&mut node, genesis, 25, 1);
    node.follow([]).unwrap();
    assert!(node.checkpoint().0 > 0);
    let alternative = advance(&mut node, genesis, 26, 2);
    let later = ordinary(&node, alternative, 2, &[]).unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    assert!(matches!(node.follow([]), Err(Failure::CapacityPending(_))));
    let conflict = node.conflict().expect("checked finality conflict");
    assert_eq!(parent_id(&node), selected);
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(
        matches!(node.stage(later.clone()), Err(Failure::Conflict(found)) if found == conflict)
    );
    assert!(
        matches!(node.retain_sibling(later), Err(Failure::Conflict(found)) if found == conflict)
    );

    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert!(matches!(node.follow([]), Err(Failure::Conflict(found)) if found == conflict));
    drop(node);
    let cold = dir.current_node();
    assert_eq!(cold.conflict(), Some(conflict));
    assert_eq!(parent_id(&cold), selected);
}

#[test]
fn short_replacement_reserves_the_large_detached_side() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = fund_amount(dir.current_node(), 500_000_000_000);
    let common = parent_id(&node);
    let first_height = node.tip().release.point.height + 1;
    let mut transfer = vec![0];
    [11u8; 32].encode(&mut transfer);
    [0u8; 32].encode(&mut transfer);
    1u128.encode(&mut transfer);
    let actions = [&transfer[..]; 32];
    let mut prior = common;
    let mut detached = Vec::new();
    let mut first_transaction = Vec::new();
    for nonce in 0..12 {
        let tx = signed_actions_at(net(), first_height + 20, nonce, &actions);
        let input = ordinary(&node, prior, 1, std::slice::from_ref(&tx)).unwrap();
        assert!(input.body.len() > 2048);
        if nonce == 0 {
            first_transaction = tx;
        }
        prior = node.stage(input).unwrap();
        detached.push(prior);
    }
    node.follow([]).unwrap();
    let pinned = node.tip();
    let input = ordinary(&node, common, 2, &[]).unwrap();
    let expected = BlockHeader::decode_exact(&input.header).unwrap();
    let winner = node.stage(input).unwrap();
    let old = node.selected_order().unwrap();
    let next = node.history_containing(winner, expected.height).unwrap();
    let mut plan = capacity::Plan::default();
    node.plan_pin_refresh(&mut plan).unwrap();
    node.plan_history_verification(&mut plan, next, expected.height);
    node.plan_retained_replay(
        &mut plan,
        [(next, expected.height), (old, pinned.release.point.height)],
        first_height - 1,
        true,
        None,
        capacity::MemoryAllowance::new(Some(u128::MAX)),
    )
    .unwrap();
    let peak = plan.additional_memory();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(peak - 1),
        disk: Some(u128::MAX),
    });
    assert!(matches!(
        node.switch(winner, None),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(Arc::ptr_eq(&node.tip(), &pinned));

    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(peak),
        disk: Some(u128::MAX),
    });
    let (change, usage) = input_allocations::measure_heap(|| node.switch(winner, None));
    let change = change.unwrap();
    detached.reverse();
    assert_eq!(change.detach, detached);
    assert_eq!(change.attach, [winner]);
    assert!(node.orphans().contains(&first_transaction));
    assert_eq!(node.tip().ledger.state().hash(), expected.state);
    assert!(usage.peak <= peak);
}

#[test]
fn rowless_staging_budgets_branch_growth_and_live_snapshots() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    // Keep the two ordinary light work caches present while observing Rust
    // allocations. Fixture headers use the synthetic work verifier.
    nacre_rules::work_hash(&[0x4a; 32], b"first work cache").unwrap();
    nacre_rules::work_hash(&[0x4b; 32], b"second work cache").unwrap();
    let (parent, resident) =
        input_allocations::measure_heap(|| advance(&mut node, genesis, 100, 1));
    assert!(resident.live > 0);
    let pinned = node.tip();

    // The next candidate needs a new cursor while the current leaf and its
    // immutable ledger snapshots remain available.
    let branch = node.nodes[&parent].header().unwrap().parent;
    let input = ordinary(&node, branch, 2, &[]).unwrap();
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!((header.tx_count, header.item_count), (0, 0));
    let order = node.prefix(branch).unwrap();
    let (plan, _) = node
        .plan_stage_capacity(
            &node.nodes[&branch].state,
            &order,
            &header,
            &input,
            true,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    let report = plan.report(node.env.capacity_source.as_ref()).unwrap();
    assert!(report.categories[&capacity::Category::WorkHistory].additional_memory > 0);
    assert!(report.categories[&capacity::Category::HistoricalViews].additional_memory > 0);
    assert!(report.categories[&capacity::Category::Ledger].additional_memory > 0);

    let copy = input.clone();
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(report.additional_memory - 1),
        disk: Some(u128::MAX),
    });
    let Err(Failure::CapacityPending(short)) = node.stage(copy) else {
        panic!("fork cursor and replay workspace must fit together");
    };
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(short.additional_memory),
        disk: Some(u128::MAX),
    });
    let (staged, usage) = input_allocations::measure_heap(|| node.stage(input));
    assert_eq!(staged.unwrap(), header.id());
    assert!(
        usage.peak <= short.additional_memory,
        "{} bytes above entry, {} allowed",
        usage.peak,
        short.additional_memory
    );
    assert!(Arc::ptr_eq(&pinned, &node.tip()));
}

#[test]
fn preflight_accounts_for_the_workspace_of_a_retained_tree() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let tip = advance(&mut node, genesis, 90, 1);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), tip);
    let (result, observed) = input_allocations::measure_heap(|| node.preflight());
    let report = result.unwrap();
    assert!(
        report.additional_memory >= observed.peak,
        "planner peaked at {} bytes with {} reserved",
        observed.peak,
        report.additional_memory
    );
    struct EarlyProbe(std::sync::atomic::AtomicBool);
    impl capacity::Source for EarlyProbe {
        fn disk(&self, _: &Path) -> Option<u128> {
            None
        }

        fn memory(&self) -> Option<u128> {
            if !self.0.swap(true, std::sync::atomic::Ordering::Relaxed) {
                assert!(input_allocations::observed_peak() < 4096);
            }
            Some(32 << 10)
        }
    }
    let probe = Arc::new(EarlyProbe(false.into()));
    node.env.capacity_source = probe.clone();
    let (result, observed) = input_allocations::measure_heap(|| node.preflight());
    assert!(probe.0.load(std::sync::atomic::Ordering::Relaxed));
    assert!(matches!(result, Err(Failure::CapacityPending(_))));
    assert!(observed.peak <= 32 << 10);
    let peak = report.additional_memory;
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(peak - 1),
        disk: Some(u128::MAX),
    });
    let (result, observed) = input_allocations::measure_heap(|| node.preflight());
    assert!(
        matches!(result, Err(Failure::CapacityPending(_)))
            || result.is_ok_and(|report| report.fit() == capacity::Fit::Short)
    );
    assert!(observed.peak <= peak);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(peak),
        disk: Some(u128::MAX),
    });
    assert_eq!(node.preflight().unwrap().fit(), capacity::Fit::Fits);
}

#[test]
fn bootstrap_admission_precedes_directories_and_catalog_rebuild() {
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let fresh = Temp::new();
    assert!(matches!(
        Coordinator::fixture_with_access(
            &fresh.0,
            &genesis,
            &table,
            |_, _| panic!("unadmitted catalog read"),
            vec![],
            ArchiveAccess::Measured(Check::Sample, fixed_capacity(0)),
        ),
        Err(Failure::CapacityPending(_))
    ));
    assert!(!fresh.0.exists());

    let dir = Temp::new();
    let mut writer = dir.current_node();
    let first = writer
        .stage(ordinary(&writer, parent_id(&writer), 1, &[]).unwrap())
        .unwrap();
    writer.follow([]).unwrap();
    drop(writer);
    fs::remove_dir_all(dir.0.join("exam")).unwrap();
    let before = archive_sizes(&dir.0);
    let Err(Failure::CapacityPending(report)) = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Measured(Check::Sample, fixed_capacity(8192)),
    ) else {
        panic!("catalog reconstruction must be admitted");
    };
    assert_eq!(report.fit(), capacity::Fit::Short);
    assert_eq!(archive_sizes(&dir.0), before);
    assert_eq!(parent_id(&dir.current_node()), first);
}

pub(super) fn use_legacy_identity(dir: &Temp, sealed: bool) -> PathBuf {
    let chain = dir.0.join("chain");
    let path = chain.join("00000000000000000000.nbe");
    let raw = fs::read(&path).unwrap();
    let identity = if sealed {
        [b"D21-NODE-2".as_slice(), &raw[10..]].concat()
    } else {
        [b"D21-NODE-1".as_slice(), &raw[18..]].concat()
    };
    // Windows: the identity and the inventory have redo journals.
    archive::write_journal_fixture(&path, &identity);
    archive::remove_journal_fixture(&chain.join("committed-end"));
    archive::remove_journal_fixture(&chain.join("commit-index"));
    path
}

#[test]
fn older_journal_is_bound_before_new_appends() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut writer = dir.current_node();
    let genesis = parent_id(&writer);
    let sibling = ordinary(&writer, genesis, 1, &[]).unwrap();
    let sibling_id = writer.retain_sibling(sibling).unwrap();
    let slot = input_path(&dir, &writer, sibling_id);
    let second = writer
        .retain_sibling(ordinary(&writer, genesis, 2, &[]).unwrap())
        .unwrap();
    let second_slot = input_path(&dir, &writer, second);
    drop(writer);

    let identity = use_legacy_identity(&dir, false);
    let unsealed = |path: &Path| {
        let mut bytes = fs::read(path).unwrap();
        bytes.truncate(bytes.len() - 32);
        assert_eq!(bytes.pop(), Some(0)); // Empty model inventory.
        bytes
    };
    let legacy = unsealed(&slot);
    let second_legacy = unsealed(&second_slot);
    fs::write(&second_slot, &second_legacy[..second_legacy.len() - 1]).unwrap();
    let mut changed_kind = legacy.clone();
    changed_kind[0] = 1;
    fs::write(&slot, &changed_kind).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(1));
    let reader = inspect(&dir, &scratch);
    assert_eq!(reader.inspection_journal_slot(), Some(1));
    assert_eq!(parent_id(&reader), genesis);
    assert!(!reader.nodes.contains_key(&sibling_id));
    drop(reader);

    node::restore_journal_copy(&dir.0, 1, legacy.as_slice()).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(2));
    let reader = inspect(&dir, &scratch);
    assert_eq!(reader.inspection_journal_slot(), Some(2));
    assert_eq!(parent_id(&reader), genesis);
    assert!(reader.inputs.load(&sibling_id).is_ok());
    drop(reader);
    node::restore_journal_copy(&dir.0, 2, second_legacy.as_slice()).unwrap();
    fs::remove_file(&second_slot).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(2));
    node::restore_journal_copy(&dir.0, 2, second_legacy.as_slice()).unwrap();

    // A prior interrupted conversion must leave the original frame usable.
    let chain = dir.0.join("chain");
    fs::write(chain.join("commit-index-pending"), b"short write").unwrap();
    let reader = inspect(&dir, &scratch);
    assert!(!reader.inspection_incomplete());
    assert_eq!(parent_id(&reader), genesis);
    assert!(reader.inputs.load(&sibling_id).is_ok());
    assert!(reader.inputs.load(&second).is_ok());
    drop(reader);

    let mut writer = dir.current_node();
    assert!(!writer.nodes.contains_key(&sibling_id));
    let winner = writer
        .stage(ordinary(&writer, genesis, 3, &[]).unwrap())
        .unwrap();
    writer.follow([]).unwrap();
    drop(writer);
    assert_eq!(&fs::read(&identity).unwrap()[..10], b"D21-NODE-3");

    fs::write(&slot, changed_kind).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(1));
    let reader = inspect(&dir, &scratch);
    assert_eq!(reader.inspection_journal_slot(), Some(1));
    assert!(!reader.nodes.contains_key(&sibling_id));
    drop(reader);
    node::restore_journal_copy(&dir.0, 1, legacy.as_slice()).unwrap();
    let mut changed_second = second_legacy.clone();
    changed_second[0] = 1;
    fs::write(second_slot, changed_second).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(2));
    node::restore_journal_copy(&dir.0, 2, second_legacy.as_slice()).unwrap();

    let reopened = dir.current_node();
    assert_eq!(parent_id(&reopened), winner);
    assert!(!reopened.nodes.contains_key(&sibling_id));
    assert!(!reopened.nodes.contains_key(&second));
}

#[cfg(unix)]
#[test]
fn unreadable_legacy_frame_reports_its_slot() {
    use std::os::unix::fs::PermissionsExt;

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut writer = dir.current_node();
    let selected = writer
        .stage(ordinary(&writer, parent_id(&writer), 1, &[]).unwrap())
        .unwrap();
    writer.follow([]).unwrap();
    let sibling = writer
        .retain_sibling(ordinary(&writer, selected, 2, &[]).unwrap())
        .unwrap();
    let path = input_path(&dir, &writer, sibling);
    let slot = writer.inputs.record(&sibling).unwrap().number;
    let backup = fs::read(&path).unwrap();
    drop(writer);

    use_legacy_identity(&dir, true);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&path).is_ok() {
        // Privileged test runners can read files regardless of these bits.
        return;
    }
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(slot));
    // A denied read is a local I/O failure,
    // not missing data, so inspection stops with it instead of reporting a
    // gap. The recovery slot above still names the frame to restore.
    let denied = try_inspect(&dir, &scratch);
    assert!(
        matches!(&denied, Err(Failure::Io(error)) if error.raw_os_error() == Some(13)),
        "{:?}",
        denied.as_ref().err()
    );
    drop(denied);

    node::restore_journal_copy(&dir.0, slot, backup.as_slice()).unwrap();
    let reopened = dir.current_node();
    assert_eq!(parent_id(&reopened), selected);
    assert!(reopened.inputs.load(&sibling).is_ok());
}

#[test]
fn inventory_installation_survives_each_write_fault() {
    use crate::node::archive::CommitPhase::*;
    let _work = crate::work::test_work();
    #[cfg(not(windows))]
    let phases = [
        IndexSync,
        EndFileSync,
        Rename,
        DirectorySync,
        EndRename,
        EndDirectorySync,
    ];
    // Windows: the index, then the end, each one redo publication.
    #[cfg(windows)]
    let phases = [IndexSync, EndRename];

    for (index, phase) in phases.into_iter().map(Some).chain([None]).enumerate() {
        let dir = Temp::new();
        let scratch = Temp::new();
        let mut writer = dir.current_node();
        let genesis = parent_id(&writer);
        let height = writer.env.rules.order.get("Finality") + 1;
        let child = advance(&mut writer, genesis, height, 1);
        writer.follow([]).unwrap();
        let pin = writer.checkpoint();
        assert_ne!(pin.0, 0);
        let order = writer.selected_order().unwrap().clone();
        let rules = writer.env.rules.clone();
        drop(writer);
        use_legacy_identity(&dir, true);

        let mut archive = Archive::open(&dir.0, &order, Check::Sample).unwrap();
        while archive.read_next(&rules).unwrap().is_some() {}
        archive.trace_commits();
        if let Some(phase) = phase {
            archive.interrupt_at(phase);
            assert!(
                matches!(archive.finish_replay(), Err(Failure::Pending)),
                "{phase:?}"
            );
        } else {
            archive.finish_replay().unwrap();
        }
        assert_eq!(archive.commit_trace(), &phases[..index], "{phase:?}");
        drop(archive);

        let reader = inspect(&dir, &scratch);
        assert!(!reader.inspection_incomplete(), "{phase:?}");
        assert_eq!(parent_id(&reader), child);
        assert_eq!(reader.checkpoint(), pin);
        drop(reader);
        let reopened = dir.current_node();
        assert_eq!(parent_id(&reopened), child);
        assert_eq!(reopened.checkpoint(), pin);
        assert!(dir.0.join("chain/commit-index").exists());
    }
}

// Unix only: Windows publishes the index through its redo journal before
// the end, so no pending index exists there.
#[cfg(not(windows))]
#[test]
fn inventory_installation_resumes_with_a_complete_pending_index() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut writer = dir.current_node();
    let genesis = parent_id(&writer);
    let height = writer.env.rules.order.get("Finality") + 1;
    let child = advance(&mut writer, genesis, height, 1);
    writer.follow([]).unwrap();
    let pin = writer.checkpoint();
    assert_ne!(pin.0, 0);
    drop(writer);

    let chain = dir.0.join("chain");
    let end = chain.join("committed-end");
    let index = fs::read(chain.join("commit-index")).unwrap();
    let end_bytes = fs::read(&end).unwrap();
    use_legacy_identity(&dir, true);
    fs::write(&end, end_bytes).unwrap();
    let pending = chain.join("commit-index-pending");
    fs::write(&pending, &index[..index.len() - 1]).unwrap();
    let table = ParameterTable::private_tiny();
    let reopen = || {
        Coordinator::fixture(
            &dir.0,
            &tiny_genesis::genesis(&table).genesis,
            &table,
            Source,
            vec![],
        )
    };
    assert!(matches!(reopen(), Err(Failure::Pending)));
    assert!(!chain.join("commit-index").exists());

    let mut damaged = index.clone();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&pending, damaged).unwrap();
    assert!(matches!(reopen(), Err(Failure::Pending)));
    assert!(!chain.join("commit-index").exists());

    fs::write(&pending, &index).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), None);
    let reopened = dir.current_node();
    assert_eq!(parent_id(&reopened), child);
    assert_eq!(reopened.checkpoint(), pin);
    assert_eq!(fs::read(chain.join("commit-index")).unwrap(), index);
    assert!(!pending.exists());
}

#[test]
fn readers_ignore_uncommitted_suffix_and_writer_reconciles_it() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut node = dir.current_node();
    let first = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
    let id = node.stage(first).unwrap();
    node.follow([]).unwrap();
    drop(node);
    let distant = dir.0.join(format!("chain/{:020}.nbe", (1u64 << 20) + 1));
    fs::write(&distant, b"unavailable suffix").unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), None);
    let reader = inspect(&dir, &scratch);
    assert_eq!(parent_id(&reader), id);
    assert!(!reader.inspection_incomplete());
    assert!(distant.is_file());
    drop(reader);
    let reopened = dir.current_node();
    assert_eq!(parent_id(&reopened), id);
    assert!(!distant.exists());
}

#[test]
fn recovers_committed_input_after_interruption_before_index_update() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let first = ordinary(&node, genesis, 1, &[]).unwrap();
    let checked = archive::RegistrationSummary::checked(
        BlockHeader::decode_exact(&first.header).unwrap().height,
        id(&first),
        &[],
    );
    node.archive
        .block(&first, None, checked, &[], &capacity::Host, || Ok(()))
        .unwrap();
    assert!(node.inputs.record(&id(&first)).is_none());
    fs::write(dir.0.join("chain/pending"), b"incomplete next record").unwrap();
    drop(node);

    let mut recovered = dir.current_node();
    assert_eq!(parent_id(&recovered), genesis);
    same_input(&recovered, &first);
    assert_eq!(recovered.follow([]).unwrap().attach, [id(&first)]);
    assert_eq!(parent_id(&recovered), id(&first));
    drop(recovered);
    same_input(&dir.current_node(), &first);

    // The restart fixtures can replay an existing journal into a fresh
    // model store after establishing a trusted prefix.
    let fresh = Temp::new();
    let mut rebuilt = fresh.current_node();
    rebuilt.archive = Archive::open(&dir.0, &rebuilt.cursors[&genesis], Check::Sample).unwrap();
    rebuilt.recover(None).unwrap();
    assert_eq!(parent_id(&rebuilt), id(&first));
    same_input(&rebuilt, &first);
}

#[test]
fn append_retries_each_durability_failure_without_overwriting_a_slot() {
    use crate::node::archive::CommitPhase;
    let _work = crate::work::test_work();
    for phase in [
        CommitPhase::FileSync,
        CommitPhase::Rename,
        CommitPhase::DirectorySync,
    ] {
        let dir = Temp::new();
        let scratch = Temp::new();
        let mut node = dir.current_node();
        let genesis = parent_id(&node);
        let block = ordinary(&node, genesis, 1, &[]).unwrap();
        let id = id(&block);
        node.archive.interrupt_at(phase);
        assert!(matches!(node.stage(block.clone()), Err(Failure::Pending)));
        assert!(node.inputs.record(&id).is_none());
        let slot = dir.0.join("chain/00000000000000000001.nbe");
        let visible = fs::read(&slot).ok();
        assert_eq!(visible.is_some(), phase == CommitPhase::DirectorySync);

        // Unix reuses `pending`, the index row and the pending end, so the
        // retry needs no allocation. Windows discards an unpublished stage
        // and republishes the index row and the end.
        #[cfg(not(windows))]
        {
            node.env.capacity_source = fixed_capacity(0);
        }
        assert_eq!(node.stage(block.clone()).unwrap(), id);
        node.env.capacity_source = fixed_capacity(u128::MAX);
        if let Some(visible) = visible {
            assert_eq!(fs::read(slot).unwrap(), visible);
        }
        node.archive.interrupt_at(phase);
        assert!(matches!(node.follow([]), Err(Failure::Pending)));
        assert_eq!(parent_id(&node), genesis);
        if phase == CommitPhase::DirectorySync {
            let inspected = try_inspect(&dir, &scratch);
            assert!(
                matches!(inspected, Err(Failure::Pending)),
                "{:?}",
                inspected.as_ref().err()
            );
        } else {
            assert_eq!(parent_id(&inspect(&dir, &scratch)), genesis);
        }
        assert_eq!(node.follow([]).unwrap().attach, [id]);
        assert_eq!(parent_id(&inspect(&dir, &scratch)), id);
        drop(node);
        same_input(&dir.current_node(), &block);
    }
}

#[cfg(not(windows))]
#[test]
fn journal_commit_retries_after_each_io_fault_and_writer_restart() {
    use crate::node::archive::CommitPhase::*;
    let _work = crate::work::test_work();
    let phases = [
        FileSync,
        Rename,
        DirectorySync,
        IndexSync,
        EndFileSync,
        FenceSync,
        EndRename,
        EndDirectorySync,
    ];
    for (index, phase) in phases.into_iter().enumerate() {
        let dir = Temp::new();
        let scratch = Temp::new();
        let mut writer = dir.current_node();
        let genesis = parent_id(&writer);
        writer.archive.trace_commits();
        let child = writer
            .stage(ordinary(&writer, genesis, 1, &[]).unwrap())
            .unwrap();
        assert_eq!(writer.archive.commit_trace(), phases);
        writer.archive.trace_commits();
        writer.archive.interrupt_at(phase);
        assert!(
            matches!(writer.follow([]), Err(Failure::Pending)),
            "{phase:?}"
        );
        assert_eq!(writer.archive.commit_trace(), &phases[..index], "{phase:?}");
        assert_eq!(parent_id(&writer), genesis);
        let occupied = dir.0.join("chain/00000000000000000002.nbe");
        let pending = dir.0.join("chain/pending");
        let exact = fs::read(&occupied).or_else(|_| fs::read(pending)).unwrap();
        drop(writer);

        // The daemon's startup preflight runs before the writer opens. It
        // plans an interrupted commit at its committed end, so a crash at
        // any phase never blocks the start that repairs it.
        let table = ParameterTable::private_tiny();
        assert!(
            capacity::preflight_local(
                &dir.0,
                &tiny_genesis::genesis(&table).genesis,
                &table,
                fixed_capacity(u128::MAX).as_ref()
            )
            .is_ok_and(|report| report.fit() == capacity::Fit::Fits),
            "{phase:?}"
        );
        match phase {
            FenceSync | EndRename | EndDirectorySync => {
                assert!(
                    matches!(try_inspect(&dir, &scratch), Err(Failure::Pending)),
                    "{phase:?}"
                );
            }
            _ => {
                let reader = inspect(&dir, &scratch);
                assert_eq!(parent_id(&reader), genesis, "{phase:?}");
                assert!(!reader.inspection_incomplete());
            }
        }

        let mut writer = dir.current_node();
        writer.env.capacity_source = fixed_capacity(0);
        let change = writer
            .follow([])
            .unwrap_or_else(|error| panic!("{phase:?}: {error:?}"));
        if phase == EndDirectorySync {
            // The replacement is visible behind its recovery fence. Opening
            // the writer finishes its sync before replay uses the new end.
            assert!(change.attach.is_empty());
        } else {
            assert_eq!(change.attach, [child], "{phase:?}");
        }
        assert_eq!(fs::read(&occupied).unwrap(), exact);
        assert_eq!(parent_id(&writer), child);
        assert_eq!(parent_id(&inspect(&dir, &scratch)), child);
    }
}

/// Windows: the stage flush, its publication, the directory flush,
/// then the index row and the committed end as redo publications. There is
/// no recovery fence, so a reader always captures at the committed end. An
/// unpublished stage is discarded and the retry writes the record again.
#[cfg(windows)]
#[test]
fn journal_commit_retries_after_each_io_fault_and_writer_restart() {
    use crate::node::archive::CommitPhase::*;
    let _work = crate::work::test_work();
    let phases = [
        FileSync,
        Rename,
        DirectorySync,
        IndexSync,
        EndRename,
        EndDirectorySync,
    ];
    for (index, phase) in phases.into_iter().enumerate() {
        let dir = Temp::new();
        let scratch = Temp::new();
        let mut writer = dir.current_node();
        let genesis = parent_id(&writer);
        writer.archive.trace_commits();
        let child = writer
            .stage(ordinary(&writer, genesis, 1, &[]).unwrap())
            .unwrap();
        assert_eq!(writer.archive.commit_trace(), phases);
        writer.archive.trace_commits();
        writer.archive.interrupt_at(phase);
        assert!(
            matches!(writer.follow([]), Err(Failure::Pending)),
            "{phase:?}"
        );
        assert_eq!(writer.archive.commit_trace(), &phases[..index], "{phase:?}");
        assert_eq!(parent_id(&writer), genesis);
        let occupied = dir.0.join("chain/00000000000000000002.nbe");
        let exact = fs::read(&occupied).ok();
        assert_eq!(exact.is_some(), index >= 2, "{phase:?}");
        drop(writer);

        let table = ParameterTable::private_tiny();
        assert!(
            capacity::preflight_local(
                &dir.0,
                &tiny_genesis::genesis(&table).genesis,
                &table,
                fixed_capacity(u128::MAX).as_ref()
            )
            .is_ok_and(|report| report.fit() == capacity::Fit::Fits),
            "{phase:?}"
        );
        // Interrupted after the end was published: the Head is committed.
        let committed = phase == EndDirectorySync;
        let reader = inspect(&dir, &scratch);
        assert_eq!(
            parent_id(&reader),
            if committed { child } else { genesis },
            "{phase:?}"
        );
        assert!(!reader.inspection_incomplete());
        drop(reader);

        let mut writer = dir.current_node();
        let change = writer
            .follow([])
            .unwrap_or_else(|error| panic!("{phase:?}: {error:?}"));
        if committed {
            assert!(change.attach.is_empty());
        } else {
            assert_eq!(change.attach, [child], "{phase:?}");
        }
        if let Some(exact) = exact {
            assert_eq!(fs::read(&occupied).unwrap(), exact);
        }
        assert_eq!(parent_id(&writer), child);
        assert_eq!(parent_id(&inspect(&dir, &scratch)), child);
    }
}

fn assert_missing_committed_tail<S: CatalogSource + Clone>(
    dir: &Temp,
    mut writer: Coordinator<S, Fixture>,
    source: S,
    expected_before: Hash,
    expected_after: Hash,
) {
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let scratch = Temp::new();
    let last = fs::read_dir(dir.0.join("chain"))
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name();
            name.to_str()?.strip_suffix(".nbe")?.parse::<u64>().ok()
        })
        .max()
        .unwrap();
    let slot = dir.0.join(format!("chain/{last:020}.nbe"));
    let exact = fs::read(&slot).unwrap();
    let pin = writer.checkpoint();
    fs::remove_file(&slot).unwrap();
    let child = ordinary(&writer, parent_id(&writer), 97, &[]).unwrap();
    assert!(matches!(writer.stage(child), Err(Failure::Pending)));
    assert_eq!(parent_id(&writer), expected_after);
    drop(writer);

    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(last));
    // Preflight and writer open both return `Pending` for a missing
    // committed record.
    assert!(matches!(
        capacity::preflight_local(&dir.0, &genesis, &table, fixed_capacity(u128::MAX).as_ref()),
        Err(Failure::Pending)
    ));
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        source.clone(),
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
    .unwrap();
    assert_eq!(reader.inspection_journal_slot(), Some(last));
    assert_eq!(parent_id(&reader), expected_before);
    drop(reader);
    assert!(matches!(
        Coordinator::fixture(&dir.0, &genesis, &table, source.clone(), vec![]),
        Err(Failure::Pending)
    ));
    let mut different = exact[..exact.len() - 32].to_vec();
    let last_byte = different.last_mut().unwrap();
    *last_byte ^= 1;
    super::super::archive::seal_fixture(last, &mut different);
    assert!(matches!(
        node::restore_journal_copy(&dir.0, last, different.as_slice()),
        Err(Failure::Pending)
    ));
    assert!(!slot.exists());

    node::restore_journal_copy(&dir.0, last, exact.as_slice()).unwrap();
    assert_eq!(fs::read(slot).unwrap(), exact);
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), None);
    let reopened = Coordinator::fixture(&dir.0, &genesis, &table, source, vec![]).unwrap();
    assert_eq!(parent_id(&reopened), expected_after);
    assert_eq!(reopened.checkpoint(), pin);
}

#[test]
fn lost_final_input_head_and_stop_require_exact_repair() {
    let _work = crate::work::test_work();
    for kind in [1, 3, 4] {
        let dir = Temp::new();
        let mut writer = dir.current_node();
        let genesis = parent_id(&writer);
        let height = writer.env.rules.order.get("Finality") + 1;
        let first = advance(&mut writer, genesis, height, 1);
        writer.follow([]).unwrap();
        assert_ne!(writer.checkpoint().0, 0);
        let next = writer
            .stage(ordinary(&writer, first, 2, &[]).unwrap())
            .unwrap();
        let expected = match kind {
            1 => first,
            3 => {
                writer.follow([]).unwrap();
                next
            }
            4 => {
                let conflict = Conflict::SuperiorHistory {
                    checkpoint: genesis,
                    candidate: next,
                    common_height: 0,
                };
                writer.archive.stop(conflict, &capacity::Host).unwrap();
                first
            }
            _ => unreachable!(),
        };
        assert_missing_committed_tail(&dir, writer, Source, first, expected);
    }
}

#[test]
fn lost_final_verdict_requires_exact_repair() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let writer = dir.current_node();
    let (mut writer, input, _) = tiny_genesis::backed_candidate_from(writer, &table);
    let id = writer.stage(input).unwrap();
    writer.follow([]).unwrap();
    let proof = writer.nodes[&id]
        .panel
        .as_ref()
        .unwrap()
        .proof(id, 0)
        .unwrap();
    assert!(!writer.dispute([7; 32], &proof).unwrap());
    assert_missing_committed_tail(&dir, writer, Source, id, id);
}

#[test]
fn corrupt_record_is_missing_for_read_replay_and_selection() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut node = dir.current_node();
    let first = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
    node.stage(first.clone()).unwrap();
    node.follow([]).unwrap();
    let next = ordinary(&node, id(&first), 2, &[]).unwrap();
    let next_id = node.stage(next.clone()).unwrap();
    let path = input_path(&dir, &node, next_id);
    let exact = fs::read(&path).unwrap();
    let mut damaged = exact.clone();
    let offset = damaged.len() - 2 - next.body.len();
    damaged[offset] ^= 1;
    fs::write(&path, damaged).unwrap();
    assert!(matches!(
        node.retained_input(next_id),
        Err(Failure::Pending)
    ));
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert_eq!(parent_id(&node), id(&first));
    drop(node);

    let table = ParameterTable::private_tiny();
    let writer = Coordinator::fixture(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        Source,
        vec![],
    );
    assert!(
        matches!(writer, Err(Failure::Pending)),
        "{:?}",
        writer.as_ref().err()
    );
    let reader = inspect(&dir, &scratch);
    assert!(reader.inspection_incomplete());
    assert_eq!(parent_id(&reader), id(&first));
    same_input(&reader, &first);
    assert!(matches!(
        reader.retained_input(next_id),
        Err(Failure::Pending)
    ));
    // This copy has valid journal framing and a matching body hash. Only
    // replay can reject its header against the checked parent.
    let mut wrong_domain = BlockHeader::decode_exact(&next.header).unwrap();
    wrong_domain.fork += 1;
    let wrong_domain = wrong_domain.encode_to_vec();
    let start = 1 + VarU64(next.header.len() as u64).encode_to_vec().len();
    let mut framed = exact.clone();
    framed[start..start + next.header.len()].copy_from_slice(&wrong_domain);
    fs::write(&path, framed).unwrap();
    let writer = Coordinator::fixture(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        Source,
        vec![],
    );
    assert!(
        matches!(writer, Err(Failure::Pending)),
        "{:?}",
        writer.as_ref().err()
    );
    fs::write(path, exact).unwrap();
    let mut node = dir.current_node();
    same_input(&node, &next);
    assert_eq!(node.follow([]).unwrap().attach, [next_id]);
}

#[test]
fn overlapping_readers_keep_their_input_prefix_across_a_branch_change() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut writer = dir.current_node();
    let genesis = parent_id(&writer);
    let first = ordinary(&writer, genesis, 1, &[]).unwrap();
    writer.stage(first.clone()).unwrap();
    writer.follow([]).unwrap();
    let reader = inspect(&dir, &scratch);
    let pin = reader.tip();

    let sibling = ordinary(&writer, genesis, 2, &[]).unwrap();
    writer.stage(sibling.clone()).unwrap();
    let last = ordinary(&writer, id(&sibling), 2, &[]).unwrap();
    writer.stage(last.clone()).unwrap();
    let switch = writer.follow([]).unwrap();
    assert_eq!(switch.detach, [id(&first)]);
    assert_eq!(switch.attach, [id(&sibling), id(&last)]);

    let advanced = inspect(&dir, &scratch);
    assert!(Arc::ptr_eq(&reader.tip(), &pin));
    assert_eq!(pin.release.block_id, id(&first));
    assert_eq!(advanced.tip().release.block_id, id(&last));
    same_input(&reader, &first);
    assert!(matches!(
        reader.retained_input(id(&last)),
        Err(Failure::Pending)
    ));
    same_input(&advanced, &first);
    same_input(&advanced, &sibling);
    same_input(&advanced, &last);
    same_input(&writer, &last);
}

#[test]
fn genesis_catalog_bootstrap_reads_each_missing_object_once() {
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut requested = BTreeSet::new();
    let node = Coordinator::fixture(
        &dir.0,
        &genesis,
        &table,
        |key, max| {
            assert!(requested.insert(key), "requested {key:?} twice");
            Source.fetch(key, max)
        },
        vec![],
    )
    .unwrap();
    assert_eq!(parent_id(&node), genesis.hash());
    assert!(!requested.is_empty());
}

#[test]
fn damaged_genesis_catalog_requires_replacement_space() {
    let dir = Temp::new();
    drop(dir.current_node());
    let objects = dir.0.join("exam/objects.v1");
    let mut original = fs::read(&objects).unwrap();
    original[41] ^= 1;
    fs::write(&objects, &original).unwrap();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let no_space = fixed_capacity(0);
    let report = capacity::preflight_local(&dir.0, &genesis, &table, no_space.as_ref()).unwrap();
    assert_ne!(report.fit(), capacity::Fit::Fits);
    assert!(matches!(
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            Source,
            vec![],
            ArchiveAccess::Measured(Check::Sample, no_space)
        ),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(fs::read(objects).unwrap(), original);
}

#[test]
fn shared_bootstrap_plan_matches_catalog_installation() {
    struct Once {
        root: PathBuf,
        visits: BTreeSet<ObjectKey>,
        #[cfg(not(windows))]
        peak: u128,
        #[cfg(unix)]
        allocated: u128,
        #[cfg(unix)]
        physical: u128,
        #[cfg(unix)]
        unit: u128,
    }

    impl CatalogSource for Once {
        fn fetch(&mut self, key: ObjectKey, size: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
            assert!(self.visits.insert(key));
            assert!(!self.root.join("nested").join("node").exists());
            Source.fetch(key, size)
        }

        fn retain(&mut self, _: nacre_exam::StagedObject, _: &[u8]) -> nacre_exam::Result<()> {
            let data = self.root.join("nested").join("node");
            #[cfg(not(windows))]
            assert!(!data.exists());
            // Windows builds in place and commits the catalog after retention.
            #[cfg(windows)]
            assert!(!data.join("exam/length.v1").try_exists().unwrap());
            // NTFS directory entries can report stale sizes for open files.
            #[cfg(not(windows))]
            if self.peak == 0 {
                for (path, size) in archive_sizes(&self.root) {
                    if path.ends_with("objects.v1")
                        || path
                            .file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with(".nacre-catalog-stage-")
                    {
                        self.peak += u128::from(size);
                        // The plan reserves whole allocation units per file.
                        // APFS may hold speculative extents beyond that while
                        // a file grows under load, so the bound uses lengths;
                        // the physical figure is printed for reference.
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::MetadataExt;
                            self.allocated += u128::from(size).div_ceil(self.unit) * self.unit;
                            self.physical += u128::from(fs::metadata(path).unwrap().blocks()) * 512;
                        }
                    }
                }
            }
            Ok(())
        }
    }

    let parent = Temp::new();
    fs::create_dir(&parent.0).unwrap();
    let data = parent.0.join("nested").join("node");
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let ample = fixed_capacity(u128::MAX);
    let measure = |source: &dyn capacity::Source, catalog: Option<&mut dyn CatalogSource>| {
        capacity::preflight_bootstrap(&data, &genesis, &table, source, false, catalog).unwrap()
    };
    assert_eq!(measure(ample.as_ref(), None).fit(), capacity::Fit::Unknown);
    let report = measure(ample.as_ref(), Some(&mut Source));
    assert_eq!(report.fit(), capacity::Fit::Fits);
    let required = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let unit = capacity::Source::filesystem(&capacity::Host, &parent.0)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    let open = |disk, memory| {
        Coordinator::fixture_with_access(
            &data,
            &genesis,
            &table,
            Once {
                root: parent.0.clone(),
                visits: BTreeSet::new(),
                #[cfg(not(windows))]
                peak: 0,
                #[cfg(unix)]
                allocated: 0,
                #[cfg(unix)]
                physical: 0,
                #[cfg(unix)]
                unit,
            },
            vec![],
            ArchiveAccess::Measured(
                Check::Sample,
                Arc::new(CapacityFixture {
                    disk: Some(disk),
                    memory: Some(memory),
                }),
            ),
        )
    };
    assert!(matches!(
        open(required - unit, u128::MAX),
        Err(Failure::CapacityPending(_))
    ));
    assert!(fs::read_dir(&parent.0).unwrap().next().is_none());
    let node = open(required, report.additional_memory).unwrap();
    let installed = fs::metadata(data.join("exam/objects.v1")).unwrap().len();
    assert_eq!(
        fs::read(data.join("exam/length.v1")).unwrap(),
        installed.to_le_bytes()
    );
    #[cfg(not(windows))]
    let mut node = node;
    #[cfg(not(windows))]
    assert_eq!(node.source.publisher_mut().peak, u128::from(installed) * 2);
    #[cfg(unix)]
    {
        let allocated = node.source.publisher_mut().allocated;
        let physical = node.source.publisher_mut().physical;
        assert!(
            allocated <= required,
            "{allocated} > {required} ({:?})",
            report.filesystems
        );
        eprintln!(
            "catalog peak {allocated} allocated bytes ({physical} physical), \
             {required} bytes reserved for bootstrap"
        );
    }
    let release = node.tip().release;
    let ledger = node.tip().ledger.state().clone();
    let pin = node.published.pin;
    assert!(node.tip().receipts.is_empty());
    drop(node);

    let intact = measure(ample.as_ref(), None);
    assert_eq!(intact.fit(), capacity::Fit::Fits);
    assert_eq!(
        intact
            .filesystems
            .iter()
            .map(|fs| fs.required)
            .sum::<u128>(),
        0
    );
    let before = archive_sizes(&data);
    let reopen = |memory| {
        Coordinator::fixture_with_access(
            &data,
            &genesis,
            &table,
            |_, _| panic!("catalog already verified locally"),
            vec![],
            ArchiveAccess::Measured(
                Check::Sample,
                Arc::new(CapacityFixture {
                    disk: Some(0),
                    memory: Some(memory),
                }),
            ),
        )
    };
    assert!(matches!(
        reopen(intact.additional_memory - 1),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&data), before);
    let reopened = reopen(intact.additional_memory).unwrap();
    assert_eq!(reopened.tip().release, release);
    assert_eq!(reopened.tip().ledger.state(), &ledger);
    assert_eq!(reopened.published.pin, pin);
    assert!(reopened.tip().receipts.is_empty());
    assert_eq!(archive_sizes(&data), before);
}

#[test]
fn empty_and_head_only_bootstrap_wait_before_reconstruction() {
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let genesis = bundle.genesis;
    let zero = Arc::new(CapacityFixture {
        disk: Some(0),
        memory: Some(0),
    });
    let reopen = |source| {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            Source,
            vec![],
            ArchiveAccess::Measured(Check::Sample, source),
        )
    };
    assert!(matches!(reopen(zero), Err(Failure::CapacityPending(_))));
    assert!(!dir.0.exists());
    let mut node = dir.current_node();
    let release = node.tip().release;
    let pin = node.published.pin;
    node.archive
        .head(release.block_id, pin, &capacity::Host)
        .unwrap();
    drop(node);
    fs::remove_dir_all(dir.0.join("exam")).unwrap();
    // Make the definition reusable so that the required directory is exam/.
    let rule_id = genesis
        .rules
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    fs::write(
        dir.0.join("upgrades").join(format!("41-{rule_id}")),
        bundle.rules.encode_to_vec(),
    )
    .unwrap();
    let before = archive_sizes(&dir.0);
    let no_space = fixed_capacity(0);
    let report = capacity::preflight_local(&dir.0, &genesis, &table, no_space.as_ref()).unwrap();
    assert_eq!(report.fit(), capacity::Fit::Short);
    assert!(report.filesystems.iter().any(|volume| volume.required > 0));
    assert!(matches!(reopen(no_space), Err(Failure::CapacityPending(_))));
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(!dir.0.join("exam").exists());
    let recovered = reopen(fixed_capacity(u128::MAX)).unwrap();
    assert_eq!(recovered.tip().release, release);
    assert_eq!(recovered.published.pin, pin);
}

#[test]
fn inspection_reserves_only_the_captured_models_on_the_scratch_volume() {
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let healthy = dir.current_node();
    let release = healthy.tip().release;
    drop(healthy);
    let model = dir.0.join("model/manifests");
    let unrelated = model.join("unrelated-version");
    let unrelated = std::fs::File::create(unrelated).unwrap();
    // Sparse as on Unix: NTFS would otherwise allocate all 40 GiB.
    #[cfg(windows)]
    nacre_host::windows::capacity::fixture_set_sparse(&unrelated).unwrap();
    unrelated.set_len(40 << 30).unwrap();
    let capacity = |bytes| CapacityFixture {
        disk: Some(bytes),
        memory: Some(u128::MAX),
    };
    let base = capacity::prepare_inspection(
        (&dir.0, &scratch.0),
        &genesis,
        &table,
        0,
        &capacity(u128::MAX),
    )
    .unwrap();
    let report = base
        .bootstrap
        .report(Default::default(), &capacity(u128::MAX))
        .unwrap();
    let bytes = report
        .filesystems
        .iter()
        .map(|fs| fs.required)
        .sum::<u128>();
    let unit = capacity::Source::filesystem(&capacity::Host, scratch.0.parent().unwrap())
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    assert!(matches!(
        capacity::prepare_inspection(
            (&dir.0, &scratch.0),
            &genesis,
            &table,
            0,
            &capacity(bytes - unit),
        ),
        Err(Failure::CapacityPending(_))
    ));
    assert!(!scratch.0.exists());
    let prepared =
        capacity::prepare_inspection((&dir.0, &scratch.0), &genesis, &table, 0, &capacity(bytes))
            .unwrap();
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Prepared {
            scratch: &scratch.0,
            snapshot: Box::new(prepared.snapshot),
            bootstrap: Box::new(prepared.bootstrap),
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
    .unwrap();
    assert_eq!(reader.tip().release, release);
    assert!(reader.tip().receipts.is_empty());
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
    drop(reader);
    assert!(fs::read_dir(&scratch.0).unwrap().next().is_none());
}

#[test]
fn writer_sizes_the_publication_committed_since_preflight() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let ample = fixed_capacity(u128::MAX);
    let measure = || {
        capacity::preflight_bootstrap(&dir.0, &genesis, &table, ample.as_ref(), false, None)
            .unwrap()
    };
    let mut writer = dir.current_node();
    let previous = measure();
    let input = ordinary(&writer, parent_id(&writer), 1, &[]).unwrap();
    let id = writer.stage(input).unwrap();
    writer.follow([]).unwrap();
    let pin = writer.published.pin;
    let release = writer.tip().release;
    let receipts = writer.tip().receipts.clone();
    drop(writer);

    let latest = measure();
    assert!(
        latest.additional_memory > previous.additional_memory,
        "{previous:?}\n{latest:?}"
    );
    let before = archive_sizes(&dir.0);
    let open = |memory| {
        Coordinator::fixture_with_access(
            &dir.0,
            &genesis,
            &table,
            Source,
            vec![],
            ArchiveAccess::Measured(
                Check::Sample,
                Arc::new(CapacityFixture {
                    disk: Some(u128::MAX),
                    memory: Some(memory),
                }),
            ),
        )
    };
    assert!(matches!(
        open(previous.additional_memory),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    let recovered = open(latest.additional_memory).unwrap();
    assert_eq!(parent_id(&recovered), id);
    assert_eq!(recovered.published.pin, pin);
    assert_eq!(recovered.tip().release, release);
    assert_eq!(recovered.tip().receipts, receipts);
}

#[test]
fn inspection_uses_the_prefix_measured_before_a_publication() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut writer = dir.current_node();
    let prior = ordinary(&writer, parent_id(&writer), 1, &[]).unwrap();
    writer.stage(prior.clone()).unwrap();
    writer.follow([]).unwrap();
    let release = writer.tip().release;
    let prepared = capacity::prepare_inspection(
        (&dir.0, &scratch.0),
        &genesis,
        &table,
        0,
        fixed_capacity(u128::MAX).as_ref(),
    )
    .unwrap();
    let later = ordinary(&writer, id(&prior), 1, &[]).unwrap();
    writer.stage(later.clone()).unwrap();
    writer.follow([]).unwrap();
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Prepared {
            scratch: &scratch.0,
            snapshot: Box::new(prepared.snapshot),
            bootstrap: Box::new(prepared.bootstrap),
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
    .unwrap();
    assert_eq!(reader.tip().release, release);
    assert!(reader.retained_input(id(&later)).is_err());
    same_input(&reader, &prior);
    assert_eq!(parent_id(&writer), id(&later));
}

#[cfg(unix)]
#[test]
fn a_numbered_symlink_is_missing_in_preflight_and_replay() {
    use std::os::unix::fs::symlink;
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut writer = dir.current_node();
    let initial = writer.tip().release;
    let input = ordinary(&writer, parent_id(&writer), 1, &[]).unwrap();
    let id = writer.stage(input.clone()).unwrap();
    writer.follow([]).unwrap();

    let path = input_path(&dir, &writer, id);
    let copy = dir.0.join("saved-input");
    fs::rename(&path, &copy).unwrap();
    symlink(&copy, &path).unwrap();
    assert!(writer.retained_input(id).is_err());
    drop(writer);
    // A missing committed record is missing data for preflight too.
    assert!(matches!(
        capacity::preflight_local(&dir.0, &genesis, &table, fixed_capacity(u128::MAX).as_ref()),
        Err(Failure::Pending)
    ));
    let reader = inspect(&dir, &scratch);
    assert_eq!(reader.inspection_journal_slot(), Some(1));
    assert_eq!(reader.tip().release, initial);
    assert!(reader.retained_input(id).is_err());
    drop(reader);
    fs::remove_file(&path).unwrap();
    fs::rename(copy, path).unwrap();
    let recovered = dir.current_node();
    assert_eq!(parent_id(&recovered), id);
    same_input(&recovered, &input);
}

#[test]
fn separate_verdict_frames_are_included_in_the_bootstrap_memory() {
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let make_report = || {
        capacity::preflight_bootstrap(
            &dir.0,
            &genesis,
            &table,
            fixed_capacity(u128::MAX).as_ref(),
            false,
            None,
        )
        .unwrap()
    };
    let mut node = dir.current_node();
    let base = make_report();
    let frames = 128;
    let proof = vec![3; 2048];
    // This fixture checks the journal's proof framing and capacity alone.
    // The replay recovery test separately checks verdicts against their panel.
    for _ in 0..frames {
        node.archive
            .verdict(
                &Verdict {
                    upheld: false,
                    proof: proof.clone(),
                    local: false,
                },
                &capacity::Host,
            )
            .unwrap();
    }
    drop(node);
    let report = make_report();
    let demand = report.categories[&capacity::Category::DisputeInputs].additional_memory
        - base.categories[&capacity::Category::DisputeInputs].additional_memory;
    assert!(demand >= frames * proof.len() as u128);
    let before = archive_sizes(&dir.0);
    let result = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        |_, _| panic!("unadmitted catalog read"),
        vec![],
        ArchiveAccess::Measured(
            Check::Sample,
            Arc::new(CapacityFixture {
                disk: Some(u128::MAX),
                memory: Some(report.additional_memory - 1),
            }),
        ),
    );
    assert!(matches!(result, Err(Failure::CapacityPending(_))));
    assert_eq!(archive_sizes(&dir.0), before);
}

#[cfg(unix)]
#[test]
fn inspection_reports_a_numbered_file_replaced_after_measurement() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut writer = dir.current_node();
    let initial = writer.tip().release;
    let input = ordinary(&writer, parent_id(&writer), 1, &[]).unwrap();
    let id = writer.stage(input.clone()).unwrap();
    writer.follow([]).unwrap();
    let numbered = input_path(&dir, &writer, id);
    drop(writer);
    fs::remove_dir_all(dir.0.join("exam")).unwrap();
    let copy = dir.0.join("saved-numbered");
    fs::copy(&numbered, &copy).unwrap();
    let replaced = std::cell::Cell::new(false);
    let reader = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        |key, max| {
            if !replaced.get() {
                fs::rename(&copy, &numbered).unwrap();
                replaced.set(true);
            }
            Source.fetch(key, max)
        },
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::with_bytes(u64::MAX),
        },
    )
    .unwrap();
    assert!(replaced.get());
    assert_eq!(reader.inspection_journal_slot(), Some(1));
    assert_eq!(reader.tip().release, initial);
    assert!(reader.retained_input(id).is_err());
    drop(reader);
    let healthy = dir.current_node();
    assert_eq!(parent_id(&healthy), id);
    same_input(&healthy, &input);
}

#[test]
fn activation_catalog_estimate_counts_a_failed_verified_read() {
    let dir = Temp::new();
    let node = dir.current_node();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let key = ObjectKey::new(nacre_exam::ObjectKind::Suites, genesis.guards);
    let bytes = Source
        .fetch(key, key.kind.max_bytes())
        .unwrap()
        .unwrap()
        .len() as u64;
    let estimate = || {
        node.source
            .reader()
            .unwrap()
            .catalog_writes(std::iter::once((key, bytes)))
    };
    assert_eq!(estimate(), 0);
    let path = dir.0.join("exam/objects.v1");
    let mut raw = fs::read(&path).unwrap();
    let header = super::super::archive::CATALOG_HEADER;
    raw[header as usize] ^= 1;
    // Windows: the open catalog pins `objects.v1`; write through its handle.
    super::super::archive::write_mutable_fixture(&path, &raw);
    assert_eq!(estimate(), u128::from(header + bytes + 8));
}

#[test]
fn ancestor_snapshot_reserves_the_staged_branch_replay() {
    use nacre_codec::{ListProof, merkle_root};
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = node.tip();
    let parent = genesis.release.block_id;
    let first = ordinary(&node, parent, 1, &[]).unwrap();
    let first = node.stage(first).unwrap();
    node.follow([]).unwrap();

    let side = node
        .stage(ordinary(&node, parent, 2, &[]).unwrap())
        .unwrap();
    let best = node.stage(ordinary(&node, side, 2, &[]).unwrap()).unwrap();
    let redelivery = ordinary(&node, parent, 3, &[]).unwrap();
    let retained = node.stage(redelivery.clone()).unwrap();
    let damaged = input_path(&dir, &node, retained);
    fs::remove_file(&damaged).unwrap();
    assert!(matches!(
        node.retained_input(retained),
        Err(Failure::Pending)
    ));
    let unrelated = ordinary(&node, parent, 4, &[]).unwrap();
    let expected = node.nodes[&best].state.clone();
    let pin = node.published.pin;

    let mut leaves = vec![1, 0];
    0u64.encode(&mut leaves);
    let mut rules = node.prefix(parent).unwrap();
    rules.truncate(0).unwrap();
    let rules = rules.active().rules;
    let upgrade = UpgradeState::genesis(rules).encode_to_vec();
    let manifest = node
        .env
        .store
        .read_manifest(genesis.release.point.model)
        .unwrap()
        .encode()
        .unwrap();
    let parts: [&[u8]; 3] = [&leaves, &upgrade, &manifest];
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
    0u64.encode(&mut index);
    parent.encode(&mut index);
    genesis.ledger.state().encode(&mut index);
    genesis.release.point.model.encode(&mut index);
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

    let detached = input_path(&dir, &node, first);
    let original = fs::read(&detached).unwrap();
    fs::remove_file(&detached).unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(u128::MAX);
    assert!(matches!(
        node.import_snapshot(&index, &[&page], &parts, [redelivery.clone()]),
        Err(Failure::Pending)
    ));
    assert_eq!(archive_sizes(&dir.0), before);
    fs::write(detached, original).unwrap();
    node.retained_input(first).unwrap();

    let before = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        memory: Some(128 << 20),
        disk: Some(u128::MAX),
    });
    let Err(Failure::CapacityPending(report)) =
        node.import_snapshot(&index, &[&page], &parts, [redelivery.clone()])
    else {
        panic!("the selected replay must be admitted during import");
    };
    assert!(report.additional_memory >= capacity::LIGHT_WORK_BYTES);
    assert_eq!(archive_sizes(&dir.0), before);
    assert!(!damaged.exists());

    node.env.capacity_source = fixed_capacity(0);
    let Err(Failure::CapacityPending(report)) = node.import_snapshot(
        &index,
        &[&page],
        &parts,
        [redelivery.clone(), unrelated.clone()],
    ) else {
        panic!("the input and selection must be admitted together");
    };
    let required = report.filesystems[0].required;
    let unit = capacity::Source::filesystem(&capacity::Host, &dir.0)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    node.env.capacity_source = fixed_capacity(required - unit);
    let Err(Failure::CapacityPending(report)) = node.import_snapshot(
        &index,
        &[&page],
        &parts,
        [redelivery.clone(), unrelated.clone()],
    ) else {
        panic!("one allocation unit short must wait");
    };
    assert_eq!(report.filesystems[0].shortfall, Some(unit));
    assert_eq!(archive_sizes(&dir.0), before);
    node.env.capacity_source = fixed_capacity(required);
    let change = node
        .import_snapshot(&index, &[&page], &parts, [redelivery, unrelated])
        .unwrap();
    assert_eq!(change.attach, [side, best]);
    assert_eq!(node.tip().release, expected.release);
    assert_eq!(node.tip().ledger.state(), expected.ledger.state());
    assert_eq!(node.tip().receipts, expected.receipts);
    assert_eq!(node.published.pin, pin);
}

// The split history in record zero has no fixed local ceiling.
// Its write is admitted against measured disk and its reads against measured
// memory; above the former 16 MiB limit it opens, inspects and reopens.
#[test]
fn split_identity_reopens_above_old_byte_limit() {
    let dir = Temp::new();
    // The archive root must be private: Windows refuses an unprotected DACL.
    archive::private_dir(&dir.0).unwrap();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let mut order = BlockHistory::new(&genesis, &Rules::new(&table).unwrap().order).unwrap();
    // Exercise local framing without generating a branch for every split.
    order.splits = vec![
        crate::Rejection {
            activation: 10,
            proposal: [1; 32],
            parent: [2; 32],
            digest: [3; 32],
            artifact: Some([4; 32]),
        };
        (16 << 20) / 137 + 1
    ]
    .into();
    let bytes = Archive::new_identity_bytes(&order);
    assert!(bytes > 16 << 20);

    let unit = u128::from(
        capacity::Source::filesystem(&capacity::Host, &dir.0)
            .unwrap()
            .allocation_unit
            .unwrap()
            .get(),
    );
    let short = fixed_capacity(bytes.div_ceil(unit) * unit - 1);
    let pending = Archive::open_admitted(
        &dir.0,
        &order,
        Check::All,
        || Some(u128::MAX),
        &mut None,
        |_, needed, _, _| {
            let mut plan = capacity::Plan::default();
            plan.writes(&dir.0, capacity::Category::Lookback, needed)?;
            plan.report(short.as_ref())?.admit()
        },
    );
    assert!(matches!(pending, Err(Failure::CapacityPending(_))));
    assert!(!dir.0.join("chain/00000000000000000000.nbe").exists());

    drop(Archive::open(&dir.0, &order, Check::All).unwrap());
    let identity = fs::metadata(dir.0.join("chain/00000000000000000000.nbe")).unwrap();
    assert_eq!(u128::from(identity.len()), bytes);
    // A reader charges the identity and its decoded splits before reading.
    assert!(matches!(
        Archive::inspect(&dir.0, &order, Some(bytes)),
        Err(Failure::CapacityPending(_))
    ));
    let (_, mode) = Archive::inspect(&dir.0, &order, Some(u128::MAX)).unwrap();
    assert_eq!(mode, Check::All);
    assert_eq!(
        Archive::selected_rejections(&dir.0, order.genesis_id()).unwrap(),
        order.splits.to_vec()
    );
    drop(Archive::open(&dir.0, &order, Check::All).unwrap());
}

// A trusted repair copy is a new file on the record's
// filesystem. It is admitted in whole allocation units, so one unit short
// waits before any copy exists.
#[test]
fn journal_repair_copy_reserves_whole_allocation_units() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let first = ordinary(&node, genesis, 1, &[]).unwrap();
    node.stage(first).unwrap();
    drop(node);

    let path = dir.0.join("chain/00000000000000000001.nbe");
    let backup = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), Some(1));
    let unit = u128::from(
        capacity::Source::filesystem(&capacity::Host, &dir.0)
            .unwrap()
            .allocation_unit
            .unwrap()
            .get(),
    );
    let rounded = (backup.len() as u128).div_ceil(unit) * unit;
    for (disk, restored) in [(rounded - 1, false), (rounded, true)] {
        let result = node::archive::restore_journal_copy_measured(
            &dir.0,
            1,
            backup.as_slice(),
            fixed_capacity(disk).as_ref(),
        );
        assert_eq!(result.is_ok(), restored, "{disk}: {result:?}");
        assert_eq!(path.exists(), restored);
    }
    assert_eq!(node::journal_recovery_slot(&dir.0).unwrap(), None);
    assert_eq!(fs::read(&path).unwrap(), backup);
}
