use super::super::read::test_counts::STATE_READS;
use super::*;

fn scan<D>(pin: &ReadPin<'_, D>, commit: Hash) -> Result<ParentStatus> {
    for height in (1..=pin.at().height).rev() {
        let checked = &pin.entry_at(height)?.state;
        if let Some(record) = checked.registered.iter().find(|row| row.id == commit) {
            return pin.parent_status_for(*record, checked.release);
        }
    }
    Err(Failure::NotFound)
}

pub(super) fn with_oracle<D>(pin: &ReadPin<'_, D>, commit: Hash) -> Result<ParentStatus> {
    let indexed = pin.parent_status(commit);
    let scanned = scan(pin, commit);
    assert_eq!(
        indexed.as_ref().map_err(std::mem::discriminant),
        scanned.as_ref().map_err(std::mem::discriminant)
    );
    indexed
}

fn count_reads<T>(read: impl FnOnce() -> T) -> (T, usize) {
    STATE_READS.set(0);
    (read(), STATE_READS.get())
}

#[test]
fn parent_status_reads_only_the_enrolling_state_and_trial_anchor() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = node.tip().release;
    let model = node.env.store.read_manifest(genesis.point.model).unwrap();
    let edit = tiny_genesis::model_edit(&model, 0, 1.0, false);
    let (enrolled, _) =
        tiny_genesis::register_for(&mut node, genesis.block_id, &key(), &edit, None, None);
    let commit = node.nodes[&enrolled].state.registered[0].id;
    let head = advance(&mut node, enrolled, 2048, 1);
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, head);

    let absent = [0; 32];
    let (scanned, scan_reads) = count_reads(|| scan(&pin, absent));
    let (indexed, index_reads) = count_reads(|| pin.parent_status(absent));
    assert!(matches!(scanned, Err(Failure::NotFound)));
    assert!(matches!(indexed, Err(Failure::NotFound)));
    assert_eq!((scan_reads, index_reads), (2048, 0));
    println!("Absent registration state reads: {scan_reads} -> {index_reads}");

    let (scanned, scan_reads) = count_reads(|| scan(&pin, commit).unwrap());
    let (indexed, index_reads) = count_reads(|| pin.parent_status(commit).unwrap());
    assert_eq!(indexed, scanned);
    assert_eq!(indexed.registration.height, 1);
    assert_eq!(indexed.attempt, TrainingResult::Forfeited);
    assert_eq!((scan_reads, index_reads), (2049, 2));
    println!("Height-one registration state reads: {scan_reads} -> {index_reads}");
}

#[test]
fn parent_status_follows_replacement_and_repairs_the_index_on_restart() {
    struct NoDisk;
    impl capacity::Source for NoDisk {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(0)
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = node.tip().release;
    let model = node.env.store.read_manifest(genesis.point.model).unwrap();
    let edit = tiny_genesis::model_edit(&model, 0, 1.0, false);
    let (old, _) =
        tiny_genesis::register_for(&mut node, genesis.block_id, &key(), &edit, None, None);
    let old_commit = node.nodes[&old].state.registered[0].id;
    let table = ParameterTable::private_tiny();
    let node_genesis = node.genesis.clone();
    let preflight = || capacity::preflight_local(&dir.0, &node_genesis, &table, &NoDisk).unwrap();
    node.follow([]).unwrap();
    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.at().block_id, old);
    assert!(with_oracle(&pin, old_commit).unwrap().occupied());
    let old_snapshot = pin.snapshot();
    let old_at = pin.at();

    let common = genesis.block_id;
    let sibling = advance(&mut node, common, 1, 2);
    let (new, _) = tiny_genesis::register_for(&mut node, sibling, &key(), &edit, None, None);
    let new_commit = node.nodes[&new].state.registered[0].id;
    assert_ne!(old_commit, new_commit);
    assert!(matches!(
        with_oracle(&node.read(Select::Head).unwrap(), new_commit),
        Err(Failure::NotFound)
    ));
    assert!(!node.archive.registration_path(new).exists());
    // `preflight_local` measures a public open, which first writes the
    // genesis rules that a fixture open never wrote: exactly
    // GENESIS_RULES_BYTES in StagedPools on this zero-free volume. Seed them
    // as a public root holds them; the restart then needs no new disk.
    let unseeded = preflight();
    let unseeded_growth = unseeded
        .categories
        .iter()
        .filter(|(_, bytes)| bytes.additional_disk != 0)
        .map(|(category, bytes)| (*category, bytes.additional_disk))
        .collect::<Vec<_>>();
    assert_eq!(
        unseeded_growth,
        [(
            capacity::Category::StagedPools,
            crate::node::upgrade::GENESIS_RULES_BYTES as u128
        )]
    );
    let bundle = tiny_genesis::genesis(&table);
    let name: String = bundle
        .genesis
        .rules
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    std::fs::write(
        dir.0.join("upgrades").join(format!("41-{name}")),
        bundle.rules.encode_to_vec(),
    )
    .unwrap();
    let report = preflight();
    let growing = report
        .categories
        .iter()
        .filter(|(_, bytes)| bytes.additional_disk != 0)
        .map(|(category, bytes)| (*category, bytes.additional_disk))
        .collect::<Vec<_>>();
    assert_eq!(
        report.fit(),
        capacity::Fit::Fits,
        "{growing:?} {:?}",
        report.filesystems
    );
    let change = node.follow([]).unwrap();
    assert_eq!(change.detach, [old]);
    assert_eq!(change.attach, [sibling, new]);

    let check_replacement = |node: &Node| {
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().block_id, new);
        assert!(matches!(
            with_oracle(&pin, old_commit),
            Err(Failure::NotFound)
        ));
        assert!(with_oracle(&pin, new_commit).unwrap().occupied());
        for height in 0..=1 {
            let before = node.read(Select::Height(height)).unwrap();
            assert!(matches!(
                with_oracle(&before, new_commit),
                Err(Failure::NotFound)
            ));
        }
        assert!(matches!(
            node.read(Select::At(old_at)),
            Err(Failure::WrongBranch)
        ));
    };
    check_replacement(&node);
    assert!(matches!(
        node.read_on(old_snapshot, Select::Head),
        Err(Failure::WrongBranch)
    ));

    let path = node.archive.registration_path(new);
    let original = std::fs::read(&path).unwrap();
    let index_dir = path.parent().unwrap();
    assert_eq!(preflight().fit(), capacity::Fit::Fits);
    drop(node);
    std::fs::remove_dir_all(index_dir).unwrap();
    let report = preflight();
    assert!(matches!(report.admit(), Err(Failure::CapacityPending(_))));
    assert!(!index_dir.exists());
    let node = dir.current_node();
    check_replacement(&node);
    assert_eq!(std::fs::read(&path).unwrap(), original);

    drop(node);
    std::fs::write(&path, &original[..original.len() - 1]).unwrap();
    let report = preflight();
    assert!(report.categories[&capacity::Category::Staging].additional_disk > 0);
    assert!(matches!(report.admit(), Err(Failure::CapacityPending(_))));
    let mut node = dir.current_node();
    check_replacement(&node);
    assert_eq!(std::fs::read(&path).unwrap(), original);

    // A plausible index position still has to identify the checked block.
    let state = &node.nodes[&new].state;
    let mut wrong = state.release;
    wrong.block_id = old;
    node.registration_history
        .attach(wrong, state.registered.iter().map(|row| row.id));
    assert!(matches!(
        node.read(Select::Head).unwrap().parent_status(new_commit),
        Err(Failure::Unverified)
    ));
}

struct SwitchSupply {
    disk: u128,
    memory: u128,
}

impl capacity::Source for SwitchSupply {
    fn disk(&self, _: &Path) -> Option<u128> {
        Some(self.disk)
    }

    fn memory(&self) -> Option<u128> {
        Some(self.memory)
    }
}

fn switch_demand(node: &Node, candidate: Hash, common: u64) -> SwitchSupply {
    let unlimited = SwitchSupply {
        disk: u128::MAX,
        memory: u128::MAX,
    };
    let report = node
        .switch_capacity(
            &node.cursors[&candidate],
            node.nodes[&candidate].state.release,
            common,
            false,
            &unlimited,
        )
        .unwrap();
    SwitchSupply {
        disk: report
            .filesystems
            .iter()
            .map(|fs| fs.required)
            .max()
            .unwrap(),
        memory: report.additional_memory,
    }
}

fn check_switch_shortage(result: Result<Switch>, disk: u128, memory: u128) {
    let Err(Failure::CapacityPending(report)) = result else {
        panic!("expected switch capacity refusal, got {result:?}");
    };
    assert_eq!(report.memory_shortfall, Some(memory));
    assert_eq!(
        report
            .filesystems
            .iter()
            .filter_map(|fs| fs.shortfall)
            .max(),
        Some(disk)
    );
}

#[test]
fn replacement_disk_admission_preserves_registration_until_head() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let initial = node
        .env
        .store
        .read_manifest(node.tip().release.point.model)
        .unwrap();
    let edit = tiny_genesis::model_edit(&initial, 0, 1.0, false);
    let (old, _) = tiny_genesis::register_for(&mut node, genesis, &key(), &edit, None, None);
    let old_commit = node.nodes[&old].state.registered[0].id;
    node.follow([]).unwrap();

    let sibling = advance(&mut node, genesis, 1, 2);
    let (candidate, _) = tiny_genesis::register_for(&mut node, sibling, &key(), &edit, None, None);
    let new_commit = node.nodes[&candidate].state.registered[0].id;
    assert_ne!(old_commit, new_commit);
    let head = node.read(Select::Head).unwrap().snapshot();
    let checkpoint = node.checkpoint();
    let records = node.archive.last_record().unwrap();
    let index = node.archive.registration_path(candidate);
    let demand = switch_demand(&node, candidate, 0);
    let short = SwitchSupply {
        disk: demand.disk - 1,
        memory: u128::MAX,
    };
    check_switch_shortage(node.switch_with_capacity(candidate, None, &short), 1, 0);
    println!(
        "replacement disk {} / {} bytes; refused",
        short.disk, demand.disk
    );

    let pin = node.read(Select::Head).unwrap();
    assert_eq!(pin.snapshot(), head);
    assert_eq!(node.checkpoint(), checkpoint);
    assert_eq!(node.archive.last_record().unwrap(), records);
    assert!(!index.exists());
    assert!(with_oracle(&pin, old_commit).unwrap().occupied());
    assert!(matches!(
        with_oracle(&pin, new_commit),
        Err(Failure::NotFound)
    ));

    let exact = SwitchSupply {
        disk: demand.disk,
        memory: u128::MAX,
    };
    let change = node.switch_with_capacity(candidate, None, &exact).unwrap();
    assert_eq!(change.detach, [old]);
    assert_eq!(change.attach, [sibling, candidate]);
    assert_eq!(node.archive.last_record().unwrap(), records + 1);
    let index_bytes = std::fs::read(&index).unwrap();
    let check_replacement = |node: &Node| {
        let pin = node.read(Select::Head).unwrap();
        assert_eq!(pin.at().block_id, candidate);
        assert_eq!(node.checkpoint(), checkpoint);
        assert!(with_oracle(&pin, new_commit).unwrap().occupied());
        assert!(matches!(
            with_oracle(&pin, old_commit),
            Err(Failure::NotFound)
        ));
        assert_eq!(std::fs::read(&index).unwrap(), index_bytes);
    };
    check_replacement(&node);
    drop(node);
    check_replacement(&dir.current_node());
    println!(
        "old registration before Head; replacement at {} bytes and after restart",
        exact.disk
    );
}

#[test]
fn append_switch_admits_exact_and_larger_memory_and_disk() {
    let _work = crate::work::test_work();
    for extra in [0, 1] {
        let dir = Temp::new();
        let mut node = dir.current_node();
        let genesis = parent_id(&node);
        let first = advance(&mut node, genesis, 1, 1);
        node.follow([]).unwrap();
        let head = node.read(Select::Head).unwrap().snapshot();
        assert_eq!(head.head.block_id, first);
        let candidate = advance(&mut node, first, 2, 1);
        let records = node.archive.last_record().unwrap();
        let checkpoint = node.checkpoint();
        let demand = switch_demand(&node, candidate, head.head.height);
        let memory_short = SwitchSupply {
            disk: u128::MAX,
            memory: demand.memory - 1,
        };
        let disk_short = SwitchSupply {
            disk: demand.disk - 1,
            memory: u128::MAX,
        };
        check_switch_shortage(
            node.switch_with_capacity(candidate, None, &memory_short),
            0,
            1,
        );
        check_switch_shortage(
            node.switch_with_capacity(candidate, None, &disk_short),
            1,
            0,
        );
        assert_eq!(node.read(Select::Head).unwrap().snapshot(), head);
        assert_eq!(node.checkpoint(), checkpoint);
        assert_eq!(node.archive.last_record().unwrap(), records);
        assert_eq!(node.selected_order().unwrap().height(), head.head.height);

        let supply = SwitchSupply {
            disk: demand.disk + extra,
            memory: demand.memory + extra,
        };
        let change = node.switch_with_capacity(candidate, None, &supply).unwrap();
        println!(
            "append memory {}/{} bytes, disk {}/{} bytes; accepted +{extra} at memory {}, disk {}",
            memory_short.memory,
            demand.memory,
            disk_short.disk,
            demand.disk,
            supply.memory,
            supply.disk
        );
        assert!(change.detach.is_empty());
        assert_eq!(change.attach, [candidate]);
        assert_eq!(node.archive.last_record().unwrap(), records + 1);
        assert_eq!(node.checkpoint(), checkpoint);
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, candidate);
        assert_eq!(node.read_on(head, Select::Head).unwrap().at(), head.head);
        drop(node);
        let node = dir.current_node();
        assert_eq!(node.read(Select::Head).unwrap().at().block_id, candidate);
        assert_eq!(node.checkpoint(), checkpoint);
        assert_eq!(node.archive.last_record().unwrap(), records + 1);
    }
}
