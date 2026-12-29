use super::fixture_payment::{payment, payment_with_failed_transition};
use super::*;
use nacre_codec::Error;
use nacre_exam::{Fixture, ObjectKey};
use nacre_replay::{Stage, Traces, parse_hash};
use nacre_rules::ParameterTable;
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

fn traces() -> &'static Traces {
    static DATA: OnceLock<Traces> = OnceLock::new();
    DATA.get_or_init(|| Traces::load(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap())
}
#[derive(Clone)]
pub(in crate::node) struct Source;
impl CatalogSource for Source {
    fn fetch(&mut self, key: ObjectKey, max: usize) -> nacre_exam::Result<Option<Vec<u8>>> {
        Ok(tiny_genesis::objects()
            .get(key.kind.name(), &key.id)
            .map(|record| {
                assert!(record.wire().len() <= max);
                record.wire().to_vec()
            }))
    }
}

pub(in crate::node) struct Temp(pub(in crate::node) PathBuf);
impl Temp {
    pub(in crate::node) fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "nacre-node-{}-{}",
            std::process::id(),
            nacre_crypto::private_sample_word().unwrap()
        )))
    }
    fn node(&self) -> Coordinator<Source, Fixture> {
        Coordinator::fixture(
            &self.0,
            &traces().genesis().unwrap(),
            &ParameterTable::private_tiny(),
            Source,
            vec![],
        )
        .unwrap()
    }

    fn current_node(&self) -> Node {
        current_node_at(&self.0)
    }
}
fn current_node_at(path: &Path) -> Node {
    let table = ParameterTable::private_tiny();
    Coordinator::fixture(
        path,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        Source,
        vec![],
    )
    .unwrap()
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn founding_test_reserve_is_fixed_as_the_roster_grows() {
    use nacre_ledger::CoverageTest;
    use nacre_rules::{ParameterTable, SafetyMoney};

    let dir = Temp::new();
    let node = dir.current_node();
    let mut snapshot = (*node.tip()).clone();
    assert_eq!(stable::test_reserve(&snapshot), 0);

    let table = ParameterTable::founding(SafetyMoney::default()).unwrap();
    let terms = SettlementParameters::from_checked_table(&table.encode_to_vec()).unwrap();
    snapshot.rules = Arc::new(Rules {
        documents: None,
        order: OrderParameters::from_founding(&table).unwrap(),
        registrations: registration_parameters(&table, &terms).unwrap(),
        table,
        terms,
        limits: snapshot.rules.limits,
    });
    let mut ledger = snapshot.ledger.ledger().clone();
    let mut state = snapshot.ledger.state().clone();
    assert_eq!(stable::test_reserve(&snapshot), 4);
    for n in 1..=6 {
        ledger
            .fixture_append_test(CoverageTest {
                test: [n; 32],
                proof: nacre_codec::BoundedBytes::new(vec![1]).unwrap(),
                filing: [n + 10; 32],
                filed: u64::from(n),
                unsafe_on_arrival: false,
            })
            .unwrap();
        state.ledger = ledger.root();
        snapshot.release.point.height = u64::from(n);
        snapshot.ledger = SettledLedger::from_state(
            snapshot.release.point.height,
            0,
            state.clone(),
            ledger.clone(),
        )
        .unwrap();
        assert_eq!(snapshot.ledger.behavior().count, u64::from(n));
        assert_eq!(stable::test_reserve(&snapshot), 4);
    }
}

struct CapacityFixture {
    disk: Option<u128>,
    memory: Option<u128>,
}

impl capacity::Source for CapacityFixture {
    fn disk(&self, _: &Path) -> Option<u128> {
        self.disk
    }

    fn memory(&self) -> Option<u128> {
        self.memory
    }
}

fn fixed_capacity(disk: u128) -> Arc<dyn capacity::Source> {
    Arc::new(CapacityFixture {
        disk: Some(disk),
        memory: Some(u128::MAX),
    })
}

// These long fixtures create every destination on one temporary volume.
// Sample that volume once while continuing to exercise the real journal I/O.
fn single_volume_capacity(root: &Path) -> Arc<dyn capacity::Source> {
    struct SingleVolume(capacity::FilesystemCapacity);

    impl capacity::Source for SingleVolume {
        fn disk(&self, _: &Path) -> Option<u128> {
            None
        }

        fn filesystem(&self, _: &Path) -> Option<capacity::FilesystemCapacity> {
            Some(self.0.clone())
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }
    }

    Arc::new(SingleVolume(
        capacity::Source::filesystem(&capacity::Host, root).unwrap(),
    ))
}

fn archive_sizes(root: &Path) -> BTreeMap<std::path::PathBuf, u64> {
    fn visit(path: &Path, out: &mut BTreeMap<std::path::PathBuf, u64>) {
        for entry in std::fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(&entry.path(), out);
            } else {
                out.insert(entry.path(), entry.metadata().unwrap().len());
            }
        }
    }
    let mut files = BTreeMap::new();
    visit(root, &mut files);
    files
}

#[test]
fn preflight_precedes_cold_replay_and_branch_reselection() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let initial = parent_id(&node);
    let first = node
        .stage(ordinary(&node, initial, 1, &[]).unwrap())
        .unwrap();
    node.follow([]).unwrap();
    let sibling = node
        .stage(ordinary(&node, initial, 2, &[]).unwrap())
        .unwrap();
    let best = node
        .stage(ordinary(&node, sibling, 2, &[]).unwrap())
        .unwrap();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = fixed_capacity(0);
    let Err(Failure::CapacityPending(report)) = node.follow([]) else {
        panic!("the winning suffix must wait for capacity");
    };
    assert_eq!(report.fit(), capacity::Fit::Short);
    assert_eq!(parent_id(&node), first);
    assert_eq!(archive_sizes(&dir.0), before);
    node.env.capacity_source = fixed_capacity(u128::MAX);
    node.follow([]).unwrap();
    assert_eq!(parent_id(&node), best);
    drop(node);

    let before = archive_sizes(&dir.0);
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let stopped = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        |_, _| panic!("publisher called before preflight"),
        vec![],
        ArchiveAccess::Measured(
            Check::Sample,
            Arc::new(CapacityFixture {
                disk: Some(u128::MAX),
                memory: Some(0),
            }),
        ),
    );
    let Err(Failure::CapacityPending(report)) = stopped else {
        panic!("replay must wait for memory")
    };
    assert!(report.memory_shortfall.unwrap() > 0);
    assert_eq!(archive_sizes(&dir.0), before);
}

#[test]
fn preflight_reports_unknown_resources_and_blocks_checkpoint_export() {
    let dir = Temp::new();
    let mut node = dir.current_node();
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        disk: None,
        memory: None,
    });
    let Err(Failure::CapacityPending(report)) = node.export_checkpoint() else {
        panic!("unknown capacity must wait");
    };
    assert_eq!(report.fit(), capacity::Fit::Unknown);
    assert_eq!(report.available_memory, None);
    assert_eq!(report.memory_shortfall, None);
    assert!(
        report
            .filesystems
            .iter()
            .all(|fs| fs.available.is_none() && fs.shortfall.is_none())
    );
    assert_eq!(archive_sizes(&dir.0), before);
}

#[test]
fn writer_lock_precedes_catalog_reads() {
    let dir = Temp::new();
    let node = dir.current_node();
    let table = ParameterTable::private_tiny();
    let open = Coordinator::fixture(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        |_, _| panic!("catalog read while the directory has a writer"),
        vec![],
    );
    // A second writer is refused as busy before any catalog read (C22).
    assert!(matches!(open, Err(Failure::WriterBusy)));
    drop(node);
}

#[test]
fn win_archive_commit() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let scratch = Temp::new();
    let mut node = dir.current_node();
    let nested = dir.0.join("new-scratch");
    let existing = dir.0.join("existing-scratch");
    archive::private_dir(&existing).unwrap();
    for path in [&dir.0, &nested, &existing] {
        let opened = archive::with_inspection_model_dir(&dir.0, path, Ok);
        assert!(matches!(
            opened,
            Err(Failure::Invalid("inspection scratch directory"))
        ));
    }
    assert!(!nested.exists());
    assert_eq!(std::fs::read_dir(existing).unwrap().count(), 0);
    let model = archive::with_inspection_model_dir(&dir.0, &scratch.0, Ok).unwrap();
    assert_eq!(
        model.parent().unwrap().canonicalize().unwrap(),
        scratch.0.canonicalize().unwrap(),
    );
    assert!(model.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            model.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    #[cfg(windows)]
    archive::windows::Directory::open_private(&model).unwrap();

    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let open = || Coordinator::fixture(&dir.0, &bundle.genesis, &table, Source, vec![]);
    let busy = open();
    println!(
        "writer lease supply 0 while first owner is live: expected WriterBusy, observed {:?}",
        busy.as_ref().err()
    );
    assert!(matches!(busy, Err(Failure::WriterBusy)));

    let genesis = parent_id(&node);
    let first = advance(&mut node, genesis, 1, 1);
    node.follow([]).unwrap();
    let before = node.tip().release;
    let branch = advance(&mut node, genesis, 2, 2);
    drop(node);

    let mut node = open().unwrap();
    println!(
        "restart before Head record: expected {first:?}, observed {:?}",
        parent_id(&node)
    );
    assert_eq!(node.tip().release, before);
    assert_eq!(node.checkpoint(), (0, genesis));
    let change = node.follow([]).unwrap();
    assert_eq!(change.detach, [first]);
    assert_eq!(change.attach.len(), 2);
    assert_eq!(parent_id(&node), branch);
    let after = node.tip().release;
    let pin = node.checkpoint();
    drop(node);

    let reopened = open().unwrap();
    println!(
        "restart after Head record: expected {branch:?}, observed {:?}",
        parent_id(&reopened)
    );
    assert_eq!(reopened.tip().release, after);
    assert_eq!(reopened.checkpoint(), pin);
}

#[cfg(windows)]
#[test]
fn win_archive_commit_redo_branch_switch() {
    use nacre_host::windows::commit::{Barrier, Operation, Progress, PublishError};

    let _work = crate::work::test_work();
    let mode = std::env::var("NACRE_TEST_W08_PHASE").ok();
    let cold_root = mode.as_ref().map(|_| {
        PathBuf::from(std::env::var_os("NACRE_TEST_W08_ROOT").expect("NACRE_TEST_W08_ROOT"))
    });
    if mode.as_deref() == Some("verify") {
        let expected = parse_hash(
            &std::env::var("NACRE_TEST_W08_HEAD").expect("host-recorded NACRE_TEST_W08_HEAD"),
        )
        .unwrap();
        let root = cold_root.as_ref().unwrap();
        assert!(root.is_dir());
        for restart in 1..=2 {
            let node = current_node_at(root);
            assert_eq!(parent_id(&node), expected);
            println!("W08 VERIFIED {restart} {}", test_hex(expected));
        }
        return;
    }
    let seed = mode.is_some();
    let stop = if seed {
        assert_eq!(mode.as_deref(), Some("exercise"));
        let cut = std::env::var("NACRE_TEST_W08_CUT").expect("NACRE_TEST_W08_CUT");
        assert!(matches!(
            cut.as_str(),
            "before-intent" | "flushed-intent" | "renamed" | "flushed-completion" | "acknowledged"
        ));
        assert!(!cold_root.as_ref().unwrap().exists());
        Some(cut)
    } else {
        None
    };
    for (label, cut, redo, published) in [
        (
            "before-intent",
            Barrier::Before(Operation::WriteIntent),
            false,
            false,
        ),
        (
            "flushed-intent",
            Barrier::After(Operation::FlushIntent),
            true,
            false,
        ),
        ("renamed", Barrier::After(Operation::Rename), true, true),
        (
            "flushed-completion",
            Barrier::After(Operation::FlushCompletion),
            true,
            true,
        ),
        (
            "acknowledged",
            Barrier::After(Operation::MarkClean),
            true,
            true,
        ),
    ] {
        if stop.as_deref().is_some_and(|stop| stop != label) || !seed && label == "acknowledged" {
            continue;
        }
        let temporary = (!seed).then(Temp::new);
        let path = cold_root
            .as_ref()
            .or_else(|| temporary.as_ref().map(|dir| &dir.0))
            .unwrap();
        let mut node = current_node_at(path);
        let root = parent_id(&node);
        let first = advance(&mut node, root, 1, 0x31);
        node.follow([]).unwrap();
        let candidate = advance(&mut node, root, 2, 0x32);
        let expected_head = if redo { candidate } else { first };
        if seed && label == "acknowledged" {
            node.follow([]).unwrap();
            assert_eq!(parent_id(&node), candidate);
            archive_power_barrier(label, expected_head, first);
        }
        let chain = path.join("chain");
        assert!(chain.join("redo-00000000000000000000.nbe").is_dir());
        let next = node.archive.last_record().unwrap() + 1;
        // Windows publication order: the Head record is staged and
        // published, the index row is published, then the committed end; the
        // end's redo publication is the commit point. Cut there.
        archive::WINDOWS_BARRIERS.with_borrow_mut(|barriers| {
            *barriers = archive::WindowsBarriers {
                fail_on: Some((archive::inventory_end_name(), cut)),
                at_failure: seed.then(|| -> Box<dyn Fn()> {
                    Box::new(move || {
                        archive_power_barrier(label, expected_head, first);
                    })
                }),
                ..archive::WindowsBarriers::default()
            }
        });
        let failed = node.follow([]);
        archive::WINDOWS_BARRIERS.with_borrow_mut(std::mem::take);
        let Err(Failure::Io(error)) = failed else {
            panic!("Head record {next} at {cut:?}: {:?}", failed.err());
        };
        let error = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<PublishError>())
            .expect("committed-end publication error");
        let expected_progress = if published {
            Progress::Published
        } else {
            Progress::Unpublished
        };
        println!(
            "Head record {next} at {cut:?}: expected {expected_progress:?}/{redo}, observed {:?}/{}",
            error.progress, error.recovery_required
        );
        assert_eq!(
            (error.progress, error.recovery_required),
            (expected_progress, redo)
        );
        assert_eq!(parent_id(&node), first);
        drop(node);

        for restart in 1..=2 {
            let reopened = current_node_at(path);
            let observed = parent_id(&reopened);
            println!(
                "Head record {next} at {cut:?}, restart {restart}: expected {expected_head:?}, observed {observed:?}"
            );
            assert_eq!(observed, expected_head);
            assert_eq!(reopened.checkpoint(), (0, root));
        }
    }
}

#[cfg(windows)]
fn test_hex(id: Hash) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(windows)]
fn archive_power_barrier(label: &str, expected: Hash, acknowledged_before: Hash) -> ! {
    use std::io::Write;
    println!(
        "W08 BARRIER {label} EXPECT {} PRIOR_ACK {}",
        test_hex(expected),
        test_hex(acknowledged_before),
    );
    std::io::stdout().flush().unwrap();
    // The host cuts power after recording the line. Keep all process
    // handles live at the barrier until the host performs the cut.
    loop {
        std::thread::park();
    }
}

#[test]
fn original_catalog_survives_source_removal() {
    let dir = Temp::new();
    let node = dir.current_node();
    let release = node.tip().release;
    drop(node);

    let table = ParameterTable::private_tiny();
    let recovered = Coordinator::fixture(
        &dir.0,
        &tiny_genesis::genesis(&table).genesis,
        &table,
        |_, _| Ok(None),
        vec![],
    )
    .unwrap();
    assert_eq!(recovered.tip().release, release);
}

#[test]
fn missing_catalog_marker_preserves_established_originals() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let genesis = parent_id(&node);
    let id = advance(&mut node, genesis, 1, 1);
    node.follow([]).unwrap();
    let pin = node.checkpoint();
    let marker = dir.0.join("exam/length.v1");
    let objects = dir.0.join("exam/objects.v1");
    let length = std::fs::read(&marker).unwrap();
    let originals = std::fs::read(&objects).unwrap();
    assert!(!originals.is_empty());
    std::fs::remove_file(&marker).unwrap();
    // On Windows the marker's redo copy remains, which the Windows
    // publication order reads as a pending publication: `Pending` on both
    // platforms.
    let followed = node.follow([]);
    assert!(matches!(followed, Err(Failure::Pending)), "{followed:?}");
    drop(node);

    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let reopen = || Coordinator::fixture(&dir.0, &bundle.genesis, &table, |_, _| Ok(None), vec![]);
    #[cfg(not(windows))]
    {
        assert!(matches!(reopen(), Err(Failure::Pending)));
        assert_eq!(std::fs::read(&objects).unwrap(), originals);
        std::fs::write(&marker, &length).unwrap();
    }
    let opened = reopen().unwrap();
    assert_eq!(std::fs::read(&marker).unwrap(), length);
    assert_eq!(std::fs::read(&objects).unwrap(), originals);
    assert_eq!(opened.tip().release.block_id, id);
    assert_eq!(opened.checkpoint(), pin);
}

#[test]
fn genesis_definition_is_staged_only_by_the_writer() {
    let dir = Temp::new();
    let scratch = Temp::new();
    let table = ParameterTable::private_tiny();
    let bundle = tiny_genesis::genesis(&table);
    let genesis = &bundle.genesis;
    let open = |access| {
        Coordinator::open_staged(
            &dir.0,
            genesis,
            &table,
            Some(&bundle.rules),
            Source,
            None,
            upgrade::fixture_catalog,
            |source| {
                Catalog::stage_fixture(pins(genesis), genesis.network, genesis.zero_model, source)
            },
            vec![],
            access,
        )
    };
    let writer = open(ArchiveAccess::Write(Check::Sample)).unwrap();
    let release = writer.tip().release;
    drop(writer);
    let upgrades = dir.0.join("upgrades");
    let id: String = genesis
        .rules
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let definition = upgrades.join(format!("41-{id}"));
    assert_eq!(
        std::fs::read(&definition).unwrap(),
        bundle.rules.encode_to_vec()
    );
    let measure = |disk| {
        capacity::preflight_local(&dir.0, genesis, &table, fixed_capacity(disk).as_ref()).unwrap()
    };
    assert_eq!(measure(0).fit(), capacity::Fit::Fits);
    let mut damaged = bundle.rules.encode_to_vec();
    damaged[10] ^= 1;
    std::fs::write(&definition, &damaged).unwrap();
    let report = measure(u128::MAX);
    let required = report.filesystems.iter().map(|fs| fs.required).sum();
    let unit = capacity::Source::filesystem(&capacity::Host, &upgrades)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    assert_eq!(required, unit);
    let Err(Failure::CapacityPending(writer_report)) = open(ArchiveAccess::Measured(
        Check::Sample,
        fixed_capacity(required - unit),
    )) else {
        panic!("damaged public RuleSet must wait for its replacement");
    };
    assert_eq!(writer_report.filesystems[0].required, required);
    assert_eq!(std::fs::read(&definition).unwrap(), damaged);
    let writer = open(ArchiveAccess::Measured(
        Check::Sample,
        fixed_capacity(required),
    ))
    .unwrap();
    assert_eq!(writer.tip().release, release);
    assert_eq!(
        std::fs::read(&definition).unwrap(),
        bundle.rules.encode_to_vec()
    );
    drop(writer);

    std::fs::remove_file(definition).unwrap();
    std::fs::remove_dir_all(&upgrades).unwrap();

    let reader = open(ArchiveAccess::Inspect {
        scratch: &scratch.0,
        reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
    })
    .unwrap();
    assert_eq!(reader.tip().release, release);
    assert!(!upgrades.exists());
}

#[test]
fn detached_object_above_local_limit_stays_unstaged() {
    let dir = Temp::new();
    let node = dir.current_node();
    let bytes = vec![0; (2 << 20) + 1];
    let id = h(HashContext::UpgradeSpec, &bytes);
    assert!(matches!(
        node.stage_upgrade_object(43, id, &bytes),
        Err(Failure::Pending)
    ));
    assert_eq!(
        std::fs::read_dir(dir.0.join("upgrades")).unwrap().count(),
        0
    );
}

fn wire(stage: Stage, kind: &str, id: &Hash) -> Vec<u8> {
    traces().get(stage, kind, id).unwrap().wire().to_vec()
}
fn input(stage: Stage, height: u64, override_id: Option<Hash>) -> BlockInput {
    let b = traces().block(stage, height).unwrap();
    let header = wire(stage, "BlockHeader", &override_id.unwrap_or(b.id));
    let body = wire(
        stage,
        "BlockBody",
        &BlockHeader::decode_exact(&header).unwrap().body_id,
    );
    let mut payloads = BTreeMap::new();
    for payload in b.summary["inputs"]["payloads"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let id = parse_hash(payload.as_str().unwrap()).unwrap();
        payloads.insert(id, wire(stage, "EditPayload", &id));
    }
    BlockInput {
        header,
        body,
        payloads,
    }
}
fn mine(header: BlockHeader) -> Vec<u8> {
    assert_eq!(crate::work_key_height(header.height).unwrap(), 0);
    let key = header.genesis;
    crate::work::mine_for_test(header, &key).encode_to_vec()
}
#[test]
fn wrong_copy_of_height_one_body_is_pending() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let origin = node.tip().release.block_id;
    let original = payment(&node, origin, [0x81; 32], &[]).unwrap();
    let id = BlockHeader::decode_exact(&original.header).unwrap().id();
    let mut wrong = original.clone();
    wrong.body.push(0);
    assert!(matches!(node.stage(wrong), Err(Failure::Pending)));
    assert_eq!(node.tip().release.block_id, origin);
    assert_eq!(node.stage(original).unwrap(), id);
}

#[test]
fn registration_without_destination_is_skipped() {
    use nacre_rules::{admission::CommitmentCore, trials::hiding_preimage};

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let origin = node.tip().release.block_id;
    let order = node.prefix(origin).unwrap();
    let (_, start) = order.opening().unwrap();
    let mut block = payment(&node, origin, [0x81; 32], &[]).unwrap();
    let declaration = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert!(matches!(
        nacre_edit::Declaration::decode(&declaration, &node.env.rules.limits),
        Err(nacre_edit::Error::Invalid("declaration has no destination"))
    ));

    let (fee, bits) = node
        .env
        .rules
        .registrations
        .terms(start.context, 0, false)
        .unwrap();
    let mut core = CommitmentCore {
        context: start.context,
        rules: order.active().rules,
        pool: order.active().pool,
        author: SENDER,
        payer: SENDER,
        hidden: h(
            HashContext::CommitHide,
            &hiding_preimage(start.context, SENDER, [0; 32], [42; 32]),
        ),
        bounty: None,
        expected: None,
        declaration: &declaration,
        fee,
        stamp: 0,
    };
    let mut registration = loop {
        let wire = core.wire();
        if nacre_rules::admission::stamp_passes(&wire, bits) {
            break wire;
        }
        core.stamp += 1;
    };
    let auth = nacre_ledger::AuthorityContent {
        signer: nacre_ledger::Signer::Master,
        initial: Some(AuthRule::Single(Box::new(key().public_key().unwrap()))),
        proof: signature(net(), SigningPurpose::CommitSign, &registration),
    };
    registration.extend(
        auth.to_nbe(node.env.rules.terms.authority_policy().caps)
            .unwrap(),
    );
    registration.push(0);

    block.body[2] = 1;
    block.body.splice(3..3, registration);
    let mut header = BlockHeader::decode_exact(&block.header).unwrap();
    header.body_id = h(HashContext::BlockBody, &block.body);
    header.package_bytes = block.body.len() as u64;
    header.part_root = nacre_codec::merkle_root(&[&block.body]);
    block.header = mine(header);
    let id = node.stage(block).unwrap();
    assert!(node.nodes[&id].state.registered.is_empty());
}

#[test]
fn filing_proof_limits_precede_target_lookup() {
    let mut control = vec![2, 0];
    control.extend([42; 32]);
    body::Item {
        comparison: 1,
        position: 0,
        kind: 17,
        ordinal: 0,
        baseline: body::Score {
            value: 0,
            checks: nacre_codec::List::new(vec![]).unwrap(),
        },
        child: body::Score {
            value: 0,
            checks: nacre_codec::List::new(vec![]).unwrap(),
        },
        histories: Some([
            nacre_codec::List::new(vec![0; 64]).unwrap(),
            nacre_codec::List::new(vec![0; 64]).unwrap(),
        ]),
    }
    .encode(&mut control);
    nacre_codec::ListProof::new(0, u64::MAX, vec![[0; 32]; 64])
        .unwrap()
        .encode(&mut control);
    assert_eq!(control.len(), 2648);

    let dir = Temp::new();
    let mut node = tiny_genesis::node(&dir, &ParameterTable::private_tiny());
    let caps = node.env.rules.terms.authority_policy();
    let decode = |proof: &[u8]| {
        let tx = signed_at(net(), 117, 0, &[&[55][..], proof].concat());
        SignedTx::read(&mut Reader::new(&tx), caps).map(|_| ())
    };
    assert!(decode(&control).is_ok());
    // The maximal frame needs a count no item list can have (not a multiple
    // of the comparison rows), so 08 §6.5 decides it before any lookup.
    assert!(matches!(
        node.dispute([1; 32], &control),
        Err(Failure::Invalid("filing position"))
    ));
    let maximal = nacre_codec::ListProof::new(0, u64::MAX, vec![[0; 32]; 64])
        .unwrap()
        .encode_to_vec();
    // 08 §§5.1, 6.5: a path of the wrong depth for its count still frames.
    let mut deep = control.clone();
    let at = control.len() - maximal.len() + 2 + 8;
    deep[at..at + 8].copy_from_slice(&1544u64.to_le_bytes());
    assert!(decode(&deep).is_ok());
    let mut feasible = control[..control.len() - maximal.len()].to_vec();
    nacre_codec::ListProof::new(0, 1544, vec![[0; 32]; 11])
        .unwrap()
        .encode(&mut feasible);
    assert!(matches!(
        node.dispute([1; 32], &feasible),
        Err(Failure::Pending)
    ));
    let exact = include_bytes!("../../tests/fixtures/filing-sixteen-siblings.nbe");
    assert!(SignedTx::read(&mut Reader::new(exact), caps).is_err());
    let mut too_many = control.clone();
    too_many[599] = 65;
    let mut oversized = control;
    let baseline_checks = 34 + 15 + 8;
    oversized[baseline_checks] = 1;
    oversized.splice(baseline_checks + 1..baseline_checks + 1, [0; 8]);
    for invalid in [too_many, oversized] {
        assert!(decode(&invalid).is_err());
        assert!(matches!(
            node.dispute([1; 32], &invalid),
            Err(Failure::Invalid(_) | Failure::Encoding(_))
        ));
    }
}

#[test]
fn dispute_usage_replay_reports_work_error_and_inspection_is_unavailable() {
    let dir = Temp::new();
    let genesis = traces().genesis().unwrap();
    let table = ParameterTable::private_tiny();
    let clock = || 1;
    let open = || Coordinator::fixture_with_dispute_clock(&dir.0, &genesis, &table, Source, clock);
    let mut node = open().unwrap();
    let stage = Stage::MainOne;
    let landing = traces().height(stage);
    for height in 1..landing {
        node.stage(input(stage, height, None)).unwrap();
    }
    let row = traces().block(stage, landing).unwrap();
    let negative = &row.summary["negative"][5];
    let target = parse_hash(negative["block"].as_str().unwrap()).unwrap();
    let proof = wire(
        stage,
        "ItemDispute",
        &parse_hash(negative["proof"].as_str().unwrap()).unwrap(),
    );
    let peer = [1; 32];
    node.retain_sibling(input(stage, landing, Some(target)))
        .unwrap();
    assert!(node.dispute(peer, &proof).unwrap());
    let charged = node.dispute_usage(peer, target).unwrap();
    assert!(charged.peer > 0);
    assert_eq!(charged.peer, charged.target);
    assert!(matches!(open(), Err(Failure::WriterBusy)));
    let snapshot = dir.0.join("chain/dispute-usage.v1");
    let saved = std::fs::read(&snapshot).unwrap();
    drop(node);

    filing::FAIL_NEXT_CLAIM_WORK.set(true);
    let failed = open();
    assert!(!filing::FAIL_NEXT_CLAIM_WORK.replace(false));
    assert!(matches!(
        failed,
        Err(Failure::Score(nacre_scorer::Error::Overflow(
            "fixture dispute work"
        )))
    ));
    assert_eq!(std::fs::read(&snapshot).unwrap(), saved);

    let reopened = open().unwrap();
    assert_eq!(reopened.dispute_usage(peer, target).unwrap(), charged);
    assert_eq!(reopened.verdict(target, 0).unwrap().proof, proof);
    drop(reopened);

    let scratch = Temp::new();
    let mut inspected = Coordinator::fixture_with_access(
        &dir.0,
        &genesis,
        &table,
        Source,
        vec![],
        ArchiveAccess::Inspect {
            scratch: &scratch.0,
            reads: &mut crate::node::InspectionReadBudget::from_volume(&dir.0).unwrap(),
        },
    )
    .unwrap();
    assert_eq!(inspected.verdict(target, 0).unwrap().proof, proof);
    assert!(matches!(
        inspected.dispute_usage(peer, target),
        Err(Failure::Unsupported)
    ));
    assert!(matches!(
        inspected.meters.charge(peer, target, 1, 1),
        Err(Failure::Unverified)
    ));
    assert_eq!(std::fs::read(snapshot).unwrap(), saved);
}

#[test]
fn checked_drafts_and_durable_sibling_evidence() {
    use nacre_p2p::message::{MAX_INLINE, decode_sidecar, encode_sidecar};
    use nacre_p2p::{Channel, Inv, Net as PeerNet, Payload, SidecarMessage, gossip::gossip_id};

    let dir = Temp::new();
    let mut node = dir.node();
    let genesis = node.tip();
    let stage = Stage::MainOne;
    let landing = traces().height(stage);
    let tip = traces().height(Stage::MainTwo);
    let mut bad = input(stage, 1, None);
    let mut header = BlockHeader::decode_exact(&bad.header).unwrap();
    header.state = [0; 32];
    bad.header = mine(header);
    assert!(matches!(
        node.stage(bad),
        Err(Failure::Invalid("header commitments"))
    ));
    for n in 1..landing {
        node.stage(input(stage, n, None)).unwrap();
    }
    let mut missing = input(stage, landing, None);
    missing.payloads.clear();
    assert!(matches!(node.stage(missing), Err(Failure::Pending)));
    let mut wrong = input(stage, landing, None);
    let mut header = BlockHeader::decode_exact(&wrong.header).unwrap();
    wrong.body[38..46].copy_from_slice(&2u64.to_le_bytes());
    header.body_id = h(HashContext::BlockBody, &wrong.body);
    let payload = wrong.payloads.values().next().unwrap();
    header.part_root = nacre_codec::merkle_root(&[&[wrong.body.as_slice(), payload].concat()]);
    wrong.header = mine(header);
    assert!(matches!(
        node.stage(wrong),
        Err(Failure::Encoding(nacre_codec::Error::InvalidValue(
            "improvement trial"
        )))
    ));
    let row = traces().block(stage, landing).unwrap();
    let cases = &row.summary["negative"];
    let sibling = |n: usize| parse_hash(cases[n]["block"].as_str().unwrap()).unwrap();
    for n in 2..5 {
        assert!(node.stage(input(stage, landing, Some(sibling(n)))).is_err());
    }
    let false_block = input(stage, landing, Some(sibling(5)));
    let failure = node.stage(false_block.clone()).unwrap_err();
    assert!(matches!(failure, Failure::Mismatch(_)), "{failure:?}");
    let proof = |n: usize| {
        wire(
            stage,
            "ItemDispute",
            &parse_hash(cases[n]["proof"].as_str().unwrap()).unwrap(),
        )
    };
    let evidence = proof(5);
    assert_eq!(node.evidence().next().unwrap(), evidence);
    let net = PeerNet {
        network: traces().genesis().unwrap().network.id(),
        fork: 0,
    };
    let channel = Channel::new(format!("nacre/{}/0/disputes", net.network)).unwrap();
    let inv = Inv {
        net,
        kind: 70,
        id: gossip_id(net, 70, &evidence).unwrap(),
        length: evidence.len() as u64,
    };
    let payload = Payload::announce(&channel, inv, Some(&evidence), MAX_INLINE).unwrap();
    let raw = encode_sidecar(
        0,
        &SidecarMessage::Deliver {
            channel,
            from_peer: [1; 32],
            payload,
        },
    )
    .unwrap();
    let SidecarMessage::Deliver {
        from_peer, payload, ..
    } = decode_sidecar(&raw).unwrap().message
    else {
        panic!("expected disputed sibling evidence");
    };
    assert!(node.dispute(from_peer, payload.inline().unwrap()).unwrap());
    assert_eq!(node.stage(input(stage, landing, None)).unwrap(), sibling(6));
    let mut corrupt = proof(6);
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(node.dispute([1; 32], &corrupt).is_err());
    assert!(!node.dispute([1; 32], &proof(6)).unwrap());
    assert_eq!(node.tip().release, genesis.release);
    node.follow([]).unwrap();
    assert_eq!(node.tip().ledger.state().supply, 2_185_802);
    assert_eq!(
        node.tip().score_work,
        row.summary["scoring"]["total"].as_u64().unwrap() as u128
    );
    drop(node);
    let mut node = dir.node();
    assert!(matches!(node.stage(false_block), Err(Failure::Mismatch(_))));
    assert_eq!(node.evidence().next().unwrap(), proof(5));
    assert!(!node.verdict(sibling(6), 0).unwrap().upheld);
    for n in landing + 1..=tip {
        node.stage(input(Stage::MainTwo, n, None)).unwrap();
    }
    for n in landing..=tip {
        node.stage(input(Stage::Retry, n, None)).unwrap();
    }
    let switch = node.follow([]).unwrap();
    assert!((landing - 1..=landing).contains(&switch.common_height));
    let best = traces()
        .file(Stage::MainTwo)
        .tip()
        .min(traces().file(Stage::Retry).tip());
    assert_eq!(node.tip().release.block_id, best);
    assert_eq!(node.tip().chainwork, 288);
    assert_eq!(node.model().unwrap().release(), &node.tip().release);
}

use nacre_codec::VarU64;
use nacre_crypto::{HybridSecretKey, SigningPurpose};
use nacre_ledger::{
    Account, AuthRule, BlockContext, BlockKind, ExamSeal, HeightClose, LedgerKey, LedgerLeaf,
    Outcome, Proof, SignedTx, SigningContext,
};

type Node = Coordinator<Source, Fixture>;
const SENDER: Hash =
    *include_bytes!("../../../nacre-ledger/tests/fixtures/authority/a-account.bin");

fn key() -> HybridSecretKey {
    HybridSecretKey::from_seeds(&[1; 32], &[2; 32]).unwrap()
}
fn net() -> Net {
    Net::new(u32::from_le_bytes(*b"NT1\0"), 0).unwrap()
}

thread_local! {
    static FIXTURE_FUNDS: std::cell::Cell<u128> = const { std::cell::Cell::new(0) };
}

fn fixture_funds(amount: u128) -> impl Drop {
    struct Reset(u128);
    impl Drop for Reset {
        fn drop(&mut self) {
            FIXTURE_FUNDS.set(self.0);
        }
    }
    Reset(FIXTURE_FUNDS.replace(amount))
}

/// Seed the height-one fixture checkpoint on both staging and cold replay.
/// Descendants are then checked and recovered from their real journal records.
pub(super) fn apply_fixture_funds(parent: &mut SettledLedger) -> Result<()> {
    let amount = FIXTURE_FUNDS.get();
    if parent.height() == 1 && amount != 0 {
        let mut state = parent.state().clone();
        let mut ledger = parent.ledger().clone();
        let mut account = Account::with_balance(amount);
        account.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
        ledger.insert(
            LedgerKey::Account(SENDER),
            LedgerLeaf::Account(Box::new(account)),
        )?;
        state.ledger = ledger.root();
        state.supply += amount;
        *parent = SettledLedger::from_state(1, parent.improvements(), state, ledger)?;
    }
    Ok(())
}

thread_local! {
    static GENESIS_ALLOCATION: std::cell::Cell<Option<(Hash, u128)>> =
        const { std::cell::Cell::new(None) };
}

/// While the guard lives, every genesis this thread opens credits `amount`
/// to the unrevealed `account`. Test-only: a founding genesis holds no
/// balance (16 Founding catalog), so such a genesis is a separate test
/// definition whose state root, supply and ID differ from the founding
/// derivation.
pub(super) fn with_genesis_allocation(account: Hash, amount: u128) -> impl Drop {
    struct Reset(Option<(Hash, u128)>);
    impl Drop for Reset {
        fn drop(&mut self) {
            GENESIS_ALLOCATION.set(self.0);
        }
    }
    Reset(GENESIS_ALLOCATION.replace(Some((account, amount))))
}

/// The genesis state with this thread's test allocation and its ledger, if
/// an allocation is set.
pub(super) fn genesis_allocation(
    mut state: nacre_ledger::SettlementState,
) -> Result<(nacre_ledger::SettlementState, Option<nacre_ledger::Ledger>)> {
    let Some((account, amount)) = GENESIS_ALLOCATION.get() else {
        return Ok((state, None));
    };
    let mut ledger = nacre_ledger::Ledger::new();
    ledger.insert(
        LedgerKey::Account(account),
        LedgerLeaf::Account(Box::new(Account::with_balance(amount))),
    )?;
    state.ledger = ledger.root();
    state.supply = amount;
    Ok((state, Some(ledger)))
}

// These older tests inject a synthetic balance after height one.
fn funded(dir: &Temp) -> Node {
    fund(dir.node())
}
fn fund(node: Node) -> Node {
    fund_amount(node, 250_000_000)
}

fn fund_amount<S: CatalogSource + Clone>(
    mut node: Coordinator<S, Fixture>,
    funding: u128,
) -> Coordinator<S, Fixture> {
    let g = parent_id(&node);
    advance(&mut node, g, 1, 1);
    node.follow([]).unwrap();
    let mut ledger = node.tip().ledger.ledger().clone();
    let mut state = node.tip().ledger.state().clone();
    state.supply += funding;
    let mut body = Account::with_balance(funding);
    body.auth = Some(AuthRule::Single(Box::new(key().public_key().unwrap())));
    ledger
        .insert(
            LedgerKey::Account(SENDER),
            LedgerLeaf::Account(Box::new(body)),
        )
        .unwrap();
    state.ledger = ledger.root();
    let mut entry = node.nodes.remove(&node.tip().release.block_id).unwrap();
    let mut parent = Arc::unwrap_or_clone(entry.state);
    parent.ledger = SettledLedger::from_state(1, 0, state, ledger).unwrap();
    entry.state = Arc::new(parent);
    node.published.tip = entry.state.clone();
    node.nodes.insert(parent_id(&node), entry);
    node
}
fn parent_id<S: CatalogSource>(node: &Coordinator<S, Fixture>) -> Hash {
    node.tip().release.block_id
}

fn signature(net: Net, purpose: SigningPurpose, core: &[u8]) -> Proof {
    let ctx = SigningContext::from_core(net, purpose, purpose.signer_role(), core).unwrap();
    Proof::new(vec![key().sign(ctx.message()).unwrap()]).unwrap()
}
fn signed(nonce: u64, action: &[u8]) -> Vec<u8> {
    signed_at(net(), 80, nonce, action)
}
fn signed_at(domain: Net, expiry: u64, nonce: u64, action: &[u8]) -> Vec<u8> {
    signed_actions_at(domain, expiry, nonce, &[action])
}
fn signed_actions_at(domain: Net, expiry: u64, nonce: u64, actions: &[&[u8]]) -> Vec<u8> {
    signed_actions_at_with_limit(domain, expiry, nonce, actions, 500_000)
}
fn signed_actions_at_with_limit(
    domain: Net,
    expiry: u64,
    nonce: u64,
    actions: &[&[u8]],
    limit: u64,
) -> Vec<u8> {
    signed_actions_at_with_fee(domain, expiry, nonce, actions, limit, 1)
}

fn signed_actions_at_with_fee(
    domain: Net,
    expiry: u64,
    nonce: u64,
    actions: &[&[u8]],
    limit: u64,
    max_base_fee: u128,
) -> Vec<u8> {
    let mut core = vec![1, 0];
    domain.network_id().encode(&mut core);
    domain.fork_id().encode(&mut core);
    SENDER.encode(&mut core);
    0u16.encode(&mut core);
    nonce.encode(&mut core);
    core.extend([0, 0]);
    max_base_fee.encode(&mut core);
    0u128.encode(&mut core);
    limit.encode(&mut core);
    expiry.encode(&mut core);
    core.push(0);
    VarU64(actions.len() as u64).encode(&mut core);
    for action in actions {
        core.extend(*action);
    }
    core.push(0);
    let mut out = vec![1, 0];
    out.extend(&core);
    signature(domain, SigningPurpose::Tx, &core).encode(&mut out);
    out.push(0);
    out
}
fn seal(nonce: u64) -> Vec<u8> {
    let mut action = vec![56];
    ExamSeal {
        base: parse_hash(
            tiny_genesis::objects()
                .summary("pool")
                .unwrap()
                .as_str()
                .unwrap(),
        )
        .unwrap(),
        kind: 0,
        digest: [nonce as u8; 32],
        deposit: 17_000_000,
    }
    .encode(&mut action);
    signed(nonce, &action)
}

fn ordinary<S: CatalogSource + Clone>(
    node: &Coordinator<S, Fixture>,
    parent: Hash,
    producer: u8,
    transactions: &[Vec<u8>],
) -> Result<BlockInput> {
    payment(node, parent, [producer; 32], transactions)
}

#[path = "tests/suite/arithmetic_vectors.rs"]
mod arithmetic_vectors;
#[path = "tests/suite/clock_vectors.rs"]
mod clock_vectors;
#[path = "tests/suite/commitments.rs"]
mod commitments;
#[path = "tests/founding_delegation.rs"]
mod founding_delegation;
#[path = "tests/founding_evidence.rs"]
mod founding_evidence;
#[path = "tests/founding_frames.rs"]
mod founding_frames;
#[path = "tests/founding_mining.rs"]
mod founding_mining;
#[path = "tests/founding_network.rs"]
mod founding_network;
#[path = "tests/founding_page_landing.rs"]
mod founding_page_landing;
#[path = "tests/founding_page_limits.rs"]
mod founding_page_limits;
#[path = "tests/founding_pair.rs"]
mod founding_pair;
#[path = "tests/founding_roster.rs"]
mod founding_roster;
#[path = "tests/founding_text_policy.rs"]
mod founding_text_policy;
#[path = "tests/founding_upgrade.rs"]
mod founding_upgrade;
#[path = "tests/input_allocations.rs"]
pub(in crate::node) mod input_allocations;
#[path = "tests/parent_rate_terms.rs"]
mod parent_rate_terms;
#[path = "tests/parent_status.rs"]
mod parent_status;
#[path = "tests/pilot_template.rs"]
mod pilot_template;
#[path = "tests/pilot_views.rs"]
mod pilot_views;
#[path = "tests/suite/price_vectors.rs"]
mod price_vectors;
#[path = "tests/spill.rs"]
mod spill;
#[path = "tests/tiny_genesis.rs"]
mod tiny_genesis;
use spill::input_path;

fn advance<S: CatalogSource + Clone>(
    node: &mut Coordinator<S, Fixture>,
    mut id: Hash,
    last: u64,
    producer: u8,
) -> Hash {
    while node.nodes[&id].state.ledger.height() < last {
        id = node
            .stage(ordinary(node, id, producer, &[]).unwrap())
            .unwrap();
    }
    id
}

#[test]
fn history_index_finds_the_settled_receipt_of_each_profile() {
    use nacre_ledger::evidence::{SafetyOutcome, SafetyReceipt};
    let dir = Temp::new();
    let node = dir.node();
    let mut body = vec![9; 3];
    body.extend(seal(0));
    let legacy = nacre_ledger::AuthorityPolicy::default();
    let tx = SignedTx::read(&mut Reader::new(&body[3..]), legacy).unwrap();
    let receipt = Receipt {
        tx_id: tx.identity().0,
        outcome: Outcome::Success,
        units: 1_000,
        fee_burned: 1_000,
        tip: 0,
    };
    // The index takes the receipt root leaves the journal settled: Receipt
    // 2 under the founding profile, 78 bytes with an absent safety option or
    // 79 with the outcome of a completed 59, and Receipt 1 before.
    let plain = SafetyReceipt::ordinary(receipt.clone());
    let opened = SafetyReceipt {
        safety: Some(SafetyOutcome::FirstWin),
        ..plain.clone()
    };
    for (settled_bytes, length) in [
        (plain.encode_to_vec(), 78),
        (opened.encode_to_vec(), 79),
        (receipt.encode_to_vec(), 77),
    ] {
        assert_eq!(settled_bytes.len(), length);
        let mut hash = nacre_p2p::gossip::transport_hasher(57).unwrap();
        hash.update(&settled_bytes);
        let settled = hash.finalize();
        let rows = chain_history::transactions(
            &body,
            std::slice::from_ref(&tx),
            std::slice::from_ref(&receipt),
            vec![settled_bytes.clone()],
        )
        .unwrap();
        assert_eq!(*rows[0].receipt, *settled_bytes);
        let mut state = Snapshot::clone(&node.tip());
        state.history_transactions = rows;
        let height = state.release.point.height;
        let mut index = chain_history::Index::new([0; 32]);
        index.attach(&state);
        let found = index.matches(settled, height);
        assert!(
            found
                .iter()
                .any(|row| row.kind == HistoryKind::Receipt && row.index == 0),
            "{length}"
        );
        index.detach(&state);
        assert!(index.matches(settled, height).is_empty());
    }
}

#[test]
fn negative_receipt_seal_assignment_and_failed_attachment() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = fund(dir.current_node());
    let mut action = vec![0];
    [11u8; 32].encode(&mut action);
    [0u8; 32].encode(&mut action);
    1u128.encode(&mut action);
    let g = parent_id(&node);
    let raw = ordinary(&node, g, 1, &[signed(0, &action)]).unwrap();
    let mut corrupt = raw.clone();
    let mut header = BlockHeader::decode_exact(&corrupt.header).unwrap();
    header.receipt_root = [0; 32];
    corrupt.header = mine(header);
    assert!(matches!(
        node.stage(corrupt),
        Err(Failure::Invalid("header commitments"))
    ));
    let one = node.stage(raw).unwrap();
    assert_eq!(
        node.nodes[&one].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );
    let shared = advance(&mut node, one, 16, 1);
    let first = seal(1);
    let a = node
        .stage(ordinary(&node, shared, 1, std::slice::from_ref(&first)).unwrap())
        .unwrap();
    let tx_id = node.nodes[&a].state.receipts[0].tx_id;
    let end = advance(&mut node, a, 19, 1);
    node.follow([]).unwrap();
    let old = node.tip();
    assert_eq!(old.release.block_id, end);
    let queued = node.nodes[&a].state.ledger.ledger();
    assert_eq!(queued.next_trial_seals(), 1);
    let (assigned, until) = old.ledger.ledger().seal(&tx_id).unwrap().assigned.unwrap();
    assert_eq!((assigned.start, assigned.anchor, until), (18, a, 35));
    let b = advance(&mut node, shared, 20, 2);
    let pin = node.checkpoint();
    let path = input_path(&dir, &node, b);
    let saved = std::fs::read(&path).unwrap();
    let mut corrupted = saved.clone();
    let len = corrupted.len();
    corrupted[len - 2] ^= 1;
    std::fs::write(&path, corrupted).unwrap();
    assert!(matches!(node.retained_input(b), Err(Failure::Pending)));
    assert!(matches!(node.follow([]), Err(Failure::Pending)));
    assert!(Arc::ptr_eq(&old, &node.tip()));
    assert_eq!(pin, node.checkpoint());
    std::fs::write(path, saved).unwrap();
    let switch = node.follow([]).unwrap();
    assert_eq!(
        (
            switch.common_height,
            switch.detach.len(),
            switch.attach.len()
        ),
        (16, 3, 4)
    );
    assert_eq!(node.orphans(), [first]);
    assert!(node.tip().ledger.ledger().seal(&tx_id).is_none());
    assert_eq!(old.ledger.ledger().seal_principal().unwrap(), 17_000_000);
    assert_eq!(node.tip().release.block_id, b);
}

#[test]
fn long_ordinary_branch_and_checkpoint_restart() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let g = parent_id(&node);
    let tip = advance(&mut node, g, 515, 1);
    node.follow([]).unwrap();
    assert_eq!(node.checkpoint().0, 491);
    let export = node.export_checkpoint().unwrap();
    assert_eq!(node.cursors.len(), 1);
    assert_eq!(node.tip().chainwork, 515 * 8);
    drop(node);
    let node = dir.current_node();
    assert_eq!(parent_id(&node), tip);
    assert_eq!(node.export_checkpoint().unwrap(), export);
}

#[path = "tests/profile_bounty.rs"]
mod profile_bounty;
#[path = "tests/race.rs"]
mod race;

fn counted(bytes: &[u8], out: &mut Vec<u8>) {
    VarU64(bytes.len() as u64).encode(out);
    out.extend(bytes);
}

#[test]
fn fifth_exam_open_is_rejected_during_body_framing() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = fund(dir.current_node());
    let mut open = vec![57];
    open.extend([0; 97]); // Stale seal, salt, base and loss kind.
    1u16.encode(&mut open);
    open.extend([0; 5]); // Empty source strings.
    open.extend([0; 96]); // Source hashes.
    open.push(0); // Transform.
    for _ in 0..3 {
        open.extend([1, 0, 0]); // Empty versioned blobs.
    }
    let tokens = (16_000 - open.len() - 2 - 16) / 4;
    VarU64(tokens as u64).encode(&mut open);
    open.resize(open.len() + 4 * tokens, 0);
    17_000_000u128.encode(&mut open);
    assert!(open.len().abs_diff(16_000) < 4);

    let txs: Vec<_> = (0..5).map(|nonce| signed(nonce, &open)).collect();
    let first = ordinary(&node, parent_id(&node), 1, &[]).unwrap();
    let mut header = BlockHeader::decode_exact(&first.header).unwrap();
    let parent = node.tip();
    let limits = parent
        .rules
        .order
        .capacity()
        .wire_limits(parent.capacity.exponents(), []);
    for n in [4, 5] {
        let mut body = vec![6, 0, 0, n as u8];
        for tx in &txs[..n] {
            body.extend(tx);
        }
        body.extend([0; 3]);
        header.package_bytes = body.len() as u64;
        header.tx_count = n as u32;
        header.body_id = h(HashContext::BlockBody, &body);
        let framed = Body::read(&body, &header, &parent.rules, &BTreeMap::new(), limits, 1);
        if n == 4 {
            assert!(framed.is_ok());
        } else {
            assert!(matches!(
                framed,
                Err(Failure::Encoding(Error::InvalidValue("exam attempts")))
            ));
        }
    }
    let input = ordinary(&node, parent_id(&node), 1, &txs[..1]).unwrap();
    let opened = node.stage(input).unwrap();
    assert_eq!(
        node.nodes[&opened].state.receipts[0].outcome,
        Outcome::Reverted(0)
    );
}

#[test]
fn snapshot_needs_receipt_lookback_and_restores_eight_seals() {
    let _work = crate::work::test_work();
    use nacre_codec::{ListProof, merkle_root};
    let (a, b) = (Temp::new(), Temp::new());
    let mut origin = fund(a.current_node());
    let mut restored = fund(b.current_node());
    let prior = parent_id(&origin);
    let two = ordinary(&origin, prior, 1, &(0..4).map(seal).collect::<Vec<_>>()).unwrap();
    let id = origin.stage(two.clone()).unwrap();
    let three = ordinary(&origin, id, 1, &(4..8).map(seal).collect::<Vec<_>>()).unwrap();
    let end = origin.stage(three.clone()).unwrap();
    origin.follow([]).unwrap();

    let head = origin.tip();
    let state = head.ledger.state();
    let mut keys = vec![LedgerKey::Account(SENDER)];
    let maturity = u64::try_from(origin.env.rules.order.value(7, "Maturity")).unwrap();
    for height in 1..=3 {
        keys.push(LedgerKey::BlockFact { height });
        let unlock = height + maturity;
        let credit = LedgerKey::ImmatureCredit {
            unlock,
            account: [1; 32],
        };
        keys.push(credit.due_key(unlock).unwrap());
        keys.push(credit);
    }
    keys.sort_by_key(LedgerKey::state_key);
    let mut leaves = vec![1, 0];
    (keys.len() as u64).encode(&mut leaves);
    for key in keys {
        let value = head
            .ledger
            .ledger()
            .get(&key)
            .unwrap()
            .unwrap()
            .encode_for(&key)
            .unwrap();
        leaves.push(key.space());
        counted(&key.encode_to_vec()[1..], &mut leaves);
        counted(&value, &mut leaves);
    }
    let rules = origin.nodes[&end].header().unwrap().rules;
    let upgrade = UpgradeState::genesis(rules).encode_to_vec();
    let model = origin.model().unwrap().manifest().encode().unwrap();
    let parts = [leaves.as_slice(), &upgrade, &model];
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
    3u64.encode(&mut index);
    end.encode(&mut index);
    state.encode(&mut index);
    head.release.point.model.encode(&mut index);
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
    let mut wrong = page.clone();
    *wrong.last_mut().unwrap() ^= 1;
    assert!(
        restored
            .import_snapshot(&index, &[&wrong], &parts, [])
            .is_err()
    );
    assert!(matches!(
        restored.import_snapshot(&index, &[&page], &parts[..2], []),
        Err(Failure::Pending)
    ));
    let before = archive_sizes(&b.0);
    assert!(matches!(
        restored.import_snapshot(&index, &[&page], &parts, [two.clone()]),
        Err(Failure::Pending)
    ));
    assert_eq!(archive_sizes(&b.0), before);
    assert_eq!(parent_id(&restored), prior);
    let lookback = [two.clone(), two, three];
    let snapshot_bytes =
        (index.len() + page.len() + parts.iter().map(|p| p.len()).sum::<usize>()) as u128;
    restored.env.capacity_source = fixed_capacity(0);
    let Err(Failure::CapacityPending(report)) =
        restored.import_snapshot(&index, &[&page], &parts, lookback.clone())
    else {
        panic!("import must stop before staging lookback");
    };
    let expected = report.categories[&capacity::Category::Lookback].additional_disk;
    let required = report.filesystems[0].required;
    assert_eq!(report.filesystems[0].shortfall, Some(required));
    let unit = capacity::Source::filesystem(&capacity::Host, &b.0)
        .unwrap()
        .allocation_unit
        .unwrap()
        .get() as u128;
    assert_eq!(archive_sizes(&b.0), before);
    assert_eq!(parent_id(&restored), prior);
    restored.env.capacity_source = fixed_capacity(required - unit);
    let Err(Failure::CapacityPending(short)) =
        restored.import_snapshot(&index, &[&page], &parts, lookback.clone())
    else {
        panic!("one allocation unit short must wait for the whole import");
    };
    assert_eq!(short.filesystems[0].shortfall, Some(unit));
    assert_eq!(archive_sizes(&b.0), before);
    restored.env.capacity_source = fixed_capacity(required);
    let estimate = restored
        .snapshot_capacity(snapshot_bytes, &lookback)
        .unwrap();
    restored
        .import_snapshot(&index, &[&page], &parts, lookback)
        .unwrap();
    assert_eq!(restored.tip().receipts, head.receipts);
    assert_eq!(restored.published.pin, origin.published.pin);
    let written: u128 = archive_sizes(&b.0)
        .values()
        .map(|&n| u128::from(n))
        .sum::<u128>()
        - before.values().map(|&n| u128::from(n)).sum::<u128>();
    // Two distinct inputs and one Head each replace the committed end.
    let marker_writes = 3 * u128::from(before[&b.0.join("chain/committed-end")]);
    // On Windows each commit also charges the staged copies and redo
    // slots of its `commit-index` and `committed-end` replacements. Only the
    // index redo slots' growth stays on disk, so the plan covers the writes.
    if cfg!(windows) {
        assert!(
            written + marker_writes <= expected,
            "written {written} + markers {marker_writes} > planned {expected}"
        );
    } else {
        assert_eq!(written + marker_writes, expected);
    }
    assert_eq!(estimate.filesystems[0].additional, expected);
    assert_eq!(restored.tip().ledger.state(), state);
    assert_eq!(
        restored.tip().ledger.ledger().seal_principal().unwrap(),
        136_000_000
    );
    let next = ordinary(&origin, end, 1, &[seal(8)]).unwrap();
    let mut ids = Vec::new();
    for node in [&mut origin, &mut restored] {
        assert_eq!(node.tip().ledger.ledger().next_trial_seals(), 4);
        let id = node.stage(next.clone()).unwrap();
        let checked = &node.nodes[&id].state;
        assert_eq!(checked.ledger.ledger().next_trial_seals(), 1);
        assert_eq!(
            checked.ledger.ledger().seal_principal().unwrap(),
            153_000_000
        );
        ids.push(id);
    }
    assert_eq!(ids[0], ids[1]);
}

#[test]
fn signed_batch_bills_attempts_and_discards_partial_output() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = fund(dir.current_node());
    let account = [11u8; 32];
    let mut action = vec![1];
    [0u8; 32].encode(&mut action);
    action.push(2);
    account.encode(&mut action);
    200000u128.encode(&mut action);
    account.encode(&mut action);
    let root = parent_id(&node);
    let mut actions = action.clone();
    0u128.encode(&mut actions);
    let failed = signed(0, &actions);
    1u128.encode(&mut action);
    let success = signed(1, &action);
    let block = ordinary(&node, root, 1, &[failed.clone(), success.clone()]).unwrap();
    let mut other = block.clone();
    let at = 4 + failed.len() + success.len() - 3;
    other.body[at] ^= 1;
    let mut header = BlockHeader::decode_exact(&other.header).unwrap();
    header.body_id = h(HashContext::BlockBody, &other.body);
    other.header = mine(header);
    assert!(node.stage(other).is_err());
    assert_eq!(node.tip().ledger.state().supply, 250_100_000);
    let id = node.stage(block).unwrap();
    node.follow([]).unwrap();
    let head = node.tip();
    assert_eq!(head.release.block_id, id);
    let [first, second] = head.receipts.as_slice() else {
        panic!("two receipts")
    };
    assert_eq!(first.outcome, Outcome::Reverted(0));
    assert_eq!(second.outcome, Outcome::Success);
    assert_eq!(head.ledger.ledger().spendable(account).unwrap(), 200001);
    let write = |address| {
        head.ledger
            .ledger()
            .get(&LedgerKey::Account(address))
            .unwrap()
            .unwrap()
            .write_len() as u64
            * 64
    };
    let step = write(SENDER) + write(account);
    assert_eq!(first.units, 4000 + 16 * failed.len() as u64 + step);
    assert_eq!(second.units, 4000 + 16 * success.len() as u64 + 2 * step);
    assert_eq!(
        head.ledger.state().supply,
        250_200_000 - first.fee_burned - second.fee_burned
    );
}

#[path = "tests/upgrades.rs"]
mod upgrades;

#[path = "tests/bounties.rs"]
mod bounties;
#[path = "tests/conformance.rs"]
mod conformance;
#[path = "tests/exchange.rs"]
mod exchange;

#[test]
fn provider_dispute_replays_on_its_branch_and_rolls_back_on_reorg() {
    let dir = Temp::new();
    provider_dispute_archive(&dir);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn descriptor_shortage_in_provider_dispute_replay() {
    use crate::node::descriptor_tests::{at, check, child};

    let name = concat!(
        module_path!(),
        "::descriptor_shortage_in_provider_dispute_replay"
    );
    if !child(name.strip_prefix("nacre_order::").unwrap()) {
        return;
    }
    let dir = Temp::new();
    let head = provider_dispute_archive(&dir);
    let _funds = fixture_funds(500_000_000_000);
    let _work = crate::work::test_work();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table);
    for free in 0..=2 {
        let result = at("provider model read", free, || {
            Coordinator::fixture(&dir.0, &genesis.genesis, &table, Source, vec![])
        });
        if let Some(node) = check("provider model read", free, 1, result) {
            assert_eq!(node.tip().release.block_id, head);
        }
    }
}

fn provider_dispute_archive(dir: &Temp) -> Hash {
    use nacre_codec::{BoundedBytes, VarU64};
    use nacre_crypto::SigningMessage;
    use nacre_ledger::SignedTx;
    use nacre_scorer::cost::WorkCost;

    let _work = crate::work::test_work();
    let _funds = fixture_funds(500_000_000_000);
    let mut node = dir.current_node();
    let origin = parent_id(&node);
    let funded = advance(&mut node, origin, 1, 1);
    node.follow([]).unwrap();
    let terms = node.tip().rules.terms;
    let tip = node.tip();
    let domain = Net::new(tip.release.network.id(), tip.release.fork).unwrap();
    let object = |wire: &[u8], space| {
        let tx = SignedTx::read(&mut Reader::new(wire), terms.authority_policy()).unwrap();
        let mut bytes = h(HashContext::Tx, tx.core).to_vec();
        0u16.encode(&mut bytes);
        0u32.encode(&mut bytes);
        u8::encode(&space, &mut bytes);
        h(HashContext::ObjectId, &bytes)
    };
    let mut stake = vec![25, 1];
    let bond = 100_000_000_001u128;
    bond.encode(&mut stake);
    20u64.encode(&mut stake);
    let stake_tx = signed(0, &stake);
    let stake_id = object(&stake_tx, 8);
    let staked = node
        .stage(ordinary(&node, funded, 1, &[stake_tx]).unwrap())
        .unwrap();

    let provider = HybridSecretKey::from_seeds(&[5; 32], &[6; 32]).unwrap();
    let key = provider.public_key().unwrap().to_nbe();
    let peer_key = HybridSecretKey::from_seeds(&[7; 32], &[8; 32])
        .unwrap()
        .public_key()
        .unwrap()
        .to_nbe();
    let peer = &peer_key[peer_key.len() - 32..];
    let mut kem = [0u8; 1216];
    kem[0] = 9;
    kem[1184..].fill(17);
    let provider_key = BoundedBytes::<4096>::new(key.clone()).unwrap();
    let mut enroll = vec![51];
    enroll.extend(peer);
    kem.encode(&mut enroll);
    provider_key.encode(&mut enroll);
    stake_id.encode(&mut enroll);
    let enrolled = node
        .stage(ordinary(&node, staked, 1, &[signed(1, &enroll)]).unwrap())
        .unwrap();
    let release = node.nodes[&enrolled].state.release;
    let mut tab = vec![36];
    SENDER.encode(&mut tab);
    5_000_000u128.encode(&mut tab);
    40u64.encode(&mut tab);
    provider_key.encode(&mut tab);
    let tab_tx = signed(2, &tab);
    let tab_id = object(&tab_tx, 12);
    let anchor = node
        .stage(ordinary(&node, enrolled, 1, std::slice::from_ref(&tab_tx)).unwrap())
        .unwrap();
    let sibling = node
        .stage(ordinary(&node, enrolled, 2, &[tab_tx]).unwrap())
        .unwrap();
    assert_ne!(anchor, sibling);
    for id in [staked, enrolled, anchor, sibling] {
        assert_eq!(node.nodes[&id].state.receipts[0].outcome, Outcome::Success);
    }

    let mut identity = vec![1, 0];
    domain.network_id().encode(&mut identity);
    domain.fork_id().encode(&mut identity);
    let statement_domain = identity.clone();
    SENDER.encode(&mut identity);
    0u64.encode(&mut identity);
    let mut quote = identity.clone();
    quote.extend(peer);
    VarU64(1).encode(&mut quote);
    quote.extend(release.encode());
    1u128.encode(&mut quote);
    1u128.encode(&mut quote);
    64u32.encode(&mut quote);
    3u32.encode(&mut quote);
    0u32.encode(&mut quote);
    4u64.encode(&mut quote);

    let mut request = statement_domain;
    tab_id.encode(&mut request);
    1u64.encode(&mut request);
    SENDER.encode(&mut request);
    0u64.encode(&mut request);
    anchor.encode(&mut request);
    request.extend(release.encode());
    h(HashContext::ProviderQuote, &quote).encode(&mut request);
    VarU64(1).encode(&mut request);
    42u32.encode(&mut request);
    0u8.encode(&mut request);
    1u32.encode(&mut request);
    1u128.encode(&mut request);
    1u128.encode(&mut request);
    let mut output = vec![1];
    1u32.encode(&mut output); // The historical zero model predicts token 0.
    1u8.encode(&mut output);
    let request_id = h(HashContext::InferRequest, &request);
    let output_id = h(HashContext::InferOutput, &output);

    let mut receipt = identity;
    anchor.encode(&mut receipt);
    receipt.extend(release.encode());
    tab_id.encode(&mut receipt);
    1u64.encode(&mut receipt);
    request_id.encode(&mut receipt);
    output_id.encode(&mut receipt);
    1u32.encode(&mut receipt);
    1u32.encode(&mut receipt);
    for _ in 0..3 {
        1u128.encode(&mut receipt);
    }
    let sign = |purpose, raw: &[u8]| {
        let message = SigningMessage::from_core(domain, purpose, raw).unwrap();
        let witness = provider.sign(&message).unwrap();
        BoundedBytes::<8192>::new(witness.to_nbe().unwrap()).unwrap()
    };
    let mut dispute = vec![53];
    dispute.extend(&receipt);
    sign(SigningPurpose::ProviderResponse, &receipt).encode(&mut dispute);
    dispute.extend(request);
    dispute.extend(&quote);
    sign(SigningPurpose::ProviderAnnounce, &quote).encode(&mut dispute);
    dispute.extend(output);
    0u32.encode(&mut dispute);
    let transaction = signed_actions_at_with_limit(domain, 5, 3, &[&dispute], 1_000_000);
    let model = node.env.store.read_manifest(release.point.model).unwrap();
    let cost = WorkCost::new(model.config()).unwrap();
    let charge = cost.cold(model.stats().encoded_bytes).unwrap() + cost.prefix(1).unwrap();
    {
        let order = node.prefix(anchor).unwrap();
        let history = node.service_branch(&order);
        let prior = &node.nodes[&anchor].state;
        let context = BlockContext {
            net: domain,
            genesis: order.genesis_id(),
            parent: anchor,
            pool: order.active().pool,
            kind: BlockKind::Ordinary(attempt(domain, order.opening().unwrap().0)),
        };
        let tx = SignedTx::read(&mut Reader::new(&transaction), terms.authority_policy()).unwrap();
        // Start after earlier scoring work and price the same qualifying dispute at each boundary.
        let earlier = charge;
        for remaining in [charge - 1, charge, charge + 1] {
            let mut journal = prior.ledger.begin_height(&terms, context).unwrap();
            journal
                .include_transaction(&tx.request(domain, prior.ledger.state().base_rate))
                .unwrap();
            let mut scoring = bounty::Checks {
                env: &node.env,
                order: &order,
                budget: earlier + remaining,
                work: earlier,
                local: 0,
                local_failure: None,
            };
            let result = super::fixture_payment::execute_provider_dispute(
                &mut journal,
                &history,
                &mut scoring,
            );
            if remaining < charge {
                assert!(
                    matches!(
                        result,
                        Err(Failure::Encoding(Error::InvalidValue(
                            "provider dispute block score budget"
                        )))
                    ),
                    "{result:?}"
                );
                assert_eq!(scoring.work, earlier);
                assert!(journal.receipts().is_empty());
            } else {
                result.unwrap();
                assert_eq!(scoring.work, earlier + charge);
                assert_eq!(journal.receipts()[0].outcome, Outcome::Success);
            }
        }
    }
    let input = ordinary(&node, anchor, 1, std::slice::from_ref(&transaction)).unwrap();
    let header = BlockHeader::decode_exact(&input.header).unwrap();
    assert_eq!(header.item_count, 0);
    let order = node.history_containing(anchor, header.height - 1).unwrap();
    let (plan, _) = node
        .plan_stage_capacity(
            &node.nodes[&anchor].state,
            order,
            &header,
            &input,
            true,
            capacity::MemoryAllowance::new(Some(u128::MAX)),
        )
        .unwrap();
    let report = plan.report(node.env.capacity_source.as_ref()).unwrap();
    assert!(report.categories[&capacity::Category::CacheAndScales].additional_memory > 0);
    let needed = report.additional_memory
        + if node.cursors.contains_key(&anchor) {
            0
        } else {
            order.clone_capacity_bytes()
        };
    let before = archive_sizes(&dir.0);
    node.env.capacity_source = Arc::new(CapacityFixture {
        disk: Some(u128::MAX),
        memory: Some(needed - 1),
    });
    let short_input = input.clone();
    assert!(matches!(
        node.stage(short_input),
        Err(Failure::CapacityPending(_))
    ));
    assert_eq!(archive_sizes(&dir.0), before);

    node.env.capacity_source = Arc::new(CapacityFixture {
        disk: Some(u128::MAX),
        memory: Some(needed),
    });
    let (filed, usage) = input_allocations::measure_heap(|| node.stage(input));
    let filed = filed.unwrap();
    assert!(
        usage.peak <= needed,
        "{} bytes above entry, {} allowed",
        usage.peak,
        needed
    );
    node.env.capacity_source = fixed_capacity(u128::MAX);
    node.follow([]).unwrap();

    let mut id = SENDER.to_vec();
    stake_id.encode(&mut id);
    request_id.encode(&mut id);
    output_id.encode(&mut id);
    0u32.encode(&mut id);
    let verdict = LedgerKey::ProviderVerdict(h(HashContext::DisputeId, &id));
    let old = node.tip();
    assert_eq!(old.release.block_id, filed);
    assert_eq!(old.receipts[0].outcome, Outcome::Success);
    assert_eq!(old.score_work, charge);
    assert!(matches!(old.ledger.ledger().get(&verdict).unwrap(),
        Some(LedgerLeaf::ProviderVerdict(row)) if row.violation && row.burned == bond / 2 + 1));

    let reverted = node
        .stage(ordinary(&node, sibling, 2, &[transaction]).unwrap())
        .unwrap();
    let alternate = &node.nodes[&reverted].state;
    assert_eq!(alternate.score_work, 0);
    assert_eq!(alternate.receipts[0].outcome, Outcome::Reverted(0));
    let better = advance(&mut node, reverted, 6, 2);
    let change = node.follow([]).unwrap();
    assert!(change.detach.contains(&filed));
    assert_eq!(node.tip().release.block_id, better);
    assert!(node.tip().ledger.ledger().get(&verdict).unwrap().is_none());
    assert!(
        node.tip()
            .ledger
            .ledger()
            .get(&LedgerKey::Stake(stake_id))
            .unwrap()
            .is_some()
    );
    assert!(old.ledger.ledger().get(&verdict).unwrap().is_some());
    better
}

#[test]
fn kem_discovery_uses_selected_tip_and_retains_authenticated_conflicts() {
    macro_rules! announcement {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../nacre-ledger/tests/fixtures/authority/kem-",
                $name,
                ".bin"
            ))
        };
    }

    let _work = crate::work::test_work();
    let dir = Temp::new();
    let mut node = dir.current_node();
    let pin = |node: &mut Node, height: u64, auth: Option<AuthRule>, epoch| {
        let mut tip = node.tip().as_ref().clone();
        let mut ledger = tip.ledger.ledger().clone();
        let mut state = tip.ledger.state().clone();
        let mut owner = Account::with_balance(1000);
        owner.auth = auth;
        owner.auth_epoch = epoch;
        if let Some(prior) = ledger.account(SENDER).unwrap() {
            state.supply -= prior.balance;
            ledger.update_account(SENDER, owner).unwrap();
        } else {
            ledger
                .insert(
                    LedgerKey::Account(SENDER),
                    LedgerLeaf::Account(Box::new(owner)),
                )
                .unwrap();
        }
        state.supply += 1000;
        state.ledger = ledger.root();
        tip.release.block_id[0] = tip.release.block_id[0].wrapping_add(1);
        tip.release.point.height = height;
        tip.ledger = SettledLedger::from_state(height, 0, state, ledger).unwrap();
        node.published.tip = Arc::new(tip);
    };
    let primary = AuthRule::Single(Box::new(key().public_key().unwrap()));
    let rotated = AuthRule::Single(Box::new(
        HybridSecretKey::from_seeds(&[3; 32], &[4; 32])
            .unwrap()
            .public_key()
            .unwrap(),
    ));

    pin(&mut node, 504, None, 7);
    assert!(
        node.accept_kem_announcement(announcement!("first-use"))
            .is_err()
    );
    pin(&mut node, 504, Some(primary.clone()), 7);
    assert!(
        node.accept_kem_announcement(announcement!("first-use"))
            .is_err()
    );
    assert!(
        node.accept_kem_announcement(announcement!("expired"))
            .is_err()
    );
    node.accept_kem_announcement(announcement!("primary"))
        .unwrap();
    node.accept_kem_announcement(announcement!("primary"))
        .unwrap();
    let expected = |raw: &[u8]| {
        Some(nacre_crypto::KemPublicKey::from_bytes(raw[50..1266].try_into().unwrap()).unwrap())
    };
    assert_eq!(
        node.discovered_kem_key(SENDER).unwrap(),
        expected(announcement!("primary"))
    );
    node.accept_kem_announcement(announcement!("conflict"))
        .unwrap();
    assert!(node.discovered_kem_key(SENDER).unwrap().is_none());
    pin(&mut node, 505, Some(primary.clone()), 7);
    assert!(node.discovered_kem_key(SENDER).unwrap().is_none());
    pin(&mut node, 504, Some(rotated.clone()), 7);
    node.accept_kem_announcement(announcement!("new-rule"))
        .unwrap();
    assert_eq!(
        node.discovered_kem_key(SENDER).unwrap(),
        expected(announcement!("new-rule"))
    );
    pin(&mut node, 504, Some(primary), 7);
    assert!(node.discovered_kem_key(SENDER).unwrap().is_none());
    pin(&mut node, 505, Some(rotated), 8);
    node.accept_kem_announcement(announcement!("new-epoch"))
        .unwrap();
    assert_eq!(
        node.discovered_kem_key(SENDER).unwrap(),
        expected(announcement!("new-epoch"))
    );
}

#[path = "tests/read.rs"]
pub(in crate::node) mod read;

#[path = "tests/finality.rs"]
mod finality;

#[path = "tests/suite.rs"]
mod suite;
#[path = "tests/suite/wire_vectors.rs"]
mod wire_vectors;

#[path = "tests/suite/network_grammar.rs"]
mod network_grammar;
