//! In-place verification of published genesis archives. Every case checks
//! that the read-only path leaves the published replica byte-for-byte and
//! inode-for-inode unchanged, including modification and change times.

use std::{
    collections::BTreeMap,
    error::Error,
    fs::{self, File},
    io::{BufWriter, Write},
    num::{NonZeroU64, NonZeroUsize},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use nacre_codec::{Encode, HashContext, h};
use nacre_exam::{Blob, CatalogPins, ObjectKey, ObjectKind, StagedObject};
use nacre_host::{Budget, Capacity, alloc::Scope};
use nacre_model::Profile;
use nacre_order::{Rejection, node::Failure};
use nacre_text::Tokenizer;

use super::super::tests::{Temp, catalog_fixture, definition_fixture, with_first_provenance};
use super::*;

#[derive(Debug, PartialEq, Eq)]
struct Node {
    directory: bool,
    length: u64,
    device: u64,
    inode: u64,
    mode: u32,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
    digest: Option<blake3::Hash>,
}

/// Every entry below `root`, including `root`, with its identity, size,
/// times and content digest.
fn tree(root: &Path) -> BTreeMap<PathBuf, Node> {
    let mut nodes = BTreeMap::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).unwrap();
        if metadata.is_dir() {
            for entry in fs::read_dir(&path).unwrap() {
                pending.push(entry.unwrap().path());
            }
        }
        let digest = metadata
            .is_file()
            .then(|| blake3::hash(&fs::read(&path).unwrap()));
        nodes.insert(
            path.strip_prefix(root).unwrap().to_path_buf(),
            Node {
                directory: metadata.is_dir(),
                length: metadata.len(),
                device: metadata.dev(),
                inode: metadata.ino(),
                mode: metadata.mode(),
                links: metadata.nlink(),
                modified: (metadata.mtime(), metadata.mtime_nsec()),
                changed: (metadata.ctime(), metadata.ctime_nsec()),
                digest,
            },
        );
    }
    nodes
}

/// Run one case on a replica and require it to leave every entry intact.
fn unchanged<T>(replica: &Path, label: &str, run: impl FnOnce() -> T) -> T {
    let before = tree(replica);
    let outcome = run();
    assert_eq!(tree(replica), before, "{label} wrote to the replica");
    outcome
}

fn unit(path: &Path) -> NonZeroU64 {
    publish::allocation_unit(&File::open(path).unwrap()).unwrap()
}

fn kind(error: &(dyn Error + 'static)) -> Option<io::ErrorKind> {
    error.downcast_ref::<io::Error>().map(io::Error::kind)
}

fn usage(path: &Path) -> (u64, u64) {
    let mut total = (0, 0);
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.path().symlink_metadata().unwrap();
        total.1 += 1;
        if metadata.is_dir() {
            let (bytes, entries) = usage(&entry.path());
            total = (total.0 + bytes, total.1 + entries);
        } else {
            total.0 += metadata.len();
        }
    }
    total
}

type Verified<'a> = Result<std::result::Result<CheckedArchive<'a>, Gap>>;

#[allow(clippy::too_many_arguments)]
fn verify<'a>(
    replica: &Path,
    archive: &Path,
    definition: &Definition<'_>,
    pins: &'a Pins<'a>,
    inventory: &'a [StagedObject],
    limits: Limits,
    host: &Budget,
    scratch: &Path,
) -> Verified<'a> {
    let definitions = replica.join("definition");
    let objects = replica.join("objects");
    verify_published(
        Retained {
            definitions: &Root::test_approved(&definitions),
            objects: &Root::test_approved(&objects),
            tokenizer_dir: &replica.join("tokenizer"),
            archive,
            definition_unit: unit(&definitions),
            catalog_unit: unit(&objects),
        },
        definition,
        pins,
        inventory,
        limits,
        host,
        scratch,
    )
}

fn checked<'a>(result: Verified<'a>, label: &str) -> CheckedArchive<'a> {
    match result {
        Ok(Ok(checked)) => {
            assert_eq!(checked.recovery(), None, "{label}");
            checked
        }
        Ok(Err(gap)) => panic!("{label}: unexpected gap {gap}"),
        Err(error) => panic!("{label}: {error}"),
    }
}

fn refused(result: Verified<'_>, label: &str) -> Box<dyn Error> {
    match result {
        Ok(Ok(_)) => panic!("{label}: accepted"),
        Ok(Err(gap)) => panic!("{label}: gap {gap} instead of a refusal"),
        Err(error) => error,
    }
}

fn gap(result: Verified<'_>, label: &str) -> Gap {
    match result {
        Ok(Ok(_)) => panic!("{label}: accepted"),
        Ok(Err(gap)) => gap,
        Err(error) => panic!("{label}: {error}"),
    }
}

/// Write `count` synthetic Blob frames whose payload lengths cycle through
/// `lengths`, then the committed marker. Returns the sorted inventory.
fn synthetic_pack(exam: &Path, lengths: &[u64], count: usize) -> Vec<StagedObject> {
    fs::create_dir_all(exam).unwrap();
    let mut file = BufWriter::new(File::create(exam.join("objects.v1")).unwrap());
    let mut inventory = Vec::with_capacity(count);
    let mut committed = 0u64;
    // A Blob wire is a version, a length prefix and the data. Keep each
    // synthetic object within the largest Blob encoding.
    let largest = ObjectKind::Blob.max_bytes() as u64 - 16;
    for index in 0..count {
        let target = lengths[index % lengths.len()].clamp(16, largest);
        let mut data = vec![0x5a; (target - 8) as usize];
        data[..8].copy_from_slice(&(index as u64).to_le_bytes());
        let wire = Blob {
            data: nacre_codec::BoundedBytes::new(data).unwrap(),
        }
        .encode_to_vec();
        let key = ObjectKey::from_wire(ObjectKind::Blob, &wire);
        let mut header = vec![key.kind as u8];
        key.id.encode(&mut header);
        (wire.len() as u64).encode(&mut header);
        file.write_all(&header).unwrap();
        file.write_all(&wire).unwrap();
        committed += (header.len() + wire.len()) as u64;
        inventory.push(StagedObject {
            key,
            bytes: wire.len() as u64,
            parts: (wire.len() as u64).div_ceil(PART_BYTES),
        });
    }
    file.into_inner().unwrap().sync_all().unwrap();
    fs::write(exam.join("length.v1"), committed.to_le_bytes()).unwrap();
    inventory.sort_unstable_by_key(|item| item.key);
    inventory
}

/// Scan one packed catalog as the in-place check does. Returns the peak
/// scoped heap and the bytes and files read.
fn measure_scan(exam: &Path, inventory: &[StagedObject]) -> (usize, Reads) {
    let committed = u64::from_le_bytes(
        fs::read(exam.join("length.v1")).unwrap()[..]
            .try_into()
            .unwrap(),
    );
    let mut file = File::open(exam.join("objects.v1")).unwrap();
    let slack = Reads {
        bytes: u64::MAX,
        files: u64::MAX,
    };
    let mut reads = slack;
    let mut plan = ArchivePlan::default();
    let mut inspect = Reads::default();
    let scope = Scope::new(usize::MAX);
    let result = scope.run(|| {
        scan_catalog(
            &mut file,
            committed,
            inventory,
            &mut reads,
            &mut plan,
            &mut inspect,
        )
        .map(|scan| scan.is_ok())
        .map_err(|error| error.to_string())
    });
    assert_eq!(result, Ok(true));
    assert_eq!(plan.packed.bytes, committed);
    (scope.peak(), slack.remaining(reads).unwrap())
}

pub(in super::super) fn test_published(d3: &Path, tokenizer: &Tokenizer) {
    let workspace = Temp::new();
    let private = |path: PathBuf| {
        rustix::fs::mkdir(&path, rustix::fs::Mode::RWXU).unwrap();
        path
    };
    let provenance = [b'p'; GENERATOR_DATA_BYTES];
    let catalog = with_first_provenance(catalog_fixture::packed(tokenizer, None), &provenance);
    let roster = catalog_fixture::inventory(&catalog.objects);
    let pool = ObjectKey::new(ObjectKind::Pool, catalog.commitments.pool());
    let suites = ObjectKey::new(ObjectKind::Suites, catalog.commitments.guards());
    let fixture = definition_fixture::Fixture::with_catalog(
        Profile::NacreTiny,
        &catalog.objects[&pool],
        &catalog.objects[&suites],
    );
    let network = definition_fixture::NETWORK;
    let time = definition_fixture::TIME;
    let reference = fixture.reference(network, time);
    let pins = reference.pins(fixture.profile);
    let documents = definition_fixture::files();
    let definition = definition_fixture::definition(fixture.profile, &documents);
    catalog::Reviewed::new(
        CatalogPins {
            pool: pool.id,
            suites: suites.id,
            tokenizer: tokenizer.id(),
        },
        &roster,
    )
    .unwrap();
    let host = Budget::new(|| {
        Ok(Capacity {
            parallelism: NonZeroUsize::MIN,
            available_bytes: nacre_host::available_memory()?,
            byte_limit: u64::MAX,
        })
    });
    let slack = Limits {
        definition: genesis::Bytes {
            input: u64::MAX,
            scratch: u64::MAX,
            output: u64::MAX,
        },
        read_bytes: u64::MAX,
        read_files: u64::MAX,
        copy_bytes: usize::MAX,
        record_bytes: u64::MAX,
        storage: StorageAllowance::UNLIMITED,
    };
    let prepare_replica = |name: &str| {
        let path = private(workspace.0.join(name));
        let objects = private(path.join("objects"));
        let definition = private(path.join("definition"));
        let tokenizer = private(path.join("tokenizer"));
        private(path.join("archive"));
        for (&name, bytes) in &fixture.raw {
            if !matches!(name, "pool.nbe" | "suites.nbe") {
                fs::write(definition.join(name), bytes).unwrap();
            }
        }
        for entry in ARTIFACTS {
            fs::copy(d3.join(entry.name), tokenizer.join(entry.name)).unwrap();
        }
        for (&key, raw) in &catalog.objects {
            fs::write(objects.join(DiskCatalog::relative_path(key)), raw).unwrap();
        }
        path
    };
    let a = prepare_replica("a");
    let b = prepare_replica("b");
    let side = private(workspace.0.join("side"));
    let scratch = private(workspace.0.join("scratch"));
    let clear_scratch = || {
        for entry in fs::read_dir(&scratch).unwrap() {
            fs::remove_dir_all(entry.unwrap().path()).unwrap();
        }
    };
    let publish = |replica: &Path| {
        let definitions = replica.join("definition");
        let objects = replica.join("objects");
        load(
            Retained {
                definitions: &Root::test_approved(&definitions),
                objects: &Root::test_approved(&objects),
                tokenizer_dir: &replica.join("tokenizer"),
                archive: &replica.join("archive"),
                definition_unit: unit(&definitions),
                catalog_unit: unit(&objects),
            },
            &definition,
            &pins,
            &roster,
            slack,
            &host,
        )
        .unwrap()
    };
    let published = publish(&a);
    drop(publish(&b));
    let archive = a.join("archive");
    let verify_with = |limits: Limits, host: &Budget| {
        verify(
            &a,
            &archive,
            &definition,
            &pins,
            &roster,
            limits,
            host,
            &scratch,
        )
    };
    let verify_a = |limits: Limits| verify_with(limits, &host);
    let mut layout: Vec<_> = tree(&archive)
        .into_iter()
        .map(|(path, node)| format!("{}:{}", path.display(), node.length))
        .collect();
    layout.sort();
    println!("Published archive layout: {}", layout.join(" "));

    // 1. In place, with zero bytes written anywhere in the replica.
    let before = tree(&a);
    let scope = Scope::new(usize::MAX);
    let first = checked(scope.run(|| verify_a(slack)), "in place");
    let verify_peak = scope.peak();
    assert_eq!(tree(&a), before, "the in-place check wrote to the replica");
    first.matches(&published).unwrap();
    assert_eq!(first.storage(), published.storage());
    let demand = first.reads;
    let (scratch_bytes, scratch_entries) = usage(&scratch);
    clear_scratch();
    let second = checked(
        verify(
            &b,
            &b.join("archive"),
            &definition,
            &pins,
            &roster,
            slack,
            &host,
            &scratch,
        ),
        "second replica",
    );
    let paired = reconcile(first, second).unwrap();
    assert_eq!(paired.recovery(), [None, None]);
    assert_eq!(paired.inventory(), roster);
    drop(paired);
    let scope = Scope::new(usize::MAX);
    drop(scope.run(|| publish(&a)));
    let load_peak = scope.peak();
    let before = tree(&a);
    println!(
        "In-place check: reads {demand:?}, peak scoped heap {verify_peak} bytes (recovery open {load_peak}), host admission {} bytes, inspection scratch {scratch_bytes} bytes / {scratch_entries} entries",
        published.host_bytes
    );

    // 2. Concurrent readers, a held writer lease, and a writer that takes
    //    the lease while the check runs.
    // Concurrent readers are separate processes with their own host
    // budgets. One budget reports busy while another thread measures it.
    let own_budget = || {
        Budget::new(|| {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: nacre_host::available_memory()?,
                byte_limit: u64::MAX,
            })
        })
    };
    std::thread::scope(|threads| {
        let readers: Vec<_> = (0..2)
            .map(|_| {
                threads.spawn(|| {
                    let budget = own_budget();
                    let checked = checked(verify_with(slack, &budget), "concurrent reader");
                    (checked.reads, checked.matches(&published).is_ok())
                })
            })
            .collect();
        for reader in readers {
            assert_eq!(reader.join().unwrap(), (demand, true));
        }
    });
    let writer = archive.join("chain/writer");
    let lease = File::options().write(true).open(&writer).unwrap();
    lease.try_lock().unwrap();
    checked(verify_a(slack), "held writer lease")
        .matches(&published)
        .unwrap();
    // A child another test forked keeps the open file description, and with
    // it the lock, until its exec.
    lease.unlock().unwrap();
    drop(lease);
    let taken = writer.clone();
    DURING_CHECK.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move || {
            let lease = File::options().write(true).open(&taken).unwrap();
            lease
                .try_lock()
                .expect("the check must not hold the writer lease");
        }))
    });
    checked(verify_a(slack), "writer takes the lease");
    assert_eq!(tree(&a), before, "readers wrote to the replica");

    // 3. A writer appends during the check: an uncommitted append leaves a
    //    consistent prefix, a commit or a replaced entry is a typed retry.
    let objects_file = archive.join("exam/objects.v1");
    let marker_file = archive.join("exam/length.v1");
    let rules_file = archive.join("upgrades").join(rule_file_name(&pins));
    let packed = fs::read(&objects_file).unwrap();
    let marker = fs::read(&marker_file).unwrap();
    let committed = packed.len() as u64;
    assert_eq!(marker, committed.to_le_bytes());
    let first_frame = 41 + u64::from_le_bytes(packed[33..41].try_into().unwrap()) as usize;
    let frame = packed[..first_frame].to_vec();
    let restore = || {
        let file = File::options().write(true).open(&objects_file).unwrap();
        file.set_len(committed).unwrap();
        drop(file);
        fs::write(&marker_file, &marker).unwrap();
    };
    let append = |commit: bool| {
        let (objects, marker, frame) = (objects_file.clone(), marker_file.clone(), frame.clone());
        move || {
            let mut file = File::options().append(true).open(&objects).unwrap();
            file.write_all(&frame).unwrap();
            if commit {
                let mut file = File::options().write(true).open(&marker).unwrap();
                file.write_all(&(committed + frame.len() as u64).to_le_bytes())
                    .unwrap();
            }
        }
    };
    DURING_CHECK.with_borrow_mut(|hook| *hook = Some(Box::new(append(false))));
    checked(verify_a(slack), "uncommitted append")
        .matches(&published)
        .unwrap();
    restore();
    DURING_CHECK.with_borrow_mut(|hook| *hook = Some(Box::new(append(true))));
    let error = refused(verify_a(slack), "committed append");
    assert_eq!(
        kind(error.as_ref()),
        Some(io::ErrorKind::WouldBlock),
        "{error}"
    );
    assert_eq!(error.to_string(), "genesis archive changed during check");
    // After the commit, the longer prefix checks in place.
    checked(verify_a(slack), "after the committed append")
        .matches(&published)
        .unwrap();
    restore();
    let (rules, copy) = (rules_file.clone(), side.join("rules"));
    DURING_CHECK.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move || {
            fs::copy(&rules, &copy).unwrap();
            fs::rename(&copy, &rules).unwrap();
        }))
    });
    let error = refused(verify_a(slack), "replaced RuleSet");
    assert_eq!(
        kind(error.as_ref()),
        Some(io::ErrorKind::WouldBlock),
        "{error}"
    );
    // A commit after the scan makes the replay read one more frame header
    // than its admitted ceiling. The meter stops it, and the final
    // observation reports a typed retry, not a capacity refusal.
    BEFORE_REPLAY.with_borrow_mut(|hook| *hook = Some(Box::new(append(true))));
    let error = refused(verify_a(slack), "commit before the replay");
    assert_eq!(
        kind(error.as_ref()),
        Some(io::ErrorKind::WouldBlock),
        "{error}"
    );
    restore();
    BEFORE_REPLAY.with_borrow_mut(|hook| *hook = Some(Box::new(append(false))));
    let appended = checked(verify_a(slack), "append before the replay");
    assert_eq!(appended.reads, demand, "append before the replay");
    appended.matches(&published).unwrap();
    restore();
    // A journal record that appears during the check is a typed retry.
    let record = archive.join("chain/00000000000000000001.nbe");
    let created = record.clone();
    DURING_CHECK.with_borrow_mut(|hook| {
        *hook = Some(Box::new(move || fs::write(&created, b"record").unwrap()))
    });
    let error = refused(verify_a(slack), "journal record during the check");
    assert_eq!(
        kind(error.as_ref()),
        Some(io::ErrorKind::WouldBlock),
        "{error}"
    );
    fs::remove_file(&record).unwrap();
    assert!(DURING_CHECK.with_borrow(Option::is_none));
    assert!(BEFORE_REPLAY.with_borrow(Option::is_none));

    let expect_gap = |label: &str, expected: Gap| {
        let found = gap(unchanged(&a, label, || verify_a(slack)), label);
        assert_eq!(found, expected, "{label}");
    };
    let set_aside = |path: &Path| {
        let saved = side.join("saved");
        fs::rename(path, &saved).unwrap();
        saved
    };

    // 4. Interrupted publication: each missing piece is a typed gap.
    for (label, path, expected) in [
        ("no journal", archive.join("chain"), Gap::Journal),
        (
            "no journal identity",
            archive.join("chain/00000000000000000000.nbe"),
            Gap::Journal,
        ),
        ("no writer lease file", writer.clone(), Gap::Journal),
        ("no upgrade store", archive.join("upgrades"), Gap::RuleSet),
        ("no retained RuleSet", rules_file.clone(), Gap::RuleSet),
        ("no packed catalog", archive.join("exam"), Gap::Catalog),
        ("no committed marker", marker_file.clone(), Gap::Catalog),
        ("no catalog objects", objects_file.clone(), Gap::Catalog),
        ("no model store", archive.join("model"), Gap::Layout),
        (
            "no model lock",
            archive.join("model/.write-lock"),
            Gap::Layout,
        ),
    ] {
        let saved = set_aside(&path);
        expect_gap(label, expected);
        fs::rename(saved, &path).unwrap();
    }
    for (label, path, expected) in [
        (
            "pending upgrade write",
            archive.join("upgrades/pending"),
            Gap::Layout,
        ),
        (
            "staged catalog entry",
            archive.join("exam/pending"),
            Gap::Layout,
        ),
        (
            "interrupted model write",
            archive.join("model/.staging/.tmp-interrupted"),
            Gap::Layout,
        ),
    ] {
        fs::write(&path, b"interrupted").unwrap();
        expect_gap(label, expected);
        fs::remove_file(&path).unwrap();
    }
    // The published model store holds exactly the genesis manifest its
    // writer stores. A missing, empty or damaged manifest is a gap: the
    // writer's open rewrites it. Any other manifest, chunk or segment entry
    // is refused, because no writer open removes it. Neither outcome
    // reaches the replay, so the inspection scratch stays empty.
    let model = archive.join("model");
    let manifest_name: String = published
        .definition
        .bundle
        .genesis
        .zero_model
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let manifest = model.join("manifests").join(&manifest_name);
    let intact = fs::read(&manifest).unwrap();
    clear_scratch();
    let no_replay = |label: &str| {
        assert_eq!(usage(&scratch), (0, 0), "{label} reached the replay");
    };
    let mut flipped = intact.clone();
    flipped[intact.len() / 2] ^= 1;
    for (label, bytes) in [
        ("damaged genesis model manifest", &flipped[..]),
        ("empty genesis model manifest", &[][..]),
        ("short genesis model manifest", &intact[..intact.len() - 1]),
        (
            "long genesis model manifest",
            &[&intact[..], &[0u8][..]].concat()[..],
        ),
    ] {
        fs::write(&manifest, bytes).unwrap();
        expect_gap(label, Gap::Layout);
        no_replay(label);
    }
    fs::remove_file(&manifest).unwrap();
    expect_gap("missing genesis model manifest", Gap::Layout);
    no_replay("missing genesis model manifest");
    // The writing recovery closes this gap: its open rewrites the manifest.
    fs::write(&manifest, &flipped).unwrap();
    drop(publish(&a));
    assert_eq!(
        fs::read(&manifest).unwrap(),
        intact,
        "the recovery kept a damaged manifest"
    );
    let other_manifest = {
        let mut name = manifest_name.into_bytes();
        name[0] = if name[0] == b'0' { b'1' } else { b'0' };
        String::from_utf8(name).unwrap()
    };
    for (label, path) in [
        (
            "other model manifest",
            model.join("manifests").join(other_manifest),
        ),
        ("unexpected model chunk", model.join("chunks/unexpected")),
        (
            "unexpected model segment",
            model.join("segments/unexpected"),
        ),
    ] {
        fs::write(&path, &intact).unwrap();
        let error = refused(unchanged(&a, label, || verify_a(slack)), label);
        assert_eq!(
            kind(error.as_ref()),
            Some(io::ErrorKind::InvalidData),
            "{label}: {error}"
        );
        assert_eq!(error.to_string(), "unexpected genesis model store entry");
        no_replay(label);
        fs::remove_file(path).unwrap();
    }
    let chunk_shard = model.join("chunks/00");
    fs::create_dir(&chunk_shard).unwrap();
    let error = refused(
        unchanged(&a, "unexpected model chunk shard", || verify_a(slack)),
        "unexpected model chunk shard",
    );
    assert_eq!(error.to_string(), "unexpected genesis model store entry");
    fs::remove_dir(chunk_shard).unwrap();
    checked(verify_a(slack), "restored model store")
        .matches(&published)
        .unwrap();
    clear_scratch();
    // A journal record keeps its existing refusal: the replay of records
    // is outside the metered open.
    fs::write(&record, b"record").unwrap();
    let error = refused(
        unchanged(&a, "journal record", || verify_a(slack)),
        "journal record",
    );
    assert_eq!(
        error.to_string(),
        "genesis journal contains a non-genesis entry"
    );
    fs::remove_file(&record).unwrap();
    // The marker commits only the first frame.
    fs::write(&marker_file, (first_frame as u64).to_le_bytes()).unwrap();
    expect_gap("committed prefix lacks objects", Gap::Unpacked);
    fs::write(&marker_file, (first_frame as u64 - 1).to_le_bytes()).unwrap();
    let error = refused(
        unchanged(&a, "marker inside a frame", || verify_a(slack)),
        "inside",
    );
    assert_eq!(error.to_string(), "invalid genesis packed frame length");
    restore();

    // 5. Torn final record: uncommitted bytes are a gap, a committed
    //    prefix longer than the file is refused.
    fs::write(&objects_file, [&packed[..], &frame[..20]].concat()).unwrap();
    expect_gap("torn uncommitted record", Gap::Tail);
    fs::write(&objects_file, &packed[..packed.len() - 1]).unwrap();
    let error = refused(
        unchanged(&a, "torn committed record", || verify_a(slack)),
        "torn",
    );
    assert_eq!(error.to_string(), "invalid genesis packed prefix");
    assert_eq!(kind(error.as_ref()), Some(io::ErrorKind::InvalidData));
    fs::write(&objects_file, &packed).unwrap();

    // 6. Interior damage is a gap, and a later authentic copy supersedes it.
    let mut damaged = packed.clone();
    damaged[41] ^= 1;
    fs::write(&objects_file, &damaged).unwrap();
    expect_gap("interior damage", Gap::Damaged);
    fs::write(&objects_file, [&damaged[..], &frame[..]].concat()).unwrap();
    fs::write(&marker_file, (committed + frame.len() as u64).to_le_bytes()).unwrap();
    let repaired = unchanged(&a, "repaired damage", || verify_a(slack));
    checked(repaired, "repaired damage")
        .matches(&published)
        .unwrap();
    fs::write(&objects_file, &packed).unwrap();
    restore();

    // 7. Wrong RuleSet, network and splits are typed refusals.
    let rules = fs::read(&rules_file).unwrap();
    let mut wrong = rules.clone();
    *wrong.last_mut().unwrap() ^= 1;
    for (label, raw) in [
        ("altered RuleSet", wrong),
        ("short RuleSet", rules[..rules.len() - 1].to_vec()),
        ("long RuleSet", [&rules[..], &[0]].concat()),
    ] {
        fs::write(&rules_file, raw).unwrap();
        let error = refused(unchanged(&a, label, || verify_a(slack)), label);
        assert_eq!(
            error.to_string(),
            "genesis retained RuleSet differs",
            "{label}"
        );
        assert_eq!(
            kind(error.as_ref()),
            Some(io::ErrorKind::InvalidData),
            "{label}"
        );
    }
    fs::write(&rules_file, &rules).unwrap();
    let mut fork = vec![1, 0];
    network.encode(&mut fork);
    0u32.encode(&mut fork);
    1u64.encode(&mut fork);
    [1u8; 32].encode(&mut fork);
    0u32.encode(&mut fork);
    let splits = [Rejection {
        activation: 1,
        parent: pins.genesis.id,
        proposal: [1; 32],
        artifact: None,
        digest: h(HashContext::ForkId, &fork),
    }];
    let split_definition = Definition {
        splits: Some(&splits),
        ..definition
    };
    let split_pins = Pins {
        splits: &splits,
        ..pins
    };
    let other_network = network + 1;
    let other = fixture.reference(other_network, time);
    let other_pins = Pins {
        network: other_network,
        ..other.pins(fixture.profile)
    };
    let other_definition = Definition {
        network: other_network,
        ..definition
    };
    for (label, definition, pins) in [
        ("other splits", &split_definition, &split_pins),
        ("other network", &other_definition, &other_pins),
    ] {
        let error = refused(
            unchanged(&a, label, || {
                verify(
                    &a, &archive, definition, pins, &roster, slack, &host, &scratch,
                )
            }),
            label,
        );
        assert!(
            matches!(
                error.downcast_ref::<Failure>(),
                Some(Failure::Invalid("archive network or split"))
            ),
            "{label}: {error}"
        );
    }

    // 7b. The complete identity record is compared. A record for two other
    //     splits can end with exactly the bytes the pinned record ends
    //     with: its last split repeats the genesis ID, the full-check flag
    //     and the pinned split. The tail comparison accepted it, and the
    //     coordinator accepts it as the record of its own splits.
    let genesis_id: [u8; 32] = pins.genesis.id;
    let genesis_block = &published.definition.bundle.genesis;
    let table = &published.definition.parameters;
    assert_eq!(genesis_block.hash(), genesis_id);
    let fork_of = |digest: &[u8; 32]| u32::from_le_bytes(digest[..4].try_into().unwrap());
    // The split digest exactly as `BlockHistory::with_rejections` derives it.
    let split = |old: u32,
                 used: &[u32],
                 activation: u64,
                 proposal: [u8; 32],
                 parent: [u8; 32],
                 artifact: Option<[u8; 32]>| {
        let digest = (0..=u32::MAX)
            .find_map(|counter| {
                let mut wire = vec![1, 0];
                network.encode(&mut wire);
                old.encode(&mut wire);
                activation.encode(&mut wire);
                proposal.encode(&mut wire);
                counter.encode(&mut wire);
                let digest = h(HashContext::ForkId, &wire);
                (!used.contains(&fork_of(&digest))).then_some(digest)
            })
            .unwrap();
        Rejection {
            activation,
            parent,
            proposal,
            artifact,
            digest,
        }
    };
    // The pinned split P. Its digest must start with the tag of a present
    // artifact, because the forged last split's tag falls on that byte.
    let mut pinned_split = (0u32..)
        .map(|tag| {
            let mut proposal = [3; 32];
            proposal[..4].copy_from_slice(&tag.to_le_bytes());
            split(0, &[0], 2, proposal, [0; 32], None)
        })
        .find(|split| split.digest[0] == 1)
        .unwrap();
    // The first split's artifact ends with the first genesis ID byte.
    let mut first_artifact = [9; 32];
    first_artifact[31] = genesis_id[0];
    let first = split(0, &[0], 1, [7; 32], genesis_id, Some(first_artifact));
    // The last split carries the rest of the genesis ID, the flag and P,
    // shifted by one byte.
    let activation = u64::from_le_bytes(genesis_id[1..9].try_into().unwrap());
    assert!(activation > first.activation);
    let mut proposal = [0; 32];
    proposal[..23].copy_from_slice(&genesis_id[9..]);
    proposal[23] = 1;
    proposal[24..].copy_from_slice(&pinned_split.activation.to_le_bytes());
    let mut artifact = [0; 32];
    artifact[..31].copy_from_slice(&pinned_split.digest[1..]);
    let old = fork_of(&first.digest);
    let last = split(
        old,
        &[0, old],
        activation,
        proposal,
        pinned_split.proposal,
        Some(artifact),
    );
    // P's parent is free at activation 2 and does not enter its digest.
    pinned_split.parent = last.digest;
    let forged =
        nacre_order::node::journal_identity(genesis_block, table, vec![first, last]).unwrap();
    let mut tail = Vec::new();
    genesis_id.encode(&mut tail);
    true.encode(&mut tail);
    pinned_split.activation.encode(&mut tail);
    pinned_split.proposal.encode(&mut tail);
    pinned_split.parent.encode(&mut tail);
    pinned_split.digest.encode(&mut tail);
    pinned_split.artifact.encode(&mut tail);
    assert!(forged.len() > tail.len() && forged.ends_with(&tail));
    let forged_splits = [pinned_split];
    let forged_definition = Definition {
        splits: Some(&forged_splits),
        ..definition
    };
    let forged_pins = Pins {
        splits: &forged_splits,
        ..pins
    };
    let identity_path = archive.join("chain/00000000000000000000.nbe");
    let identity = fs::read(&identity_path).unwrap();
    // The commit inventory is bound to the identity it names (spec 12 §2), so a
    // replaced identity comes with an inventory bound to it, as a journal
    // created with that identity has.
    let replace_identity = |raw: &[u8]| {
        nacre_order::node::fixture_bind_journal_inventory(&archive, raw).unwrap();
        let staged = side.join("identity");
        fs::write(&staged, raw).unwrap();
        fs::rename(&staged, &identity_path).unwrap();
    };
    let verify_forged = || {
        verify(
            &a,
            &archive,
            &forged_definition,
            &forged_pins,
            &roster,
            slack,
            &host,
            &scratch,
        )
    };
    replace_identity(&forged);
    let error = refused(
        unchanged(&a, "forged identity", verify_forged),
        "forged identity",
    );
    assert!(
        matches!(
            error.downcast_ref::<Failure>(),
            Some(Failure::Invalid("archive network or split"))
        ),
        "forged identity: {error}"
    );
    // The exact record for the pinned split checks in place.
    let exact =
        nacre_order::node::journal_identity(genesis_block, table, forged_splits.to_vec()).unwrap();
    assert_ne!(exact, forged);
    replace_identity(&exact);
    checked(
        unchanged(&a, "exact identity", verify_forged),
        "exact identity",
    );
    replace_identity(&identity);
    clear_scratch();

    // 8. Swapped archive roles are refused, and one archive cannot serve
    //    both replicas.
    let swap = |x: &Path, y: &Path| {
        let saved = side.join("swap");
        fs::rename(x, &saved).unwrap();
        fs::rename(y, x).unwrap();
        fs::rename(&saved, y).unwrap();
    };
    let identity_file = archive.join("chain/00000000000000000000.nbe");
    for (label, x, y, message) in [
        (
            "marker and objects swapped",
            &marker_file,
            &objects_file,
            "invalid genesis packed marker",
        ),
        (
            "identity and RuleSet swapped",
            &identity_file,
            &rules_file,
            "Invalid(\"archive network or split\")",
        ),
    ] {
        swap(x, y);
        let error = refused(unchanged(&a, label, || verify_a(slack)), label);
        assert_eq!(error.to_string(), message, "{label}");
        swap(x, y);
    }
    let shared = |replica: &Path| {
        verify(
            replica,
            &archive,
            &definition,
            &pins,
            &roster,
            slack,
            &host,
            &scratch,
        )
    };
    let error = reconcile(
        checked(shared(&a), "first"),
        checked(shared(&b), "shared archive"),
    )
    .err()
    .unwrap();
    assert_eq!(error.to_string(), "genesis retained root alias");
    clear_scratch();

    // 9. Budgets at limit - 1 / limit / limit + 1. Each refusal is typed and
    //    precedes any effect.
    let storage = published.storage().allowance;
    type Field = fn(&mut Limits) -> &mut u64;
    for (label, need, field) in [
        ("read bytes", demand.bytes, (|l| &mut l.read_bytes) as Field),
        ("read files", demand.files, |l| &mut l.read_files),
        ("storage bytes", storage.bytes, |l| &mut l.storage.bytes),
        ("storage entries", storage.entries, |l| {
            &mut l.storage.entries
        }),
    ] {
        for (offset, accepted) in [(-1, false), (0, true), (1, true)] {
            let mut limits = slack;
            *field(&mut limits) = need.checked_add_signed(offset).unwrap();
            let result = unchanged(&a, label, || verify_a(limits));
            if accepted {
                let checked = checked(result, label);
                assert_eq!(checked.reads, demand, "{label}");
                checked.matches(&published).unwrap();
            } else {
                let error = refused(result, label);
                assert_eq!(
                    kind(error.as_ref()),
                    Some(io::ErrorKind::StorageFull),
                    "{label}: {error}"
                );
                assert_eq!(error.to_string(), "local genesis dependency capacity");
            }
        }
    }
    let host_bytes = published.host_bytes;
    for (available, accepted) in [
        (host_bytes - 1, false),
        (host_bytes, true),
        (host_bytes + 1, true),
    ] {
        let limited = Budget::new(move || {
            Ok(Capacity {
                parallelism: NonZeroUsize::MIN,
                available_bytes: available,
                byte_limit: available,
            })
        });
        let result = unchanged(&a, "host memory", || verify_with(slack, &limited));
        if accepted {
            let checked = checked(result, "host memory");
            assert!(checked.memory.bytes() < available);
            checked.matches(&published).unwrap();
        } else {
            let error = refused(result, "host memory");
            assert!(
                matches!(
                    error.downcast_ref::<genesis::Error>(),
                    Some(genesis::Error::HostCapacity)
                ),
                "{error}"
            );
        }
    }
    // The replay meter itself at limit - 1 / limit / limit + 1. Its demand is
    // measured from the files: the identity with its commit inventory in one
    // read (spec 12 §2), the marker, every frame header and every latest copy
    // once.
    let mut frames = 0u64;
    let mut at = 0usize;
    while at < packed.len() {
        at += 41 + u64::from_le_bytes(packed[at + 33..at + 41].try_into().unwrap()) as usize;
        frames += 1;
    }
    assert_eq!(at, packed.len());
    let identity_bytes = identity.len() as u64;
    let inventory_bytes = ["committed-end", "commit-index"]
        .map(|name| {
            fs::metadata(archive.join("chain").join(name))
                .unwrap()
                .len()
        })
        .iter()
        .sum::<u64>();
    let replay = Reads {
        bytes: identity_bytes
            + inventory_bytes
            + 8
            + 41 * frames
            + roster.iter().map(|item| item.bytes).sum::<u64>(),
        files: 1 + 1 + frames + roster.len() as u64,
    };
    println!("Replay meter demand: {replay:?} ({frames} frames)");
    type Side = fn(&mut Reads) -> &mut u64;
    for (label, need, side) in [
        ("replay bytes", replay.bytes, (|r| &mut r.bytes) as Side),
        ("replay files", replay.files, |r| &mut r.files),
    ] {
        for (offset, accepted) in [(-1, false), (0, true), (1, true)] {
            let mut allowance = Reads {
                bytes: u64::MAX,
                files: u64::MAX,
            };
            *side(&mut allowance) = need.checked_add_signed(offset).unwrap();
            REPLAY_ALLOWANCE.set(Some(allowance));
            let result = unchanged(&a, label, || verify_a(slack));
            assert_eq!(REPLAY_ALLOWANCE.get(), None, "{label}");
            if accepted {
                let checked = checked(result, label);
                // Spent exactly the measured demand: no unused ceiling and
                // no read past it.
                assert_eq!(checked.reads, demand, "{label} {offset}");
                checked.matches(&published).unwrap();
            } else {
                let error = refused(result, label);
                assert_eq!(
                    kind(error.as_ref()),
                    Some(io::ErrorKind::StorageFull),
                    "{label}: {error}"
                );
                assert_eq!(error.to_string(), "local genesis dependency capacity");
            }
        }
    }
    clear_scratch();
    // Cumulative small operations: a check spends exactly its demand, so a
    // second check needs the same allowance again.
    let mut allowance = Reads {
        bytes: 2 * demand.bytes - 1,
        files: u64::MAX,
    };
    let limits = |reads: Reads| Limits {
        read_bytes: reads.bytes,
        read_files: reads.files,
        ..slack
    };
    let spent = checked(verify_a(limits(allowance)), "first of two").reads;
    allowance = allowance.remaining(spent).unwrap();
    let error = refused(verify_a(limits(allowance)), "second of two");
    assert_eq!(kind(error.as_ref()), Some(io::ErrorKind::StorageFull));
    allowance.bytes += 1;
    checked(
        verify_a(limits(allowance)),
        "second of two with one more byte",
    );
    clear_scratch();

    // 10. Memory and reads of the archive scan at tiny size and at a
    //     synthetic catalog 16 times larger.
    let exam = archive.join("exam");
    let (tiny_peak, tiny_reads) = measure_scan(&exam, &roster);
    let lengths: Vec<_> = roster.iter().map(|item| item.bytes).collect();
    let mut rows = vec![("tiny", roster.len(), tiny_peak, tiny_reads)];
    for (label, count) in [
        ("synthetic 1x", roster.len()),
        ("synthetic 16x", 16 * roster.len()),
    ] {
        let dir = side.join(label.replace(' ', "-"));
        let inventory = synthetic_pack(&dir, &lengths, count);
        let (peak, reads) = measure_scan(&dir, &inventory);
        rows.push((label, count, peak, reads));
        fs::remove_dir_all(&dir).unwrap();
    }
    for (label, objects, peak, reads) in &rows {
        println!(
            "Archive scan {label}: {objects} objects, peak scoped heap {peak} bytes, read {} bytes / {} files",
            reads.bytes, reads.files
        );
    }
    let (_, base_objects, base_peak, base_reads) = rows[1];
    let (_, large_objects, large_peak, large_reads) = rows[2];
    assert_eq!(large_objects, 16 * base_objects);
    // The only per-object state is two bits; no buffer follows file size.
    // Allow for the allocator's size class above the requested length.
    assert!(base_peak <= base_objects.div_ceil(4) + 4096, "{base_peak}");
    assert!(
        large_peak <= large_objects.div_ceil(4) + 4096,
        "{large_peak}"
    );
    assert_eq!(large_reads.files, 16 * base_reads.files);
    assert!(
        large_reads.bytes >= 15 * base_reads.bytes && large_reads.bytes <= 17 * base_reads.bytes
    );
    // Each case above compared identities and times around its check. The
    // test's own restorations leave the same names, lengths and contents.
    let content = |nodes: BTreeMap<PathBuf, Node>| -> Vec<_> {
        nodes
            .into_iter()
            .filter(|(_, node)| !node.directory)
            .map(|(path, node)| (path, node.length, node.digest))
            .collect()
    };
    assert_eq!(content(tree(&a)), content(before), "restored replica");
}
