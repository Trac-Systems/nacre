use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nacre_replay::{Archive, Stage, Traces, fixture_dir, parse_hash};
use nacre_store::{Error as StoreError, Patch, Store, zero_hash};
use sha2::{Digest, Sha256};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "nacre-replay-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn fixture_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

#[test]
fn authenticate_all_traces_and_install_patches() {
    let traces = Traces::load(fixture_root()).unwrap_or_else(|error| panic!("{error}"));
    let coverage = traces.coverage();
    let total: usize = coverage.values().sum();
    println!("authenticated records: {total}");
    let (records, kinds, distinct, headers, balances, ancestry, counts, tips) =
        match traces.archive() {
            Archive::First => (
                8721,
                65,
                8463,
                64,
                218,
                52,
                [7349, 306, 456, 610],
                [
                    "7b1fc522d2c41da758bffd36a04dc2a12cc76256d8ccb8cb28997d67492541a4",
                    "f7206ae2af858cd3cfbdeeee757631e3665eec0d553bd471ac124ad612ea1040",
                    "328be98418b5def81870b4a29c10006266ed5172169b915fe415ad59c399b130",
                    "090f03ce23475ab1b0e1b8c41e8c7b0c806fbe72eb4e70807226dccea6a43587",
                ],
            ),
            Archive::Current => (
                9016,
                64,
                8597,
                84,
                298,
                72,
                [7349, 444, 458, 765],
                [
                    "f8807b0bdb9498ba60cbb21cddb7e8288a04bd9054b3b0f99fd62f434b8c4938",
                    "482d3c64e4aba767c9cd2dc79eef2d1f48ff524dce5afef51ec4f1aabd8d5af8",
                    "18aa8fbff52d9967b723e48baba1a5924b46349a8797ea2b5784d8f19cb937ee",
                    "111625d2fee28fdc14ccbf85df44a87f699653985f04b14260ac995d9a7e4a87",
                ],
            ),
        };
    assert_eq!(total, records);
    assert_eq!(coverage.len(), kinds);
    let unique: BTreeSet<_> = Stage::ALL
        .into_iter()
        .flat_map(|stage| traces.file(stage).records())
        .map(|record| (record.kind(), record.id()))
        .collect();
    assert_eq!(unique.len(), distinct);
    assert_eq!(coverage["FormatDefinition"], 16);
    assert_eq!(coverage["BlockHeader"], headers);
    assert_eq!(coverage["Chunk"], 6);
    assert_eq!(coverage["ExamResult"], 6);
    assert_eq!(coverage["ItemDispute"], 6);
    for (stage, count) in Stage::ALL.into_iter().zip(counts) {
        assert_eq!(
            traces.file(stage).records().count(),
            count,
            "{}",
            stage.filename()
        );
    }
    assert_eq!(coverage["BalanceProof"], balances);
    assert_eq!(coverage["Ancestry"], ancestry);
    for (stage, expected) in Stage::ALL.into_iter().zip(tips) {
        assert_eq!(traces.file(stage).tip(), parse_hash(expected).unwrap());
        assert!(traces.block(stage, traces.height(stage) + 1).is_err());
        assert!(traces.block(stage, 0).is_err());
        for row in traces.file(stage).blocks() {
            let before = traces.manifest_at(stage, row.height - 1).unwrap();
            let after = traces.manifest_at(stage, row.height).unwrap();
            assert_eq!(row.model, after.model_hash());
            assert_eq!(row.improved(), !std::ptr::eq(before, after));
            assert_eq!(
                traces.release_at(stage, row.height - 1).unwrap().block_id,
                row.parent
            );
        }
    }

    for (kind, count) in &coverage {
        println!("{kind:20} {count:5}");
    }

    let genesis = traces.file(Stage::Genesis).tip();
    let decoded_genesis = traces.genesis().unwrap();
    let state = traces.initial_state().unwrap();
    assert_eq!(decoded_genesis.hash(), genesis);
    assert_eq!(state.hash(), decoded_genesis.initial_state);
    assert_eq!(state.ledger, [0; 32]);
    assert_eq!(state.minimum, 5_020_566);
    assert_eq!(state.base_rate, 1);
    let one = traces.file(Stage::MainOne).tip();
    let two = traces.file(Stage::MainTwo).tip();
    let retry = traces.file(Stage::Retry).tip();
    for stage in Stage::ALL {
        let origin = traces.get(stage, "Genesis", &genesis).unwrap();
        assert_eq!(origin.wire().len(), 274);
    }
    assert_eq!(
        traces
            .get(Stage::MainTwo, "BlockHeader", &one)
            .unwrap()
            .id(),
        one
    );
    assert!(traces.get(Stage::Retry, "BlockHeader", &one).is_err());
    assert!(traces.get(Stage::MainOne, "BlockHeader", &two).is_err());
    assert!(traces.get(Stage::MainTwo, "BlockHeader", &retry).is_err());
    assert!(traces.get(Stage::Genesis, "BlockHeader", &retry).is_err());
    assert!(traces.get(Stage::MainTwo, "BlockCore", &one).is_err());
    let main_two_chunk = traces.patch(Stage::MainTwo).unwrap().missing()[0];
    assert!(traces.get(Stage::Retry, "Chunk", &main_two_chunk).is_err());
    // Synthesize a full chunk and a short tail from the selected path without
    // introducing a serialized zero transfer object.
    for elements in [1, 16, 65536] {
        let digest = zero_hash(elements).unwrap();
        assert_eq!(
            traces.field(Stage::Genesis, digest, elements).unwrap(),
            vec![0; elements * 4]
        );
        assert!(traces.get(Stage::Genesis, "Chunk", &digest).is_err());
    }
    let zero = traces.manifest(Stage::Genesis).unwrap();
    let first = traces.manifest(Stage::MainOne).unwrap();
    assert_eq!(
        zero.model_hash(),
        parse_hash("9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f").unwrap()
    );
    assert_eq!(
        first.model_hash(),
        parse_hash("8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a").unwrap()
    );
    assert_eq!(first, traces.manifest(Stage::Retry).unwrap());
    assert_ne!(one, retry);
    let patch = traces.patch(Stage::MainOne).unwrap();
    assert_eq!(
        patch.missing(),
        [
            parse_hash("c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a").unwrap(),
            parse_hash("fe5c39b5b49c2addf66080dcec0e59a082418945928ba9abf0cc651314332a8f").unwrap(),
        ]
    );
    assert!(
        traces
            .chunk(Stage::MainOne, patch.missing()[0], 16)
            .is_err()
    );

    // Exercise the real persistent store in both directions on each edge. A
    // fresh store per direction makes reverse-patch transfers observable.
    for child in [Stage::MainOne, Stage::MainTwo, Stage::Retry] {
        let parent = child.parent().unwrap();
        let forward = traces.patch(child).unwrap();
        install(&traces, child, &forward);
        assert_eq!(forward.source().point.height, traces.height(child) - 1);
        assert_eq!(forward.target().point.height, traces.height(child));
        let reverse = Patch::build(
            *forward.target(),
            *forward.source(),
            &traces.manifest(child).unwrap(),
            traces.manifest(parent).unwrap(),
        )
        .unwrap();
        install(&traces, child, &reverse);
        if parent == Stage::Genesis {
            assert!(reverse.missing().is_empty());
            assert_eq!(reverse.raw_bytes(), 0);
        }
    }
}

fn install(traces: &Traces, branch: Stage, patch: &Patch) {
    let scratch = Scratch::new();
    // Let the store create its own directory. On Windows an elevated test
    // would otherwise own it as the Administrators group, which it refuses.
    let store = Store::open(scratch.0.join("store")).unwrap();
    let source_release = traces
        .release_at(branch, patch.source().point.height)
        .unwrap();
    let target_release = traces
        .release_at(branch, patch.target().point.height)
        .unwrap();
    let source_manifest = traces
        .manifest_at(branch, source_release.point.height)
        .unwrap();
    let target_manifest = traces
        .manifest_at(branch, target_release.point.height)
        .unwrap();
    for (&digest, &elements) in source_manifest.fields() {
        let data = traces.field(branch, digest, elements).unwrap();
        assert_eq!(store.put_field(&data).unwrap(), digest);
    }
    store
        .publish(&source_release, source_manifest, |release| {
            assert_eq!(*release, source_release);
            Ok(())
        })
        .unwrap();
    let verified = patch
        .verify(source_manifest, |a, b| {
            assert_eq!((*a, *b), (source_release, target_release));
            Ok(())
        })
        .unwrap();
    let mut fetched = Vec::new();
    store
        .install(&verified, |digest, elements| {
            fetched.push(digest);
            traces
                .chunk(branch, digest, elements)
                .map_err(|_| StoreError::Unavailable(digest))
        })
        .unwrap();
    assert_eq!(fetched, patch.missing());
    assert_eq!(store.current().unwrap(), Some(target_release));
    assert_eq!(
        store.read_manifest(target_release.point.model).unwrap(),
        *target_manifest
    );
    for (&digest, &elements) in target_manifest.fields() {
        assert_eq!(
            store.read_field(digest, elements).unwrap(),
            traces.field(branch, digest, elements).unwrap()
        );
        if digest == zero_hash(elements).unwrap() {
            assert!(!store.chunk_path(digest).exists());
        }
    }
}

// Synthetic invalid JSON with valid SHA-256 pins. These tests establish that
// every file is checked before any JSON is parsed, without relying on fixture
// presence or mutating the repository's trace files.
fn pinned_scratch() -> Scratch {
    let scratch = Scratch::new();
    let dir = fixture_dir(&scratch.0);
    fs::create_dir_all(&dir).unwrap();
    let bytes = b"not JSON";
    let digest = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut sums = String::new();
    for stage in Stage::ALL {
        fs::write(dir.join(stage.filename()), bytes).unwrap();
        use std::fmt::Write;
        writeln!(&mut sums, "{digest}  {}", stage.filename()).unwrap();
    }
    fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    scratch
}

#[test]
fn missing_files_are_errors_with_reproduction_command() {
    for stage in Stage::ALL {
        let scratch = pinned_scratch();
        fs::remove_file(fixture_dir(&scratch.0).join(stage.filename())).unwrap();
        let error = Traces::load(&scratch.0).unwrap_err().to_string();
        assert!(error.contains(stage.filename()), "{error}");
        assert!(error.contains("reference/py/make_traces.py"), "{error}");
    }
}

#[test]
fn stale_trace_is_rejected_before_parsing() {
    let scratch = pinned_scratch();
    fs::write(fixture_dir(&scratch.0).join("01-retry.json"), b"changed").unwrap();
    let error = Traces::load(&scratch.0).unwrap_err().to_string();
    assert!(error.contains("01-retry.json"), "{error}");
    assert!(error.contains("SHA-256 mismatch"), "{error}");
}

#[test]
fn source_revision_must_agree_with_the_pinned_genesis() {
    let scratch = Scratch::new();
    let dir = fixture_dir(&scratch.0);
    fs::create_dir_all(&dir).unwrap();
    let input = fixture_dir(fixture_root());
    for name in [Stage::Genesis.filename(), "SHA256SUMS"] {
        fs::copy(input.join(name), dir.join(name)).unwrap();
    }
    let revision = fs::read_to_string(input.join("SOURCE_REVISION")).unwrap();
    let wrong =
        if revision.trim() == "c7075513bac81226c5540477a9eedf60065c18ef60652a50eff4568b4bdcff72" {
            "561ede8f900a34b45d45d2a80701a8853ed9f18ebd65608f203cb9a8f60a4527"
        } else {
            "c7075513bac81226c5540477a9eedf60065c18ef60652a50eff4568b4bdcff72"
        };
    fs::write(dir.join("SOURCE_REVISION"), wrong).unwrap();
    let err = nacre_replay::fixture_genesis_objects(&scratch.0).unwrap_err();
    assert!(
        err.to_string()
            .contains("SOURCE_REVISION differs from genesis summary"),
        "{err}"
    );
}

#[test]
fn raw_definition_must_match_repository_bytes() {
    let scratch = Scratch::new();
    let trace_dir = fixture_dir(&scratch.0);
    fs::create_dir_all(&trace_dir).unwrap();
    for name in Stage::ALL
        .into_iter()
        .map(Stage::filename)
        .chain(["SHA256SUMS", "SOURCE_REVISION"])
    {
        let input = fixture_dir(fixture_root()).join(name);
        fs::copy(&input, trace_dir.join(name)).unwrap_or_else(|error| {
            panic!(
                "{}: {error}; run python reference/py/make_traces.py",
                input.display()
            )
        });
    }
    fs::create_dir_all(scratch.0.join("spec")).unwrap();
    fs::write(scratch.0.join("spec/README.md"), b"wrong definition bytes").unwrap();
    let error = Traces::load(&scratch.0).unwrap_err().to_string();
    assert!(error.contains("README.md"), "{error}");
    assert!(error.contains("raw definition differs"), "{error}");
}

#[test]
fn trace_size_limit_is_checked_before_parsing() {
    let scratch = pinned_scratch();
    let file = fs::OpenOptions::new()
        .write(true)
        .open(fixture_dir(&scratch.0).join("00-genesis.json"))
        .unwrap();
    file.set_len(nacre_replay::MAX_TRACE_BYTES as u64 + 1)
        .unwrap();
    let error = Traces::load(&scratch.0).unwrap_err().to_string();
    assert!(error.contains("size limit exceeded"), "{error}");
}

#[test]
fn repinned_intermediate_block_must_link_to_its_predecessor() {
    use std::fmt::Write;

    let scratch = Scratch::new();
    let mut pins = String::new();
    let dir = fixture_dir(fixture_root());
    fs::copy(
        dir.join("SOURCE_REVISION"),
        scratch.0.join("SOURCE_REVISION"),
    )
    .unwrap();
    let mut changed_height = None;
    for stage in Stage::ALL {
        let path = fixture_dir(fixture_root()).join(stage.filename());
        let mut bytes = fs::read(path).unwrap();
        if stage == Stage::MainTwo {
            let mut json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let rows = json["blocks"].as_array_mut().unwrap();
            changed_height = rows[4]["height"].as_u64();
            rows[4]["parent"] = rows[2]["block"].clone();
            bytes = serde_json::to_vec(&json).unwrap();
        }
        let name = stage.filename();
        fs::write(scratch.0.join(name), &bytes).unwrap();
        for byte in Sha256::digest(&bytes) {
            write!(&mut pins, "{byte:02x}").unwrap();
        }
        writeln!(&mut pins, "  {name}").unwrap();
    }
    fs::write(scratch.0.join("SHA256SUMS"), pins).unwrap();
    let error = Traces::load_from(fixture_root(), &scratch.0).unwrap_err();
    assert!(
        error.to_string().contains(&format!(
            "02.json: incorrect link at height {}",
            changed_height.unwrap()
        )),
        "{error}"
    );
}
