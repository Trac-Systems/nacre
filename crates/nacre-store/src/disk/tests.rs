use std::cell::RefCell;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};

use nacre_model::Config;

use super::*;
use crate::{CHUNK_ELEMENTS, Patch, Point};

#[derive(Default)]
struct Fault {
    after: Option<usize>,
    seen: Vec<String>,
    #[cfg(windows)]
    action: FaultAction,
}

#[cfg(windows)]
#[derive(Default)]
enum FaultAction {
    #[default]
    ReturnError,
    Exit,
    WaitForPowerCut,
}

thread_local! {
    static FAULT: RefCell<Option<Fault>> = const { RefCell::new(None) };
}

pub(super) fn step(name: &str) -> Result<()> {
    FAULT.with_borrow_mut(|fault| {
        if let Some(fault) = fault {
            fault.seen.push(name.to_owned());
            if fault.after == Some(fault.seen.len()) {
                #[cfg(windows)]
                match fault.action {
                    FaultAction::ReturnError => {}
                    FaultAction::Exit => {
                        println!("patch interrupted after step {} ({name})", fault.seen.len());
                        std::io::stdout().flush().unwrap();
                        std::process::exit(73);
                    }
                    FaultAction::WaitForPowerCut => {
                        println!("ARCHIVE CUT step {} ({name})", fault.seen.len());
                        wait_for_power_cut();
                    }
                }
                return Err(Error::Io(std::io::Error::other("injected interruption")));
            }
        }
        Ok(())
    })
}

fn trace<T>(after: Option<usize>, run: impl FnOnce() -> T) -> (T, Vec<String>) {
    FAULT.replace(Some(Fault {
        after,
        seen: Vec::new(),
        #[cfg(windows)]
        action: FaultAction::ReturnError,
    }));
    let result = run();
    (result, FAULT.take().unwrap().seen)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        #[cfg(not(windows))]
        let parent = std::env::temp_dir();
        #[cfg(windows)]
        let parent = std::env::var_os("NACRE_TEST_STORE_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        loop {
            let path = parent.join(format!(
                "nacre-segment-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            #[cfg(not(windows))]
            let created = fs::create_dir(&path);
            #[cfg(windows)]
            let created = {
                use nacre_host::windows::files::{Directory, Name};

                Directory::open(&parent)
                    .unwrap()
                    .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
                    .map(drop)
            };
            match created {
                Ok(()) => return Self(path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("{e}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn install_preflight_and_publish_require_disk_measurement() {
    let scratch = Scratch::new();
    let source = Store::open(scratch.0.join("source")).unwrap();
    let manifest = source
        .ingest(&Weights::zero(Config::nacre_tiny()).unwrap())
        .unwrap();
    let release = Release {
        network: nacre_codec::Network::Devnet,
        fork: 0,
        block_id: [0; 32],
        point: Point {
            height: 0,
            model: manifest.model_hash(),
        },
    };
    let target = Store::open(scratch.0.join("target")).unwrap();
    for (sample, errno) in [
        (
            (|_: &std::path::Path| Err(std::io::Error::from_raw_os_error(5).into()))
                as fn(&std::path::Path) -> Result<u128>,
            5,
        ),
        (|_| Err(std::io::Error::from_raw_os_error(13).into()), 13),
    ] {
        crate::capacity::with_disk_sample(sample, || {
            let preflight = target.preflight_install(&manifest);
            let publish = source.publish(&release, &manifest, |_| Ok(()));
            for error in [preflight.unwrap_err(), publish.unwrap_err()] {
                let Error::Io(error) = error else {
                    panic!("expected disk measurement error, got {error:?}");
                };
                assert_eq!(error.raw_os_error(), Some(errno));
            }
        });
        assert_eq!(source.current().unwrap(), None);
    }
    assert!(
        target
            .preflight_install(&manifest)
            .unwrap()
            .peak_extra_bytes()
            > 0
    );
    source.publish(&release, &manifest, |_| Ok(())).unwrap();
    assert_eq!(source.current().unwrap(), Some(release));
}

struct Versions {
    remote: Store,
    _scratch: Option<Scratch>,
    parent: Manifest,
    child: Manifest,
    forward: Patch,
    reverse: Patch,
}

impl Versions {
    fn new() -> Self {
        let scratch = Scratch::new();
        let remote = Store::open(&scratch.0).unwrap();
        Self::build(remote, Some(scratch))
    }

    fn build(remote: Store, scratch: Option<Scratch>) -> Self {
        let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
        let embed = weights.tensor_mut("embed_tokens.weight").unwrap();
        embed[0] = 0.25;
        embed[CHUNK_ELEMENTS] = -0.5;
        let parent = remote.ingest(&weights).unwrap();
        weights.tensor_mut("embed_tokens.weight").unwrap()[0] = 1.0;
        weights.tensor_mut("norm.weight").unwrap()[0] = 2.0;
        let child = remote.ingest(&weights).unwrap();
        let release = |manifest: &Manifest, height| Release {
            network: nacre_codec::Network::Devnet,
            fork: 0,
            block_id: [height as u8; 32],
            point: Point {
                height,
                model: manifest.model_hash(),
            },
        };
        let a = release(&parent, 0);
        let b = release(&child, 1);
        let forward = Patch::build(a, b, &parent, child.clone()).unwrap();
        let reverse = Patch::build(b, a, &child, parent.clone()).unwrap();
        Self {
            remote,
            _scratch: scratch,
            parent,
            child,
            forward,
            reverse,
        }
    }

    fn receiver(&self, path: &Path) -> Store {
        let store = Store::open(path).unwrap();
        for (&digest, &length) in self.parent.fields() {
            let bytes = self.remote.read_field(digest, length).unwrap();
            store.put_field(&bytes).unwrap();
        }
        store
            .publish(self.forward.source(), &self.parent, |_| Ok(()))
            .unwrap();
        store
    }

    fn install(&self, store: &Store) -> Result<()> {
        let patch = self.forward.verify(&self.parent, |_, _| Ok(()))?;
        store.install(&patch, |digest, length| {
            self.remote.transfer_chunk(digest, length)
        })
    }

    fn rollback(&self, store: &Store) -> Result<()> {
        let patch = self.reverse.verify(&self.child, |_, _| Ok(()))?;
        store.install(&patch, |_, _| panic!("rollback fetched a retained field"))
    }

    fn check(&self, store: &Store, release: &Release, manifest: &Manifest) {
        let pin = store.pin(release, |_| Ok(())).unwrap();
        assert_eq!(pin.manifest(), manifest);
        assert_eq!(
            fs::read(store.manifest_path(release.point.model)).unwrap(),
            manifest.encode().unwrap()
        );
        for (&digest, &length) in manifest.fields() {
            assert_eq!(
                store.read_field(digest, length).unwrap(),
                self.remote.read_field(digest, length).unwrap()
            );
        }
    }
}

#[test]
fn stored_manifest_declared_length_boundary_stops_before_reading() {
    struct Probe<'a>(&'a Cell<bool>);
    impl Read for Probe<'_> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.set(true);
            Err(io::Error::other("end of synthetic manifest"))
        }
    }
    let limit = crate::MAX_MANIFEST_BYTES;
    for (size, expected) in [(limit - 1, true), (limit, true), (limit + 1, false)] {
        let read = Cell::new(false);
        let result = Manifest::read_stored(Probe(&read), size);
        let observed = read.get();
        println!("manifest size={size} bytes expected read={expected} observed={observed}");
        assert_eq!(observed, expected);
        assert!(result.is_err());
    }
}

#[test]
fn reopen_after_every_install_and_rollback_io_boundary() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let clean = versions.receiver(&scratch.0.join("clean"));
    let (result, install_steps) = trace(None, || versions.install(&clean));
    result.unwrap();
    let (result, rollback_steps) = trace(None, || versions.rollback(&clean));
    result.unwrap();
    #[cfg(windows)]
    let remote = &versions.remote.root;
    #[cfg(not(windows))]
    assert_eq!(
        install_steps,
        [
            "create",
            "write index",
            "write field",
            "write field",
            "sync",
            "rename",
            "sync",
            "sync",
            "create",
            "write",
            "sync",
            "rename",
            "sync",
            "sync",
            "create",
            "write",
            "sync",
            "rename current",
            "sync",
            "sync",
        ]
    );
    #[cfg(not(windows))]
    assert_eq!(
        rollback_steps,
        [
            "sync",
            "sync",
            "create",
            "write",
            "sync",
            "rename current",
            "sync",
            "sync"
        ]
    );

    for (reverse, steps) in [(false, install_steps), (true, rollback_steps)] {
        #[cfg(windows)]
        let patch = {
            let file = scratch.0.join(format!("patch-{reverse}"));
            let patch = if reverse {
                &versions.reverse
            } else {
                &versions.forward
            };
            fs::write(&file, patch.encode().unwrap()).unwrap();
            file
        };
        let (from, to, from_manifest, to_manifest) = if reverse {
            (
                versions.reverse.source(),
                versions.reverse.target(),
                &versions.child,
                &versions.parent,
            )
        } else {
            (
                versions.forward.source(),
                versions.forward.target(),
                &versions.parent,
                &versions.child,
            )
        };
        let run = |store: &Store| {
            if reverse {
                versions.rollback(store)
            } else {
                versions.install(store)
            }
        };
        let recover_at = if cfg!(windows) {
            "current After(WriteIntent)"
        } else {
            "rename current"
        };
        let recover_at = steps.iter().position(|step| step == recover_at).unwrap();
        for i in 0..steps.len() {
            let root = scratch.0.join(format!("crash-{reverse}-{i}"));
            let store = versions.receiver(&root);
            if reverse {
                versions.install(&store).unwrap();
            }
            #[cfg(not(windows))]
            {
                let (result, reached) = trace(Some(i + 1), || run(&store));
                assert!(
                    matches!(result, Err(Error::Io(e)) if e.to_string() == "injected interruption")
                );
                assert_eq!(reached, steps[..=i]);
            }
            drop(store);
            #[cfg(windows)]
            crash_at(&root, remote, &patch, i + 1, &steps[i]);
            let store = Store::open(&root).unwrap();
            assert_eq!(fs::read_dir(root.join(".staging")).unwrap().count(), 0);
            let expected = if i < recover_at { from } else { to };
            let observed = store.current().unwrap();
            println!(
                "rollback={reverse} boundary={} of {} ({}) expected height={} observed height={:?}",
                i + 1,
                steps.len(),
                steps[i],
                expected.point.height,
                observed.as_ref().map(|release| release.point.height),
            );
            assert_eq!(observed, Some(*expected), "{reverse} {i}");
            if i < recover_at {
                assert_eq!(store.current().unwrap(), Some(*from), "{reverse} {i}");
                versions.check(&store, from, from_manifest);
                run(&store).unwrap();
            }
            assert_eq!(store.current().unwrap(), Some(*to), "{reverse} {i}");
            versions.check(&store, to, to_manifest);
            versions.check(&store, from, from_manifest);
            assert_eq!(segment_paths(&store).len(), 1);
        }
    }
}

#[cfg(windows)]
fn crash_at(root: &Path, remote: &Path, patch: &Path, at: usize, step: &str) {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "disk::tests::store_crash_child",
            "--nocapture",
        ])
        .env("NACRE_TEST_STORE_CRASH_ROOT", root)
        .env("NACRE_TEST_STORE_CRASH_REMOTE", remote)
        .env("NACRE_TEST_STORE_CRASH_PATCH", patch)
        .env("NACRE_TEST_STORE_CRASH_STEP", at.to_string())
        .env_remove("NACRE_TEST_STORE_POWER_ACTION")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    let marker = format!("patch interrupted after step {at} ({step})");
    assert_eq!(
        child.status.code(),
        Some(73),
        "{stdout}\n{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(stdout.lines().any(|line| line == marker), "{stdout}");
}

#[cfg(windows)]
#[test]
#[ignore = "subprocess entry point invoked at every Windows installation boundary"]
fn store_crash_child() {
    if let Some(action) = std::env::var_os("NACRE_TEST_STORE_POWER_ACTION") {
        let root = PathBuf::from(std::env::var_os("NACRE_TEST_STORE_POWER_ROOT").unwrap());
        match action.to_str() {
            Some("prepare") => prepare_power_case(&root),
            Some("exercise") => exercise_power_case(&root),
            Some("verify") => verify_power_case(&root),
            _ => panic!("unknown power-cut test action"),
        }
        return;
    }
    let root = std::env::var_os("NACRE_TEST_STORE_CRASH_ROOT").unwrap();
    let remote = std::env::var_os("NACRE_TEST_STORE_CRASH_REMOTE").unwrap();
    let patch = std::env::var_os("NACRE_TEST_STORE_CRASH_PATCH").unwrap();
    let at = std::env::var("NACRE_TEST_STORE_CRASH_STEP")
        .unwrap()
        .parse()
        .unwrap();
    let store = Store::open(root).unwrap();
    let remote = Store::open(remote).unwrap();
    let patch = Patch::decode(&fs::read(patch).unwrap()).unwrap();
    let source = store.read_manifest(patch.source().point.model).unwrap();
    let verified = patch.verify(&source, |_, _| Ok(())).unwrap();
    FAULT.replace(Some(Fault {
        after: Some(at),
        seen: Vec::new(),
        action: FaultAction::Exit,
    }));
    let result = store.install(&verified, |digest, length| {
        remote.transfer_chunk(digest, length)
    });
    panic!("process reached the end of installation before boundary {at}: {result:?}");
}

#[cfg(windows)]
fn prepare_power_case(root: &Path) {
    fs::create_dir(root).unwrap();
    let remote = Store::open(root.join("remote")).unwrap();
    let versions = Versions::build(remote, None);
    let receiver = versions.receiver(&root.join("receiver"));
    let reference = versions.receiver(&root.join("reference"));
    let reverse = match std::env::var("NACRE_TEST_STORE_POWER_DIRECTION").as_deref() {
        Ok("install") => false,
        Ok("rollback") => true,
        _ => panic!("set NACRE_TEST_STORE_POWER_DIRECTION to install or rollback"),
    };
    let (patch, steps) = if reverse {
        versions.install(&receiver).unwrap();
        versions.install(&reference).unwrap();
        let (result, steps) = trace(None, || versions.rollback(&reference));
        result.unwrap();
        (&versions.reverse, steps)
    } else {
        let (result, steps) = trace(None, || versions.install(&reference));
        result.unwrap();
        (&versions.forward, steps)
    };
    let mut input = fs::File::create(root.join("patch")).unwrap();
    input.write_all(&patch.encode().unwrap()).unwrap();
    input.sync_all().unwrap();
    for (index, step) in steps.iter().enumerate() {
        println!("ARCHIVE STEP {} ({step})", index + 1);
    }
    println!("ARCHIVE ACK source height={}", patch.source().point.height);
}

#[cfg(windows)]
fn exercise_power_case(root: &Path) {
    let store = Store::open(root.join("receiver")).unwrap();
    let remote = Store::open(root.join("remote")).unwrap();
    let patch = Patch::decode(&fs::read(root.join("patch")).unwrap()).unwrap();
    let source = remote.read_manifest(patch.source().point.model).unwrap();
    let verified = patch.verify(&source, |_, _| Ok(())).unwrap();
    let step = std::env::var("NACRE_TEST_STORE_POWER_STEP").unwrap();
    let after = if step == "ack" {
        None
    } else {
        Some(step.parse::<usize>().unwrap())
    };
    FAULT.replace(Some(Fault {
        after,
        seen: Vec::new(),
        action: FaultAction::WaitForPowerCut,
    }));
    store
        .install(&verified, |digest, length| {
            remote.transfer_chunk(digest, length)
        })
        .unwrap();
    assert!(after.is_none(), "installation completed before step {step}");
    println!("ARCHIVE ACK target height={}", patch.target().point.height);
    println!("ARCHIVE CUT acknowledged target");
    wait_for_power_cut();
}

#[cfg(windows)]
fn wait_for_power_cut() -> ! {
    std::io::stdout().flush().unwrap();
    loop {
        std::thread::park();
    }
}

#[cfg(windows)]
fn verify_power_case(root: &Path) {
    let patch = Patch::decode(&fs::read(root.join("patch")).unwrap()).unwrap();
    let source = patch.source();
    let target = patch.target();
    let ack = std::env::var("NACRE_TEST_STORE_POWER_ACK").unwrap();
    assert!(matches!(ack.as_str(), "source" | "target"));
    let remote = Store::open(root.join("remote")).unwrap();
    let source_manifest = remote.read_manifest(source.point.model).unwrap();
    let verified = patch.verify(&source_manifest, |_, _| Ok(())).unwrap();
    let mut previous = None;
    for reopen in 1..=2 {
        let store = Store::open(root.join("receiver")).unwrap();
        let current = store.current().unwrap().unwrap();
        println!(
            "ARCHIVE reopen={reopen} ack={ack} observed height={}",
            current.point.height
        );
        assert!(current == *target || (ack == "source" && current == *source));
        let old = store.pin(source, |_| Ok(())).unwrap();
        assert_eq!(old.manifest(), &source_manifest);
        if current == *target {
            let pin = store.pin(target, |_| Ok(())).unwrap();
            assert_eq!(pin.manifest(), verified.target_manifest());
        }
        assert!(previous.is_none_or(|old| current == old));
        previous = Some(current);
    }
    println!("ARCHIVE VERIFIED acknowledgement={ack}");
}

fn segment_paths(store: &Store) -> Vec<PathBuf> {
    fs::read_dir(store.segment_dir())
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| {
            entry.file_type().unwrap().is_file() && entry.file_name() != ".publish-lease"
        })
        .map(|entry| entry.path())
        .collect()
}

#[test]
fn legacy_upgrade_and_segment_repair_visible_to_an_independent_reader() {
    let versions = Versions::new();
    let root = Scratch::new();
    let store = versions.receiver(&root.0);
    let segments = store.segment_dir();
    drop(store);
    fs::remove_dir(segments).unwrap();
    let reader = Store::open(&root.0).unwrap();
    versions.check(&reader, versions.forward.source(), &versions.parent);
    let writer = Store::open(&root.0).unwrap();
    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let fetch = |digest, length| {
        // A fetch may also perform a local write. Recovery must skip the
        // active staged segment across independently opened Store handles.
        reader.put_manifest(&versions.parent)?;
        versions.remote.transfer_chunk(digest, length)
    };
    #[cfg(not(windows))]
    assert_eq!(writer.install_measured(&patch, fetch).unwrap().calls, 9);
    #[cfg(windows)]
    {
        let (measured, steps) = trace(None, || writer.install_measured(&patch, fetch));
        let measured = measured.unwrap();
        // Two new two-slot journals, three commits with four flushes each
        // and two recovery reads of the existing current journal.
        assert_eq!(measured.calls, 18);
        assert_eq!(
            steps
                .iter()
                .filter(|s| *s == "Before(AcquireLease)")
                .count(),
            2,
            "only new immutable journals should open during a clean install"
        );
        assert!(measured.elapsed > Duration::ZERO);
        println!(
            "Windows install flush calls={} elapsed={:?}",
            measured.calls, measured.elapsed
        );
    }
    let digest = versions.forward.missing()[0];
    let length = versions.child.fields()[&digest];
    let expected = versions.remote.read_field(digest, length).unwrap();
    assert!(!writer.chunk_path(digest).exists());
    assert_eq!(reader.read_field(digest, length).unwrap(), expected);

    versions.rollback(&writer).unwrap();
    let path = segment_paths(&writer).pop().unwrap();
    let mut segment = OpenOptions::new().write(true).open(path).unwrap();
    let first_body = segment::index_bytes(versions.forward.missing().len() as u64) as u64;
    segment.seek(SeekFrom::Start(first_body)).unwrap();
    segment.write_all(&[0xff]).unwrap();
    drop(segment);
    assert!(matches!(reader.read_field(digest, length), Err(Error::Unavailable(d)) if d == digest));
    let mut repaired = Vec::new();
    writer
        .install(&patch, |digest, length| {
            repaired.push(digest);
            versions.remote.transfer_chunk(digest, length)
        })
        .unwrap();
    assert_eq!(repaired, [digest]);
    assert_eq!(reader.read_field(digest, length).unwrap(), expected);
    versions.check(&reader, versions.forward.target(), &versions.child);
}

#[test]
fn interrupted_loose_rename_is_synced_before_reuse() {
    let versions = Versions::new();
    let root = Scratch::new();
    let store = versions.receiver(&root.0);
    let digest = versions.forward.missing()[0];
    let length = versions.child.fields()[&digest];
    let bytes = versions.remote.read_field(digest, length).unwrap();
    #[cfg(not(windows))]
    let interrupt_at = 5;
    #[cfg(windows)]
    let interrupt_at = {
        let control = versions.receiver(&root.0.join("control"));
        let (result, steps) = trace(None, || control.put_field(&bytes));
        result.unwrap();
        steps
            .iter()
            .position(|step| step == "After(Rename)")
            .unwrap()
            + 1
    };
    let (result, steps) = trace(Some(interrupt_at), || store.put_field(&bytes));
    assert!(matches!(result, Err(Error::Io(_))));
    #[cfg(not(windows))]
    {
        assert_eq!(steps, ["sync", "create", "write", "sync", "rename"]);
        let marker = format!(".tmp-loose-{:02x}", digest[0]);
        assert!(root.0.join(".staging").join(marker).exists());
    }
    #[cfg(windows)]
    assert_eq!(steps.last().unwrap(), "After(Rename)");
    assert_eq!(store.read_field(digest, length).unwrap(), bytes);

    let (result, steps) = trace(None, || store.scan_capacity(&versions.child, None));
    let (_, missing) = result.unwrap();
    assert!(!missing.contains(&digest));
    #[cfg(not(windows))]
    assert_eq!(steps, ["sync", "sync"]);
    #[cfg(windows)]
    {
        assert!(steps.iter().any(|step| step == "After(WriteCompletion)"));
        assert!(steps.iter().any(|step| step == "After(FlushCompletion)"));
        assert!(!steps.iter().any(|step| step == "After(ReplayRename)"));
    }
    assert_eq!(fs::read_dir(root.0.join(".staging")).unwrap().count(), 0);
    versions.install(&store).unwrap();
    versions.check(&store, versions.forward.target(), &versions.child);
}

#[cfg(windows)]
#[test]
fn win_recovered_current_requires_dependencies_on_both_reopens() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let control = versions.receiver(&scratch.0.join("control"));
    let (result, steps) = trace(None, || versions.install(&control));
    result.unwrap();

    for (i, cut) in ["current After(FlushIntent)", "current After(Rename)"]
        .into_iter()
        .enumerate()
    {
        let root = scratch.0.join(format!("missing-{i}"));
        let store = versions.receiver(&root);
        let at = steps.iter().position(|step| step == cut).unwrap() + 1;
        let (result, reached) = trace(Some(at), || versions.install(&store));
        assert!(result.is_err());
        assert_eq!(reached.last().unwrap(), cut);

        // Lose the segment and its redo together. The target still has a
        // valid release and manifest but no source for the new fields.
        let segment = segment_paths(&store).pop().unwrap();
        let workspace = format!("redo-{}", segment.file_name().unwrap().to_str().unwrap());
        fs::remove_file(&segment).unwrap();
        fs::remove_dir_all(store.segment_dir().join(workspace)).unwrap();
        let missing = versions.forward.missing();
        drop(store);

        for reopen in 1..=2 {
            let (result, recovered) = trace(None, || Store::open(&root));
            println!("cut={cut} reopen={reopen} observed={result:?}");
            assert!(matches!(result, Err(Error::Unavailable(d)) if missing.contains(&d)));
            assert_eq!(
                recovered
                    .iter()
                    .any(|step| step == "current After(ReplayRename)"),
                i == 0 && reopen == 1
            );
            let bytes = fs::read(root.join("current")).unwrap();
            assert_eq!(
                Release::read(bytes.as_slice()).unwrap(),
                *versions.forward.target()
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn win_install_sync_counts_pending_intent_replay() {
    let versions = Versions::new();
    let root = Scratch::new();
    let control = versions.receiver(&root.0.join("control"));
    let bytes = 0.75_f32.to_le_bytes();
    let (result, steps) = trace(None, || control.put_field(&bytes));
    let digest = result.unwrap();
    let at = steps
        .iter()
        .position(|step| step == "After(FlushIntent)")
        .unwrap()
        + 1;

    let path = root.0.join("pending");
    let writer = versions.receiver(&path);
    let store = Store::open(&path).unwrap();
    let (result, reached) = trace(Some(at), || writer.put_field(&bytes));
    assert!(result.is_err());
    assert_eq!(reached.last().unwrap(), "After(FlushIntent)");
    drop(writer);
    assert!(!store.chunk_path(digest).exists());

    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let (result, replay) = trace(None, || {
        store.install_measured(&patch, |digest, length| {
            versions.remote.transfer_chunk(digest, length)
        })
    });
    let measured = result.unwrap();
    assert!(
        replay
            .iter()
            .any(|step| step == "After(RecoveryFlushIntent)")
    );
    let replay_opens = replay
        .iter()
        .take_while(|step| *step != "create scratch")
        .filter(|step| *step == "Before(AcquireLease)")
        .count();
    assert_eq!(replay_opens, 1);
    assert_eq!(
        replay
            .iter()
            .filter(|step| *step == "After(ReplayRename)")
            .count(),
        1
    );
    assert_eq!(measured.calls, 18 + 3);
    assert!(measured.elapsed > Duration::ZERO);
    assert_eq!(store.read_field(digest, 1).unwrap(), bytes);
    println!(
        "pending-intent install recovery opens={replay_opens} flush calls={} elapsed={:?}",
        measured.calls, measured.elapsed
    );
    win_open_recovers_intents_with_unrelated_damaged_objects();
}

#[cfg(windows)]
#[test]
fn win_install_reuses_pending_target_with_no_transfer_source() {
    const CHILD: &str = "NACRE_TEST_STORE_TARGET_REDO";
    const INPUT: &str = "NACRE_TEST_STORE_TARGET_BYTES";
    const CUT: &str = "NACRE_TEST_STORE_TARGET_CUT";
    if let Some(path) = std::env::var_os(CHILD) {
        let writer = Store::open(path).unwrap();
        let bytes = fs::read(std::env::var_os(INPUT).unwrap()).unwrap();
        FAULT.replace(Some(Fault {
            after: Some(std::env::var(CUT).unwrap().parse().unwrap()),
            seen: Vec::new(),
            action: FaultAction::Exit,
        }));
        let _ = writer.put_field(&bytes);
        panic!("child missed the flushed intent");
    }

    let versions = Versions::new();
    let scratch = Scratch::new();
    let control = versions.receiver(&scratch.0.join("control"));
    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let (wanted, others) = versions.forward.missing().split_first().unwrap();
    for &digest in others {
        let bytes = versions
            .remote
            .read_field(digest, versions.child.fields()[&digest])
            .unwrap();
        assert_eq!(control.put_field(&bytes).unwrap(), digest);
    }
    let bytes = versions
        .remote
        .read_field(*wanted, versions.child.fields()[wanted])
        .unwrap();
    let (result, steps) = trace(None, || control.put_field(&bytes));
    assert_eq!(result.unwrap(), *wanted);
    let cut = steps
        .iter()
        .position(|step| step == "After(FlushIntent)")
        .unwrap()
        + 1;
    let input = scratch.0.join("target-bytes");
    fs::write(&input, &bytes).unwrap();

    for before_preflight in [true, false] {
        let path = scratch.0.join(format!("receiver-{before_preflight}"));
        let store = versions.receiver(&path);
        for &digest in others {
            let bytes = versions
                .remote
                .read_field(digest, versions.child.fields()[&digest])
                .unwrap();
            assert_eq!(store.put_field(&bytes).unwrap(), digest);
        }
        let interrupt_writer = || {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "disk::tests::win_install_reuses_pending_target_with_no_transfer_source",
                    "--nocapture",
                ])
                .env(CHILD, &path)
                .env(INPUT, &input)
                .env(CUT, cut.to_string())
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(73), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("After(FlushIntent)"));
            assert!(!store.chunk_path(*wanted).exists());
        };
        if before_preflight {
            interrupt_writer();
        }
        let (result, steps) = trace(None, || {
            store.install_with(
                &patch,
                |_, _| panic!("pending field fetched"),
                |stage| {
                    if let InstallStage::Preflight(capacity) = stage {
                        if before_preflight {
                            assert_eq!(capacity.new_chunk_bytes, 0);
                        } else {
                            assert_eq!(capacity.new_chunk_bytes, bytes.len() as u128);
                            interrupt_writer();
                        }
                    }
                    Ok(())
                },
            )
        });
        result.unwrap();
        assert_eq!(
            steps
                .iter()
                .filter(|step| *step == "After(ReplayRename)")
                .count(),
            1
        );
        assert!(!steps.iter().any(|step| step == "write index"));
        let field_id = store.stamp(&store.chunk_path(*wanted)).unwrap().identity;
        for _ in 0..2 {
            let reopened = Store::open(&path).unwrap();
            assert_eq!(
                reopened
                    .stamp(&reopened.chunk_path(*wanted))
                    .unwrap()
                    .identity,
                field_id
            );
            assert_eq!(
                reopened
                    .read_field(*wanted, versions.child.fields()[wanted])
                    .unwrap(),
                bytes
            );
            assert_eq!(fs::read_dir(reopened.segment_dir()).unwrap().count(), 0);
        }
    }
}

#[cfg(windows)]
#[test]
fn win_install_still_refetches_an_explicitly_removed_target() {
    install_refetches_removed_target();
}

#[cfg(unix)]
#[test]
fn install_refetches_only_the_removed_target_chunk() {
    install_refetches_removed_target();
}

#[cfg(any(unix, windows))]
fn install_refetches_removed_target() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let path = scratch.0.join("receiver");
    let store = versions.receiver(&path);
    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let removed = versions.forward.missing()[0];
    for &digest in versions.forward.missing() {
        let bytes = versions
            .remote
            .read_field(digest, versions.child.fields()[&digest])
            .unwrap();
        assert_eq!(store.put_field(&bytes).unwrap(), digest);
    }
    fs::remove_file(store.chunk_path(removed)).unwrap();
    let mut fetched = Vec::new();
    store
        .install(&patch, |digest, length| {
            fetched.push(digest);
            versions.remote.transfer_chunk(digest, length)
        })
        .unwrap();
    assert_eq!(fetched, [removed]);
    println!(
        "removed one target field and fetched {} field",
        fetched.len()
    );
    assert!(!store.chunk_path(removed).exists());
    assert_eq!(
        store
            .read_field(removed, versions.child.fields()[&removed])
            .unwrap(),
        versions
            .remote
            .read_field(removed, versions.child.fields()[&removed])
            .unwrap()
    );
    assert_eq!(store.current().unwrap(), Some(*versions.forward.target()));
    versions.check(&store, versions.forward.target(), &versions.child);
}

#[cfg(windows)]
fn win_open_recovers_intents_with_unrelated_damaged_objects() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let root = scratch.0.join("receiver");
    let store = versions.receiver(&root);
    let manifest = store.put_manifest(&versions.child).unwrap();
    fs::write(store.manifest_path(manifest), [0]).unwrap();

    let damaged = 0.75_f32.to_le_bytes();
    let pending = 0.5_f32.to_le_bytes();
    let control = versions.receiver(&scratch.0.join("control"));
    let (result, steps) = trace(None, || control.put_field(&damaged));
    let damaged_id = result.unwrap();
    let barrier = |name| steps.iter().position(|step| step == name).unwrap() + 1;
    let (result, reached) = trace(Some(barrier("After(FlushIntent)")), || {
        store.put_field(&pending)
    });
    assert!(result.is_err());
    assert_eq!(reached.last().unwrap(), "After(FlushIntent)");
    let pending_id = chunk_hash(&pending).unwrap();
    assert!(!store.chunk_path(pending_id).exists());
    drop(store);

    let (result, steps) = trace(None, || Store::open(&root));
    let reopened = result.unwrap();
    assert_eq!(
        steps
            .iter()
            .filter(|s| *s == "Before(AcquireLease)")
            .count(),
        1
    );
    assert_eq!(
        steps
            .iter()
            .filter(|s| *s == "After(FlushCompletion)")
            .count(),
        1
    );
    assert_eq!(reopened.read_field(pending_id, 1).unwrap(), pending);
    assert!(
        matches!(reopened.read_manifest(manifest), Err(Error::Unavailable(d)) if d == manifest)
    );
    versions.check(&reopened, versions.forward.source(), &versions.parent);

    let (result, reached) = trace(Some(barrier("After(FlushCompletion)")), || {
        reopened.put_field(&damaged)
    });
    assert!(result.is_err());
    assert_eq!(reached.last().unwrap(), "After(FlushCompletion)");
    // This completed journal still needs its clean marker. Recovery must
    // flush it without validating the damaged payload against the redo.
    fs::write(reopened.chunk_path(damaged_id), [0; 3]).unwrap();
    drop(reopened);
    let (result, steps) = trace(None, || Store::open(&root));
    let reopened = result.unwrap();
    assert_eq!(
        steps
            .iter()
            .filter(|s| *s == "After(FlushCompletion)")
            .count(),
        1
    );
    assert!(
        matches!(reopened.read_field(damaged_id, 1), Err(Error::Unavailable(d)) if d == damaged_id)
    );
    assert_eq!(reopened.read_field(pending_id, 1).unwrap(), pending);

    drop(reopened);
    let (result, steps) = trace(None, || Store::open(&root));
    result.unwrap();
    assert!(!steps.iter().any(|s| s == "Before(AcquireLease)"));
}

#[cfg(windows)]
#[test]
fn win_manifest_repair_reports_durable_after_redo_completion() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let store = versions.receiver(&scratch.0);
    let path = store.manifest_path(versions.parent.model_hash());
    fs::write(&path, [0]).unwrap();

    let (result, steps) = trace(None, || {
        let _writer = store.write_lock(None)?;
        store.put_manifest_locked(
            &versions.parent,
            |stage| {
                if stage == WriteStage::Durable {
                    step("repair Durable")?;
                }
                Ok(())
            },
            None,
        )
    });
    let repaired = result.expect("journal repair must complete for a damaged target");
    assert_eq!(repaired, versions.parent.model_hash());
    let completion = steps
        .iter()
        .position(|step| step == "After(FlushCompletion)")
        .unwrap();
    let durable = steps
        .iter()
        .position(|step| step == "repair Durable")
        .unwrap();
    assert!(completion < durable);
    assert_eq!(
        Store::open(&scratch.0)
            .unwrap()
            .read_manifest(repaired)
            .unwrap(),
        versions.parent
    );

    let path = scratch.0.join("pending-source");
    let writer = versions.receiver(&path);
    let reader = Store::open(&path).unwrap();
    fs::write(writer.manifest_path(repaired), [0]).unwrap();
    let cut = steps
        .iter()
        .position(|s| s == "After(FlushIntent)")
        .unwrap()
        + 1;
    let (result, reached) = trace(Some(cut), || writer.put_manifest(&versions.parent));
    assert!(result.is_err());
    assert_eq!(reached.last().unwrap(), "After(FlushIntent)");
    drop(writer);
    assert!(matches!(reader.read_manifest(repaired), Err(Error::Unavailable(d)) if d == repaired));
    versions.install(&reader).unwrap();
    versions.check(&reader, versions.forward.target(), &versions.child);

    win_repair_recovers_at_every_barrier_and_checks_the_predecessor();
}

#[cfg(windows)]
fn win_repair_recovers_at_every_barrier_and_checks_the_predecessor() {
    let scratch = Scratch::new();
    let good = 0.75_f32.to_le_bytes();
    let damaged = [0; 3];
    let prepare = |name: &str| {
        let store = Store::open(scratch.0.join(name)).unwrap();
        let digest = store.put_field(&good).unwrap();
        fs::write(store.chunk_path(digest), damaged).unwrap();
        (store, digest)
    };
    let (control, digest) = prepare("control");
    let (result, steps) = trace(None, || control.put_field(&good));
    assert_eq!(result.unwrap(), digest);
    let intent = steps
        .iter()
        .position(|s| s == "After(WriteIntent)")
        .unwrap();
    for (i, step) in steps.iter().enumerate() {
        let (store, digest) = prepare(&format!("repair-{i}"));
        let root = store.root.clone();
        let path = store.chunk_path(digest);
        let was = store.stamp(&path).unwrap().identity;
        let (result, reached) = trace(Some(i + 1), || store.put_field(&good));
        assert!(result.is_err());
        assert_eq!(reached.get(i), Some(step));
        // An error before the intent may be followed by the measured cleanup.
        let cleanup = &reached[i + 1..];
        assert!(
            cleanup.is_empty()
                || (i < intent && cleanup == ["Before(RollbackFlush)", "After(RollbackFlush)"]),
            "{step}: {cleanup:?}"
        );
        drop(store);

        for reopen in 1..=2 {
            let store = Store::open(&root).unwrap();
            let bytes = fs::read(&path).unwrap();
            let stamp = store.stamp(&path).unwrap();
            println!("repair cut={step} reopen={reopen} observed={bytes:?}");
            if i < intent {
                assert_eq!(bytes, damaged);
                assert_eq!(stamp.identity, was);
                assert!(
                    matches!(store.read_field(digest, 1), Err(Error::Unavailable(d)) if d == digest)
                );
            } else {
                assert_eq!(bytes, good);
                assert_ne!(stamp.identity, was);
                assert_eq!(store.read_field(digest, 1).unwrap(), good);
            }
        }
        let store = Store::open(&root).unwrap();
        assert_eq!(store.put_field(&good).unwrap(), digest);
        assert_eq!(store.read_field(digest, 1).unwrap(), good);
    }

    let (store, digest) = prepare("wrong-predecessor");
    let path = store.chunk_path(digest);
    let stamp = store.stamp(&path).unwrap();
    let other = store.put_field(&0.5_f32.to_le_bytes()).unwrap();
    let mut wrong_id = stamp;
    wrong_id.identity = store.stamp(&store.chunk_path(other)).unwrap().identity;
    let writer = store.write_lock(None).unwrap();
    for previous in [
        wrong_id,
        BackingStamp { length: 2, ..stamp },
        BackingStamp { length: 4, ..stamp },
    ] {
        let error = store
            .atomic_write(
                &path,
                good.len() as u128,
                Some(previous),
                |out| Ok(out.write_all(&good)?),
                |_| Ok(()),
                None,
            )
            .unwrap_err();
        assert!(matches!(error, Error::Io(e) if e.kind() == io::ErrorKind::InvalidData));
        assert_eq!(fs::read(&path).unwrap(), damaged);
        assert_eq!(store.stamp(&path).unwrap().identity, stamp.identity);
    }
    drop(writer);

    let (result, reached) = trace(Some(intent + 1), || store.put_field(&good));
    assert!(result.is_err());
    assert_eq!(reached.last().unwrap(), "After(WriteIntent)");
    let root = store.root.clone();
    drop(store);
    let held = root.join("original-field");
    fs::rename(&path, &held).unwrap();
    let foreign = [7; 3];
    fs::write(&path, foreign).unwrap();

    use nacre_host::windows::commit::{PublishError, RecoveryState};

    for _ in 0..2 {
        let reopened = Store::open(&root).unwrap();
        assert!(
            matches!(reopened.read_field(digest, 1), Err(Error::Unavailable(d)) if d == digest)
        );
        let Err(Error::Io(error)) = reopened.put_field(&good) else {
            panic!("repair replay admitted a different predecessor");
        };
        let publish = error
            .get_ref()
            .and_then(|error| error.downcast_ref::<PublishError>())
            .unwrap();
        assert_eq!(publish.recovery_state(), RecoveryState::DestinationOccupied);
        assert_eq!(fs::read(&path).unwrap(), foreign);
    }
    fs::remove_file(&path).unwrap();
    fs::rename(held, &path).unwrap();
    let reopened = Store::open(&root).unwrap();
    assert_eq!(reopened.read_field(digest, 1).unwrap(), good);
}

#[cfg(windows)]
#[test]
fn win_store_pins() {
    use std::os::windows::fs::OpenOptionsExt;

    use nacre_host::windows::{
        commit::{Progress, PublishError, RecoveryState},
        files::{Directory, Name, ReaderShare},
    };

    let versions = Versions::new();
    let scratch = Scratch::new();
    let root = scratch.0.join("receiver");
    let store = versions.receiver(&root);
    let source = versions.forward.source();
    let target = versions.forward.target();
    let mut availability = store.pin_availability(source.point.model).unwrap();
    let old_model = store.pin(source, |_| Ok(())).unwrap();
    let directory = Directory::open_private(&root).unwrap();
    let name = Name::text("current").unwrap();
    let old = directory
        .open_read(&name, ReaderShare::Replaceable)
        .unwrap();

    // Simulate a scanner that will read the pointer but denies delete sharing.
    let scanner = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(root.join("current"))
        .unwrap();
    let error = versions.install(&store).unwrap_err();
    let Error::Io(error) = error else {
        panic!("{error}")
    };
    let publish = error
        .get_ref()
        .unwrap()
        .downcast_ref::<PublishError>()
        .unwrap();
    assert_eq!(publish.progress, Progress::Unpublished);
    assert!(publish.retryable_sharing());
    assert_eq!(publish.recovery_state(), RecoveryState::None);
    assert!(publish.recovery_receipt.is_none());
    assert_eq!(publish.error.raw_os_error(), Some(32));
    assert_eq!(store.current().unwrap(), Some(*source));
    let mut old_bytes = [0; crate::RELEASE_BYTES];
    old.io().read_exact_at(0, &mut old_bytes).unwrap();
    assert_eq!(Release::read(old_bytes.as_slice()).unwrap(), *source);
    println!("deny-delete sharing expected Windows error=32 with old current, observed={publish}");

    // The scanner prevented intent. Reopen keeps the source until an
    // explicit retry, while the old replaceable pin stays live.
    drop(scanner);
    let reopened = Store::open(&root).unwrap();
    assert_eq!(reopened.current().unwrap(), Some(*source));
    versions.install(&reopened).unwrap();
    assert_eq!(reopened.current().unwrap(), Some(*target));
    versions.check(&reopened, target, &versions.child);
    old.io().read_exact_at(0, &mut old_bytes).unwrap();
    assert_eq!(Release::read(old_bytes.as_slice()).unwrap(), *source);
    assert_eq!(old_model.manifest(), &versions.parent);
    availability.refresh().unwrap();
    versions.check(&reopened, source, &versions.parent);
    versions.rollback(&reopened).unwrap();
    assert_eq!(
        Store::open(&root).unwrap().current().unwrap(),
        Some(*source)
    );

    // An in-place change causes a pin to re-authenticate. The verified loose
    // bytes can repair the old object under the destination's writer lease.
    let (&digest, &length) = versions
        .parent
        .fields()
        .iter()
        .find(|&(&digest, &length)| digest != zero_hash(length).unwrap())
        .unwrap();
    let loose = store.chunk_path(digest);
    let expected = versions.remote.read_field(digest, length).unwrap();
    fs::write(&loose, vec![0; expected.len()]).unwrap();
    assert!(matches!(availability.refresh(), Err(Error::Unavailable(d)) if d == digest));
    {
        let scanner = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&loose)
            .unwrap();
        let Err(Error::Io(error)) = store.read_field(digest, expected.len() / 4) else {
            panic!("standalone loose field should report contention");
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        drop(scanner);
    }
    let replaced_handle = store.open_read(&loose).unwrap();
    let replaced_stamp = read_stamp(&replaced_handle).unwrap();
    let scanner = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(&loose)
        .unwrap();
    let error = store.put_field(&expected).unwrap_err();
    let Error::Io(error) = error else {
        panic!("{error}")
    };
    let publish = error
        .get_ref()
        .unwrap()
        .downcast_ref::<PublishError>()
        .unwrap();
    assert_eq!(publish.progress, Progress::Unpublished);
    assert!(publish.retryable_sharing());
    assert_eq!(publish.error.raw_os_error(), Some(32));
    assert_eq!(fs::read(&loose).unwrap(), vec![0; expected.len()]);
    println!(
        "deny-delete sharing during repair expected retryable unpublished error, observed={publish}"
    );
    drop(scanner);
    assert_eq!(store.put_field(&expected).unwrap(), digest);
    let replacement = store.stamp(&loose).unwrap();
    assert_ne!(replacement.identity, replaced_stamp.identity);
    let changed = check_read(&replaced_handle, &replaced_stamp).unwrap_err();
    println!("replaced file ID expected=refused observed={changed}");
    assert_eq!(changed.kind(), io::ErrorKind::InvalidData);
    drop(replaced_handle);
    availability.refresh().unwrap();
    assert_eq!(
        old_model.store().read_field(digest, length).unwrap(),
        expected
    );

    let uppercase = loose.with_file_name(
        loose
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_ascii_uppercase(),
    );
    assert_ne!(uppercase, loose);
    let temporary = loose.with_extension("move");
    fs::rename(&loose, &temporary).unwrap();
    fs::rename(&temporary, &uppercase).unwrap();
    assert!(store.read_field(digest, length).is_err());
    assert!(Store::open(&root).is_err());
    fs::rename(&uppercase, &temporary).unwrap();
    fs::rename(&temporary, &loose).unwrap();
    availability.refresh().unwrap();

    let alias = loose.with_extension("alias");
    fs::hard_link(&loose, &alias).unwrap();
    assert!(store.read_field(digest, length).is_err());
    fs::remove_file(alias).unwrap();
    availability.refresh().unwrap();
}

#[cfg(windows)]
#[test]
fn win_simultaneous_stages_keep_live_scratch_and_reject_stale_current() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let root = scratch.0.join("race");
    let stale = versions.receiver(&root);
    let verified = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let mut published = false;
    let result = stale.install(&verified, |digest, length| {
        if !published {
            let staging = root.join(".staging");
            assert_eq!(fs::read_dir(&staging).unwrap().count(), 1);
            let fresh = Store::open(&root).unwrap();
            versions.install(&fresh).unwrap();
            assert_eq!(fs::read_dir(&staging).unwrap().count(), 1);
            published = true;
        }
        versions.remote.transfer_chunk(digest, length)
    });
    assert!(published);
    assert!(matches!(
        result,
        Err(Error::Invalid(
            "current release changed during patch installation"
        ))
    ));
    assert_eq!(stale.current().unwrap(), Some(*versions.forward.target()));
    assert_eq!(segment_paths(&stale).len(), 1);
    assert_eq!(fs::read_dir(root.join(".staging")).unwrap().count(), 0);
    versions.check(&stale, versions.forward.source(), &versions.parent);
}

#[cfg(windows)]
#[test]
fn win_store_volume_pressure_and_cancellation_release_reservations() {
    use nacre_host::windows::{capacity::DiskBudget, files::Directory};

    // The volume account is process-local. Keep the deliberate pressure
    // from refusing ordinary writes in the other test threads.
    const CHILD: &str = "NACRE_TEST_STORE_PRESSURE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "disk::tests::win_store_volume_pressure_and_cancellation_release_reservations",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        print!("{}", String::from_utf8_lossy(&output.stdout));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let versions = Versions::new();
    win_preflight_admits_adopted_and_ordinary_pointer_streams(&versions);
    let scratch = Scratch::new();
    let root = scratch.0.join("receiver");
    let store = versions.receiver(&root);
    windows::check_partial_scratch_writes(&store.windows);
    store.preflight_install(&versions.child).unwrap();
    let directory = Directory::open_private(&root).unwrap();
    let disk = DiskBudget::new(directory.handle().try_clone_to_owned().unwrap()).unwrap();
    // Pending volume reservations model low space without allocating a large
    // file. Scratch uses the dedicated fixture volume when configured. On a
    // shared volume, another process can allocate between measure and reserve.
    const ATTEMPTS: usize = 16;
    let reservation = (1..=ATTEMPTS)
        .find_map(|attempt| {
            let measured = disk.measure().unwrap();
            let unit = measured.allocation_unit.get();
            let supply = measured.available_bytes.min(measured.volume_free_bytes);
            let pending = (supply / unit * unit)
                .checked_sub(4 * unit)
                .expect("fixture needs four available allocation units");
            let reserved = disk.try_reserve(&[pending]).unwrap();
            println!(
                "pressure attempt={attempt} supply={supply} bytes pending={pending} bytes cluster={unit} bytes admitted={}",
                reserved.is_some()
            );
            if reserved.is_none() && attempt != ATTEMPTS {
                std::thread::sleep(Duration::from_millis(10));
            }
            reserved
        })
        .expect("volume changed during all pressure reservation attempts");
    let observed = store.preflight_install(&versions.child);
    println!(
        "pending={} bytes expected=StorageFull observed={observed:?}",
        reservation.bytes()
    );
    assert!(matches!(observed, Err(Error::Io(e)) if e.kind() == io::ErrorKind::StorageFull));
    drop(reservation);
    store.preflight_install(&versions.child).unwrap();

    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let cancelled = store.install_with(
        &patch,
        |_, _| panic!("cancelled before the first fetch"),
        |event| match event {
            InstallStage::Field(_, WriteStage::Created) => Err(Error::Invalid("cancel test")),
            _ => Ok(()),
        },
    );
    assert!(matches!(cancelled, Err(Error::Invalid("cancel test"))));
    assert_eq!(fs::read_dir(root.join(".staging")).unwrap().count(), 0);
    assert_eq!(store.current().unwrap(), Some(*versions.forward.source()));
    versions.install(&store).unwrap();
    assert_eq!(store.current().unwrap(), Some(*versions.forward.target()));
}

#[cfg(windows)]
#[test]
fn win_store_rejects_reparse_roots_and_duplicate_segment_ids() {
    let required_root = |variable, gate| {
        let root = std::env::var_os(variable).map(PathBuf::from);
        if root.as_ref().is_none_or(|path| !path.is_dir()) {
            println!("{gate} check requires a directory in {variable}");
            return None;
        }
        root
    };
    let short_root = required_root("NACRE_TEST_STORE_SHORT_ROOT", "8.3 alias");
    let case_root = required_root("NACRE_TEST_STORE_CASE_ROOT", "case-sensitive directory");
    let (Some(short_root), Some(case_root)) = (short_root, case_root) else {
        panic!("required directories for alias checks are missing");
    };
    let refused = Store::open(&short_root);
    println!("existing short-name root expected=refused observed={refused:?}");
    assert!(matches!(refused, Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied));

    let lower = case_root.join("a".repeat(64));
    let upper = case_root.join("A".repeat(64));
    assert_ne!(fs::read(lower).unwrap(), fs::read(upper).unwrap());
    let refused = Store::open(&case_root);
    println!("case-sensitive root with two spellings expected=refused observed={refused:?}");
    assert!(matches!(refused, Err(Error::Io(e)) if e.to_string() == "case-sensitive directory"));

    let versions = Versions::new();
    let scratch = Scratch::new();
    let root = scratch.0.join("receiver");
    let store = versions.receiver(&root);
    versions.install(&store).unwrap();

    let moved = scratch.0.join("moved");
    let blocked = fs::rename(&root, &moved).unwrap_err();
    println!("pinned ancestor rename refused with {blocked}");
    assert!(root.is_dir());
    assert!(!moved.exists());

    for invalid in ["current:stream", "NUL.txt", "name.", "name "] {
        let result = Store::open(root.join(invalid));
        println!("root component={invalid:?} expected=refused observed={result:?}");
        assert!(result.is_err());
    }

    let junction = scratch.0.join("junction");
    let leaf_digest = [0xab; 32];
    let leaf = store.manifest_path(leaf_digest);
    let built = std::process::Command::new("pwsh")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "New-Item -ItemType Junction -Path @($env:STORE_TEST_JUNCTION, $env:STORE_TEST_LEAF) -Target $env:STORE_TEST_TARGET -ErrorAction Stop | Out-Null",
        ])
        .env("STORE_TEST_JUNCTION", &junction)
        .env("STORE_TEST_LEAF", &leaf)
        .env("STORE_TEST_TARGET", &root)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let refused = Store::open(&junction);
    println!("junction root expected=refused observed={refused:?}");
    assert!(refused.is_err());
    fs::remove_dir(junction).unwrap();
    assert!(store.read_manifest(leaf_digest).is_err());
    assert!(Store::open(&root).is_err());
    fs::remove_dir(leaf).unwrap();

    let real = segment_paths(&store).pop().unwrap();
    let id = real
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .split_once('-')
        .unwrap()
        .0;
    let duplicate = store.segment_dir().join(format!("{id}-{}", "f".repeat(64)));
    assert_ne!(duplicate, real);
    fs::write(&duplicate, []).unwrap();
    let error = store.refresh_segments().unwrap_err();
    assert!(matches!(error, Error::Io(e) if e.to_string() == "duplicate segment identifier"));
    fs::remove_file(duplicate).unwrap();
    store.refresh_segments().unwrap();
}

#[cfg(windows)]
fn win_interrupt_record(
    path: &Path,
    bytes: &[u8],
    cut: nacre_host::windows::commit::Operation,
) -> PathBuf {
    use nacre_host::windows::{
        commit::{Barrier, Journal, StorageAllowance},
        files::{Directory, Name},
    };

    let parent = path.parent().unwrap();
    let dir = Directory::open_private(parent).unwrap();
    let target = Name::native(path.file_name().unwrap()).unwrap();
    let workspace = format!("redo-{}", path.file_name().unwrap().to_str().unwrap());
    let (mut journal, _) = Journal::open_for_recovery(
        &dir,
        &Name::text(&workspace).unwrap(),
        &target,
        StorageAllowance::UNLIMITED,
        |_| Ok(()),
        &mut |_| Ok(()),
    )
    .unwrap();
    let existing = journal.generation().is_some();
    let mut reached = false;
    let interrupted = journal.commit(bytes, bytes.len() as u64, false, |_| Ok(()), &mut |at| {
        if at == Barrier::After(cut) {
            reached = true;
            return Err(io::Error::other("injected interruption"));
        }
        Ok(())
    });
    assert!(interrupted.unwrap_err().recovery_required);
    assert!(reached);
    parent
        .join(workspace)
        .join(if existing { "slot-b" } else { "slot-a" })
}

#[cfg(windows)]
#[test]
fn win_store_recovers_or_isolates_truncated_pending_immutable_records() {
    use nacre_host::windows::commit::Operation;

    let versions = Versions::new();
    let scratch = Scratch::new();
    let field = 0.75_f32.to_le_bytes();
    let digest = chunk_hash(&field).unwrap();
    let missing = versions.forward.missing();
    let segment_digest = missing[0];
    let elements = versions.child.fields()[&segment_digest];
    let expected_segment = versions
        .remote
        .read_field(segment_digest, elements)
        .unwrap();
    let index = segment::encode_index(&versions.child, missing).unwrap();
    let mut packed = Vec::new();
    write_segment_body(
        &mut packed,
        &index,
        &versions.child,
        missing,
        &mut |digest, length| versions.remote.transfer_chunk(digest, length),
        &mut |_| Ok(()),
    )
    .unwrap();

    let mut weights = Weights::zero(Config::nacre_tiny()).unwrap();
    weights.tensor_mut("norm.weight").unwrap()[0] = 3.0;
    let extra = versions.remote.ingest(&weights).unwrap();
    let mut manifests = [&versions.child, &extra];
    manifests.sort_by_key(|manifest| manifest.model_hash());
    let [damaged, pending] = manifests;
    let damaged_id = damaged.model_hash();
    let pending_id = pending.model_hash();

    for broken_redo in [false, true] {
        let root = scratch.0.join(format!("pending-damage-{broken_redo}"));
        let store = versions.receiver(&root);
        let chunk = store.chunk_path(digest);
        store.windows.prepare_shard(&hex(digest)[..2]).unwrap();
        let segment = segment::path(store.segment_dir().as_path(), 1, &index);
        let manifest = store.manifest_path(damaged_id);
        let encoded = damaged.encode().unwrap();
        let mut saved_redo = Vec::new();
        for (path, bytes) in [
            (&chunk, field.as_slice()),
            (&segment, packed.as_slice()),
            (&manifest, encoded.as_slice()),
        ] {
            let slot = win_interrupt_record(path, bytes, Operation::Rename);
            let id = store.stamp(path).unwrap().identity;
            // Keep the installed file ID while truncating the pending target.
            fs::write(path, [0]).unwrap();
            assert_eq!(store.stamp(path).unwrap().identity, id);
            if broken_redo {
                let mut redo = fs::read(&slot).unwrap();
                saved_redo.push((slot.clone(), redo.clone()));
                redo[0] ^= 0x80;
                fs::write(slot, redo).unwrap();
            }
        }
        let pending_path = store.manifest_path(pending_id);
        win_interrupt_record(
            &pending_path,
            &pending.encode().unwrap(),
            Operation::FlushIntent,
        );
        assert!(!pending_path.exists());
        assert!(matches!(store.read_field(digest, 1), Err(Error::Unavailable(d)) if d == digest));
        assert!(
            matches!(store.read_field(segment_digest, elements), Err(Error::Unavailable(d)) if d == segment_digest)
        );
        assert!(
            matches!(store.read_manifest(damaged_id), Err(Error::Unavailable(d)) if d == damaged_id)
        );
        drop(store);

        let (reopened, steps) = trace(None, || Store::open(&root));
        let reopened = reopened.unwrap();
        assert_eq!(reopened.read_manifest(pending_id).unwrap(), *pending);
        assert_eq!(
            steps.iter().filter(|s| *s == "After(ReplayRename)").count(),
            if broken_redo { 1 } else { 4 }
        );
        versions.check(&reopened, versions.forward.source(), &versions.parent);
        if broken_redo {
            assert!(
                matches!(reopened.read_field(digest, 1), Err(Error::Unavailable(d)) if d == digest)
            );
            assert!(
                matches!(reopened.read_field(segment_digest, elements), Err(Error::Unavailable(d)) if d == segment_digest)
            );
            assert!(
                matches!(reopened.read_manifest(damaged_id), Err(Error::Unavailable(d)) if d == damaged_id)
            );

            let independent = Store::open(&root).unwrap();
            // Restoring the verified slot makes each pending record repairable.
            // A put runs the same recovery before checking the submitted bytes.
            let (field_slot, redo) = &saved_redo[0];
            fs::write(field_slot, redo).unwrap();
            assert_eq!(reopened.put_field(&field).unwrap(), digest);
            for (slot, redo) in &saved_redo[1..] {
                fs::write(slot, redo).unwrap();
            }
            drop(reopened.write_lock(None).unwrap());
            assert_eq!(independent.read_field(digest, 1).unwrap(), field);
            assert_eq!(
                independent.read_field(segment_digest, elements).unwrap(),
                expected_segment
            );
            assert_eq!(independent.read_manifest(damaged_id).unwrap(), *damaged);
        }
        assert_eq!(reopened.read_field(digest, 1).unwrap(), field);
        assert_eq!(
            reopened.read_field(segment_digest, elements).unwrap(),
            expected_segment
        );
        assert_eq!(reopened.read_manifest(damaged_id).unwrap(), *damaged);
        drop(reopened);

        let (reopened, again) = trace(None, || Store::open(&root));
        reopened.unwrap();
        assert!(!again.iter().any(|s| s == "Before(AcquireLease)"));
    }
}

#[cfg(windows)]
#[test]
fn win_store_counts_rollback_and_retirement_flushes_at_both_cuts() {
    use nacre_host::windows::commit::Operation;

    let versions = Versions::new();
    let scratch = Scratch::new();
    let field = 0.75_f32.to_le_bytes();
    let setup = |label: &str| {
        let store = versions.receiver(&scratch.0.join(label));
        let digest = store.put_field(&field).unwrap();
        let path = store.chunk_path(digest);
        (store, path)
    };
    let torn_alternate = |path: &Path| {
        let slot = win_interrupt_record(path, &field, Operation::WriteIntent);
        let mut bytes = fs::read(&slot).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(slot, bytes).unwrap();
    };

    let (store, path) = setup("measured-install");
    torn_alternate(&path);
    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let (measured, steps) = trace(None, || {
        store.install_measured(&patch, |digest, length| {
            versions.remote.transfer_chunk(digest, length)
        })
    });
    let measured = measured.unwrap();
    assert_eq!(measured.calls, 19);
    assert!(measured.elapsed > Duration::ZERO);
    let retirement_cut = |cut: &str| steps.iter().position(|step| step == cut).unwrap() + 1;
    assert_eq!(
        steps.iter().filter(|s| *s == "After(RetireFlush)").count(),
        1
    );

    let rollback = |store: &Store, path: &Path, timing: &Cell<InstallSync>| {
        let _lock = store.write_lock(Some(timing))?;
        store.atomic_write(
            path,
            field.len() as u128,
            Some(store.stamp(path)?),
            |out| Ok(out.write_all(&field)?),
            |stage| {
                if stage == WriteStage::Synced {
                    return Err(io::Error::other("cancel after the stage flush").into());
                }
                Ok(())
            },
            Some(timing),
        )
    };
    let timing = Cell::new(InstallSync::default());
    let (store, path) = setup("rollback-control");
    let (failed, rollback_steps) = trace(None, || rollback(&store, &path, &timing));
    assert!(failed.is_err());
    assert_eq!(timing.get().calls, 2);

    for operation in ["RollbackFlush", "RetireFlush"] {
        for (after, side) in [(false, "Before"), (true, "After")] {
            let cut = format!("{side}({operation})");
            let (store, path) = setup(&cut);
            timing.set(InstallSync::default());
            let (failed, reached, calls_before_retirement) = if operation == "RetireFlush" {
                torn_alternate(&path);
                let (failed, reached) = trace(Some(retirement_cut(&cut)), || {
                    store.install_inner(
                        &patch,
                        |digest, length| versions.remote.transfer_chunk(digest, length),
                        |_| Ok(()),
                        Some(&timing),
                    )
                });
                (failed, reached, 0)
            } else {
                let at = rollback_steps.iter().position(|step| *step == cut).unwrap() + 1;
                let (failed, reached) = trace(Some(at), || rollback(&store, &path, &timing));
                (failed, reached, 1)
            };
            assert!(
                matches!(failed, Err(Error::Io(e)) if e.to_string() == "injected interruption")
            );
            assert_eq!(reached.last().unwrap(), &cut);
            assert_eq!(
                timing.get().calls,
                calls_before_retirement + usize::from(after)
            );
            let (recovered, retry) = trace(None, || store.write_lock(Some(&timing)));
            drop(recovered.unwrap());
            assert_eq!(
                retry.iter().filter(|s| *s == "After(RetireFlush)").count(),
                usize::from(!after)
            );
            let (recovered, empty) = trace(None, || store.write_lock(Some(&timing)));
            drop(recovered.unwrap());
            assert!(!empty.iter().any(|s| s == "Before(AcquireLease)"));
            let total = timing.get();
            assert_eq!(total.calls, calls_before_retirement + 1);
            assert!(total.elapsed > Duration::ZERO);
            println!(
                "{cut}: {} total flushes after retry in {:?}",
                total.calls, total.elapsed
            );
        }
    }
}

#[cfg(windows)]
fn win_preflight_admits_adopted_and_ordinary_pointer_streams(versions: &Versions) {
    use nacre_host::windows::{
        capacity::{DiskBudget, DiskGrowth},
        files::Directory,
    };

    // Run in the isolated pressure child because reservations apply to the
    // whole fixture volume inside this process.
    let scratch = Scratch::new();
    for (adopted, required) in [(false, 355), (true, 363)] {
        let root = scratch.0.join(format!("pointer-{adopted}"));
        let mut store = versions.receiver(&root);
        if adopted {
            drop(store);
            assert_eq!(fs::metadata(root.join("current")).unwrap().len(), 82);
            fs::remove_dir_all(root.join("redo-current")).unwrap();
            store = Store::open(&root).unwrap();
            assert_eq!(
                fs::metadata(root.join("redo-current/slot-a"))
                    .unwrap()
                    .len(),
                0
            );
            assert_eq!(
                fs::metadata(root.join("redo-current/slot-b"))
                    .unwrap()
                    .len(),
                0
            );
        }
        let directory = Directory::open_private(&root).unwrap();
        let disk = DiskBudget::new(directory.handle().try_clone_to_owned().unwrap()).unwrap();
        for supply in [required - 1, required, required + 1] {
            let observed = (0..16)
                .find_map(|_| {
                    let before = disk.measure().unwrap();
                    let hold = disk
                        .try_reserve_growth(&[DiskGrowth {
                            physical_bytes: 0,
                            stream_bytes: before.available_bytes.checked_sub(supply).unwrap(),
                        }])
                        .unwrap()?;
                    let observed = store.preflight_install(&versions.parent);
                    let after = disk.measure().unwrap();
                    drop(hold);
                    (after == before).then_some(observed)
                })
                .expect("fixture supply changed while testing preflight");
            println!("adopted={adopted} stream supply={supply} required={required}: {observed:?}");
            if supply < required {
                assert!(
                    matches!(observed, Err(Error::Io(e)) if e.kind() == io::ErrorKind::StorageFull)
                );
            } else {
                let capacity = observed.unwrap();
                assert_eq!(
                    (capacity.new_chunk_bytes, capacity.new_manifest_bytes),
                    (0, 0)
                );
            }
        }
        assert_eq!(store.current().unwrap(), Some(*versions.forward.source()));
    }
}

#[cfg(windows)]
#[test]
fn win_store_propagates_recovery_sharing_errors_and_rejects_damaged_current() {
    use nacre_host::windows::{
        commit::{Operation, PublishError},
        files::{Directory, Name, ReaderShare},
    };

    let scratch = Scratch::new();
    let root = scratch.0.join("sharing");
    let store = Store::open(&root).unwrap();
    let field = 0.75_f32.to_le_bytes();
    let digest = chunk_hash(&field).unwrap();
    store.windows.prepare_shard(&hex(digest)[..2]).unwrap();
    let slot = win_interrupt_record(&store.chunk_path(digest), &field, Operation::FlushIntent);
    drop(store);
    let redo = Directory::open_private(slot.parent().unwrap()).unwrap();
    let pin = redo
        .open_read(&Name::text("slot-a").unwrap(), ReaderShare::Pinned)
        .unwrap();
    let Err(Error::Io(error)) = Store::open(&root) else {
        panic!("recovery suppressed a slot sharing failure");
    };
    let publish = error
        .get_ref()
        .unwrap()
        .downcast_ref::<PublishError>()
        .unwrap();
    assert_eq!(publish.error.raw_os_error(), Some(32));
    assert!(publish.recovery_record().is_none());
    drop(pin);
    assert_eq!(
        Store::open(&root).unwrap().read_field(digest, 1).unwrap(),
        field
    );

    let versions = Versions::new();
    let root = scratch.0.join("current");
    let store = versions.receiver(&root);
    let pointer = root.join("current");
    let id = store.stamp(&pointer).unwrap().identity;
    fs::write(&pointer, [0]).unwrap();
    assert_eq!(store.stamp(&pointer).unwrap().identity, id);
    drop(store);
    assert!(
        matches!(Store::open(&root), Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
    );
}

#[cfg(unix)]
#[test]
fn cold_manifest_and_preflight_leave_the_store_untouched() {
    use std::os::unix::fs::PermissionsExt;

    fn snapshot(root: &Path) -> Vec<(PathBuf, u32, Option<Vec<u8>>)> {
        fn visit(root: &Path, dir: &Path, entries: &mut Vec<(PathBuf, u32, Option<Vec<u8>>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let metadata = entry.metadata().unwrap();
                entries.push((
                    path.strip_prefix(root).unwrap().to_owned(),
                    metadata.permissions().mode(),
                    metadata.is_file().then(|| fs::read(&path).unwrap()),
                ));
                if metadata.is_dir() {
                    visit(root, &path, entries);
                }
            }
        }

        let mut entries = Vec::new();
        visit(root, root, &mut entries);
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    let versions = Versions::new();
    let scratch = Scratch::new();
    let root = scratch.0.join("receiver");
    let store = versions.receiver(&root);
    let lease = store.write_lock(None).unwrap();
    // A read must neither take the held writer lease nor clean this stage.
    fs::write(root.join(".staging/.tmp-abandoned"), b"incomplete").unwrap();
    let before = snapshot(&root);
    let id = versions.parent.model_hash();
    assert_eq!(Store::read_manifest_at(&root, id).unwrap(), versions.parent);
    let capacity = store.preflight_install(&versions.parent).unwrap();
    assert_eq!(capacity.new_manifest_bytes, 0);
    assert_eq!(capacity.new_chunk_bytes, 0);
    assert_eq!(snapshot(&root), before);
    println!(
        "compared {} names, file contents and modes with the writer lease held",
        before.len()
    );
    drop(lease);

    let absent = scratch.0.join("absent");
    assert!(matches!(
        Store::read_manifest_at(&absent, id),
        Err(Error::Unavailable(digest)) if digest == id
    ));
    assert!(!absent.try_exists().unwrap());
}

#[cfg(unix)]
#[test]
fn measured_shortfall_and_native_error_are_distinct() {
    use crate::capacity::with_disk_sample;

    let versions = Versions::new();
    let store = &versions.remote;
    let required = crate::RELEASE_BYTES as u128;
    type Sample = fn(&Path) -> Result<u128>;
    let samples: [(Sample, u128); 3] = [
        (|_| Ok(crate::RELEASE_BYTES as u128 - 1), required - 1),
        (|_| Ok(crate::RELEASE_BYTES as u128), required),
        (|_| Ok(crate::RELEASE_BYTES as u128 + 1), required + 1),
    ];
    for (sample, available) in samples {
        let result = with_disk_sample(sample, || store.preflight_install(&versions.parent));
        println!("required={required} bytes available={available} bytes: {result:?}");
        if available < required {
            assert!(matches!(
                result,
                Err(Error::Capacity { required: r, available: a }) if r == required && a == available
            ));
        } else {
            assert_eq!(result.unwrap().peak_extra_bytes(), required);
        }
    }

    let sample = |path: &Path| {
        if path.ends_with(".staging") {
            Ok(0)
        } else {
            Ok(u128::MAX)
        }
    };
    with_disk_sample(sample, || {
        assert!(store.preflight_install(&versions.parent).is_ok());
        let result = store.publish(versions.forward.source(), &versions.parent, |_| Ok(()));
        println!("successful entry check followed by staging supply=0 bytes: {result:?}");
        assert!(matches!(
            result,
            Err(Error::Capacity { required: r, available: 0 }) if r == required
        ));
    });
    assert_eq!(store.current().unwrap(), None);
    assert_eq!(
        fs::read_dir(store.root.join(".staging")).unwrap().count(),
        0
    );

    let id = versions.parent.model_hash();
    let manifest = store.manifest_path(id);
    fs::remove_file(&manifest).unwrap();
    fs::create_dir(&manifest).unwrap();
    let errno = rustix::io::Errno::ISDIR.raw_os_error();
    let captured = store.with_preserved_read_io(|reader| {
        assert!(matches!(
            reader.read_manifest(id),
            Err(Error::Io(error)) if error.raw_os_error() == Some(errno)
        ));
    });
    assert_eq!(captured.unwrap_err().raw_os_error(), Some(errno));
    println!("manifest read and callback retain OS errno {errno}");
}

#[cfg(unix)]
#[test]
fn changed_identity_with_restored_mtime_is_detected() {
    use std::os::unix::fs::MetadataExt;

    let versions = Versions::new();
    let store = &versions.remote;
    let id = versions.parent.model_hash();
    let mut available = store.pin_availability(id).unwrap();
    let path = store.manifest_path(id);
    let before = fs::metadata(&path).unwrap();
    let mtime = before.modified().unwrap();
    let replacement = store.root.join("replacement-manifest");
    let file = File::create(&replacement).unwrap();
    file.set_len(before.len()).unwrap();
    file.set_times(fs::FileTimes::new().set_modified(mtime))
        .unwrap();
    drop(file);
    fs::rename(replacement, &path).unwrap();
    let after = fs::metadata(&path).unwrap();
    assert_ne!(before.ino(), after.ino());
    assert_eq!(before.len(), after.len());
    assert_eq!(mtime, after.modified().unwrap());
    assert!(matches!(available.refresh(), Err(Error::Unavailable(digest)) if digest == id));
    println!("replaced manifest with the same length and mtime failed pin refresh");
}

#[cfg(unix)]
#[test]
fn fixed_cwd_writer_reopens_the_absolute_store() {
    const CHILD_ROOT: &str = "NACRE_TEST_PINNED_CWD_ROOT";
    if let Some(root) = std::env::var_os(CHILD_ROOT) {
        let absolute = Store::open(PathBuf::from(root).join("receiver")).unwrap();
        let release = absolute.current().unwrap().unwrap();
        let expected = absolute.read_manifest(release.point.model).unwrap();
        let pinned = Store::open_in_pinned_cwd("receiver").unwrap();
        assert_eq!(pinned.current().unwrap(), Some(release));
        assert_eq!(
            pinned.pin(&release, |_| Ok(())).unwrap().manifest(),
            &expected
        );
        assert!(pinned.root.is_relative());
        return;
    }

    let versions = Versions::new();
    let scratch = Scratch::new();
    let store = versions.receiver(&scratch.0.join("receiver"));
    assert!(store.root.is_absolute());
    drop(store);
    // Set the cwd before starting the child so the test harness and all
    // store handles see the same cwd for the full lifetime of the writer.
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(&scratch.0)
        .env(CHILD_ROOT, fs::canonicalize(&scratch.0).unwrap())
        .args([
            "--exact",
            "disk::tests::fixed_cwd_writer_reopens_the_absolute_store",
        ])
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    let stdout = String::from_utf8(child.stdout).unwrap();
    assert!(stdout.contains("1 passed; 0 failed"), "{stdout}");
    println!("relative pinned reopen read the same manifest as the absolute writer");
}

#[cfg(unix)]
#[test]
fn final_pointer_check_rejects_lost_target_dependency() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let path = scratch.0.join("receiver");
    let store = versions.receiver(&path);
    let patch = versions
        .forward
        .verify(&versions.parent, |_, _| Ok(()))
        .unwrap();
    let id = versions.child.model_hash();
    let mut synced = false;
    let result = store.install_with(
        &patch,
        |digest, length| versions.remote.transfer_chunk(digest, length),
        |stage| {
            if matches!(stage, InstallStage::Current(WriteStage::Synced)) {
                synced = true;
                fs::remove_file(store.manifest_path(id))?;
            }
            Ok(())
        },
    );
    assert!(synced);
    assert!(matches!(result, Err(Error::Unavailable(digest)) if digest == id));
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened.current().unwrap(),
        Some(*versions.forward.source())
    );
    versions.check(&reopened, versions.forward.source(), &versions.parent);
    versions.install(&reopened).unwrap();
    assert_eq!(
        reopened.current().unwrap(),
        Some(*versions.forward.target())
    );
    println!("losing the target manifest at Synced kept the source current until retry");
}

#[test]
fn atomic_model() {
    let versions = Versions::new();
    let scratch = Scratch::new();
    let root = scratch.0.join("receiver");
    let store = versions.receiver(&root);
    let old = *versions.forward.source();
    let target = *versions.forward.target();
    let fetch = |digest, length| versions.remote.transfer_chunk(digest, length);
    let uninterrupted = |_| Ok(());

    // The free-space sample hook is the Unix statvfs measurement.
    #[cfg(unix)]
    {
        let short = crate::capacity::with_disk_sample(
            |_| Ok(0),
            || {
                store.prepare_release(
                    target,
                    &versions.child,
                    |_, _| panic!("fetch on short disk"),
                    uninterrupted,
                )
            },
        );
        assert!(matches!(short, Err(Error::Capacity { .. })));
    }

    let wrong = store.prepare_release(
        target,
        &versions.child,
        |_, length| {
            let mut bytes = vec![0; length * 4];
            bytes[..4].copy_from_slice(&3.0_f32.to_le_bytes());
            Chunk::new(bytes)
        },
        uninterrupted,
    );
    assert!(matches!(wrong, Err(Error::Invalid(_))));

    let interrupted = store.prepare_release(target, &versions.child, fetch, |stage| {
        if stage == InstallStage::ManifestChecked {
            return Err(io::Error::from(io::ErrorKind::Interrupted).into());
        }
        Ok(())
    });
    assert!(
        matches!(interrupted, Err(Error::Io(error)) if error.kind() == io::ErrorKind::Interrupted)
    );
    let reopened = Store::open(&root).unwrap();
    assert_eq!(reopened.current().unwrap(), Some(old));

    let mut fetched = Vec::new();
    // Use a clean receiver to check the initial transfer, then retry from its
    // retained staged bytes without making any further transfers.
    let clean = versions.receiver(&scratch.0.join("clean"));
    let prepared = clean
        .prepare_release(
            target,
            &versions.child,
            |digest, length| {
                fetched.push(digest);
                fetch(digest, length)
            },
            uninterrupted,
        )
        .unwrap();
    assert_eq!(fetched, versions.forward.missing());
    assert_eq!(clean.current().unwrap(), Some(old));
    drop(prepared);

    let switched = clean
        .prepare_release(
            target,
            &versions.child,
            |_, _| panic!("already staged"),
            uninterrupted,
        )
        .unwrap()
        .activate()
        .unwrap();
    assert_eq!(*switched.release(), target);
    versions.check(&clean, &target, &versions.child);
    versions.check(&clean, &old, &versions.parent);
}
