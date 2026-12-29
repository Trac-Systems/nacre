#![cfg(windows)]

use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Barrier as ThreadBarrier, mpsc},
    thread,
    time::{Duration, Instant},
};

use nacre_host::windows::{
    capacity::{DiskBudget, DiskGrowth},
    commit::{
        Barrier, CommitOptions, Journal, Operation, Progress, PublishError, RecoveryState,
        RepairAuthorization, Stage, StorageAllowance, link_sealed, read_verified_current,
        visit_pending,
    },
    files::{Directory, Name, PinnedFile, ReaderShare},
    lease::{Lease, Mode},
};

fn name(value: &str) -> Name {
    Name::text(value).unwrap()
}

fn no_fault(_: Barrier) -> io::Result<()> {
    Ok(())
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> (Self, Directory) {
        let root =
            PathBuf::from(std::env::var_os("NACRE_TEST_FILE_ROOT").expect("NACRE_TEST_FILE_ROOT"));
        let directory = Directory::open(&root).unwrap();
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).unwrap();
        let label = format!("commit-{:016x}", u64::from_le_bytes(random));
        let fixture = directory.create_private_child(&name(&label)).unwrap();
        (Self(root.join(label)), fixture)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("cleanup {}: {error}", self.0.display());
        }
    }
}

fn bytes(file: &PinnedFile) -> Vec<u8> {
    let mut buffer = vec![0; usize::try_from(file.stamp().unwrap().length).unwrap()];
    file.io().read_exact_at(0, &mut buffer).unwrap();
    buffer
}

fn read(directory: &Directory, target: &Name) -> Vec<u8> {
    bytes(&directory.open_read(target, ReaderShare::Pinned).unwrap())
}

fn inject(actual: Barrier, at: Barrier) -> io::Result<()> {
    if actual == at {
        Err(io::Error::other(format!("injected at {at:?}")))
    } else {
        Ok(())
    }
}

#[test]
fn win_no_replace_two_publishers_and_failed_cleanup_preserve_winner() {
    let (_fixture, dir) = Fixture::new();
    let barrier = ThreadBarrier::new(2);
    let target = name("winner");
    let stages = [b"one".as_slice(), b"complete second generation".as_slice()].map(|payload| {
        let stage = Stage::create(&dir).unwrap();
        stage.write_at(0, payload).unwrap();
        (payload, stage)
    });
    let results = thread::scope(|scope| {
        let workers = stages.map(|(payload, mut stage)| {
            let (dir, barrier, target) = (&dir, &barrier, &target);
            scope.spawn(move || {
                barrier.wait();
                let result = stage.publish_new(dir, target, &mut no_fault);
                (payload, result)
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    let accepted: Vec<_> = results
        .iter()
        .filter(|(_, result)| result.is_ok())
        .collect();
    assert_eq!(accepted.len(), 1);
    let refused = results
        .iter()
        .find_map(|(_, result)| result.as_ref().err())
        .unwrap();
    assert_eq!(refused.progress, Progress::Unpublished);
    assert_eq!(refused.error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(read(&dir, &target), accepted[0].0);
    for failure in [
        Barrier::Before(Operation::CleanStage),
        Barrier::After(Operation::CleanStage),
    ] {
        let mut stage = Stage::create(&dir).unwrap();
        let stage_name = stage.name().clone();
        stage.write_at(0, b"failed").unwrap();
        let error = stage
            .discard(&mut |barrier| inject(barrier, failure))
            .unwrap_err();
        assert!(error.to_string().contains("injected"));
        drop(stage);
        assert!(dir.probe(&stage_name).unwrap().is_none());
        assert_eq!(read(&dir, &target), accepted[0].0);
    }

    let target = name("published-before-error");
    let mut stage = Stage::create(&dir).unwrap();
    stage.write_at(0, b"complete").unwrap();
    let error = stage
        .publish_new(&dir, &target, &mut |at| {
            inject(at, Barrier::After(Operation::Rename))
        })
        .unwrap_err();
    assert_eq!(error.progress, Progress::Published);
    assert_eq!(read(&dir, &target), b"complete");
}

#[test]
fn win_replaceable_and_pinned_readers() {
    let (_fixture, dir) = Fixture::new();
    let target = name("record");
    let mut first = Stage::create(&dir).unwrap();
    first.write_at(0, b"old generation").unwrap();
    let old_id = first.publish_new(&dir, &target, &mut no_fault).unwrap();
    let lease = Lease::acquire_writer(&dir).unwrap();
    let reader = dir.open_read(&target, ReaderShare::Pinned).unwrap();
    let replaceable = dir.open_read(&target, ReaderShare::Replaceable).unwrap();
    let mut second = Stage::create(&dir).unwrap();
    second.write_at(0, b"new generation complete").unwrap();
    let unrelated = Lease::acquire(&dir, &name("unrelated"), Mode::Exclusive).unwrap();
    let wrong = second
        .replace(&dir, &target, old_id, &unrelated, &mut no_fault)
        .unwrap_err();
    assert_eq!(wrong.error.kind(), io::ErrorKind::PermissionDenied);
    drop(unrelated);
    let stopped = second
        .replace(&dir, &target, old_id, &lease, &mut no_fault)
        .unwrap_err();
    assert!(stopped.retryable_sharing(), "{stopped}");
    assert_eq!(bytes(&reader), b"old generation");
    assert_eq!(read(&dir, &target), b"old generation");
    drop(reader);
    let new_id = second
        .replace(&dir, &target, old_id, &lease, &mut no_fault)
        .unwrap();
    assert_ne!(new_id, old_id);
    assert_eq!(read(&dir, &target), b"new generation complete");
    assert_eq!(bytes(&replaceable), b"old generation");
    let old = replaceable.stamp().unwrap();
    println!(
        "link counts 0, 1, 2: replaced pinned old object has {} links",
        old.links
    );
    assert_eq!(old.links, 0);
    assert!(old.require_single_link().is_err());
    let refused = Stage::create(&dir)
        .unwrap()
        .replace(&dir, &target, old_id, &lease, &mut no_fault)
        .unwrap_err();
    assert_eq!(refused.progress, Progress::Unpublished);
    assert_eq!(read(&dir, &target), b"new generation complete");
}

struct ChildFixture {
    child: Child,
    stdin: ChildStdin,
    stdout: mpsc::Receiver<String>,
}

impl ChildFixture {
    fn start(test: &str, vars: &[(&str, &OsStrOrPath<'_>)]) -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args([
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]);
        for &(name, value) in vars {
            command.env(name, value.as_os_str());
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if send.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            stdout: receive,
        }
    }

    fn wait_for(&self, text: &str) {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let line = self
                .stdout
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .unwrap();
            println!("child: {line}");
            if line.contains(text) {
                return;
            }
        }
    }
}

enum OsStrOrPath<'a> {
    Text(&'a str),
    Path(&'a Path),
}

impl OsStrOrPath<'_> {
    fn as_os_str(&self) -> &std::ffi::OsStr {
        match self {
            Self::Text(value) => std::ffi::OsStr::new(value),
            Self::Path(value) => value.as_os_str(),
        }
    }
}

impl Drop for ChildFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
#[ignore = "spawned by the Windows lease fixture"]
fn lease_child() {
    let directory = Directory::open_private(Path::new(
        &std::env::var_os("LEDGER_LEASE_CHILD_ROOT").unwrap(),
    ))
    .unwrap();
    let name = name("owner-lease");
    let mode = if std::env::var("LEDGER_LEASE_CHILD_MODE").unwrap() == "shared" {
        Mode::Shared
    } else {
        Mode::Exclusive
    };
    let budget = DiskBudget::new(directory.handle().try_clone_to_owned().unwrap()).unwrap();
    let Some(lease) = Lease::try_acquire_budgeted(&directory, &name, mode, &budget).unwrap() else {
        println!("\nlease is busy");
        return;
    };
    println!("\nlease acquired");
    io::stdout().flush().unwrap();
    let mut line = String::new();
    io::stdin().read_line(&mut line).unwrap();
    drop(lease);
    println!("lease released");
}

#[test]
fn win_lease_two_processes_release_and_stale_owner() {
    let (fixture, directory) = Fixture::new();
    let target = name("owner-lease");
    let budget = DiskBudget::new(directory.handle().try_clone_to_owned().unwrap()).unwrap();
    let spawn = |mode: &str| {
        ChildFixture::start(
            "lease_child",
            &[
                ("LEDGER_LEASE_CHILD_ROOT", &OsStrOrPath::Path(&fixture.0)),
                ("LEDGER_LEASE_CHILD_MODE", &OsStrOrPath::Text(mode)),
            ],
        )
    };
    let lease = Lease::try_acquire_budgeted(&directory, &target, Mode::Exclusive, &budget)
        .unwrap()
        .unwrap();
    let id = lease.identity();
    assert!(fs::remove_file(fixture.0.join("owner-lease")).is_err());
    let mut contender = spawn("exclusive");
    contender.wait_for("lease is busy");
    assert!(contender.child.wait().unwrap().success());
    drop(lease);

    let mut child = spawn("exclusive");
    child.wait_for("lease acquired");
    assert!(
        Lease::try_acquire_budgeted(&directory, &target, Mode::Shared, &budget)
            .unwrap()
            .is_none()
    );
    writeln!(child.stdin, "release").unwrap();
    child.wait_for("lease released");
    assert!(child.child.wait().unwrap().success());
    let shared = Lease::acquire(&directory, &target, Mode::Shared).unwrap();
    let mut child = spawn("shared");
    child.wait_for("lease acquired");
    assert!(
        Lease::try_acquire_budgeted(&directory, &target, Mode::Exclusive, &budget)
            .unwrap()
            .is_none()
    );
    drop(shared);
    assert!(
        Lease::try_acquire_budgeted(&directory, &target, Mode::Exclusive, &budget)
            .unwrap()
            .is_none()
    );
    child.child.kill().unwrap();
    child.child.wait().unwrap();
    let regained = Lease::try_acquire_budgeted(&directory, &target, Mode::Exclusive, &budget)
        .unwrap()
        .unwrap();
    assert_eq!(regained.identity(), id);
    println!(
        "lease identity {id:?}: failed while a process held it, reacquired after process death"
    );
}

fn journal<'a>(
    dir: &'a Directory,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> io::Result<Journal<'a>> {
    Journal::open(dir, &name("redo"), &name("current"), hook)
}

fn payload(generation: u64) -> Vec<u8> {
    // Crosses the redo stream buffer boundary with a small deterministic fixture.
    let len = if generation == 1 {
        13
    } else {
        64 * 1024 + generation as usize
    };
    (0..len)
        .map(|offset| ((offset as u64 + generation) % 251) as u8)
        .collect()
}

fn write(
    journal: &mut Journal<'_>,
    generation: u64,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<nacre_host::windows::commit::Receipt, nacre_host::windows::commit::PublishError> {
    let payload = payload(generation);
    journal.commit(
        payload.as_slice(),
        payload.len() as u64,
        true,
        |stage| {
            assert_eq!(stage.length()?, payload.len() as u64);
            let mut observed = vec![0; payload.len()];
            stage.read_exact_at(0, &mut observed)?;
            assert_eq!(observed, payload);
            Ok(())
        },
        hook,
    )
}

fn require_generation(dir: &Directory, min: u64, max: u64) -> u64 {
    let journal = journal(dir, &mut no_fault).unwrap();
    let observed = journal.generation().unwrap_or(0);
    println!("generation {observed}: expected {min}..={max}");
    assert!((min..=max).contains(&observed));
    if observed == 0 {
        assert!(dir.probe(&name("current")).unwrap().is_none());
    } else {
        assert_eq!(
            bytes(&journal.read(ReaderShare::Pinned).unwrap()),
            payload(observed)
        );
    }
    observed
}

#[test]
fn win_redo_faults_before_and_after_each_step_and_retry() {
    let (_fixture, dir) = Fixture::new();
    for (index, operation) in [
        Operation::BootstrapDirectory,
        Operation::AcquireLease,
        Operation::BootstrapSlot,
        Operation::BootstrapFlush,
    ]
    .into_iter()
    .enumerate()
    {
        for (side, failure) in [Barrier::Before(operation), Barrier::After(operation)]
            .into_iter()
            .enumerate()
        {
            let test = dir
                .create_private_child(&name(&format!("bootstrap-{index}-{side}")))
                .unwrap();
            let error = journal(&test, &mut |at| inject(at, failure)).err().unwrap();
            assert!(error.to_string().contains("injected"));
            assert_eq!(require_generation(&test, 0, 0), 0);
            let mut store = journal(&test, &mut no_fault).unwrap();
            assert_eq!(write(&mut store, 1, &mut no_fault).unwrap().generation, 1);
        }
    }

    for (index, operation) in [
        Operation::CreateStage,
        Operation::ResetSlot,
        Operation::WriteHeader,
        Operation::WritePayload,
        Operation::WriteStage,
        Operation::SealStage,
        Operation::FlushStage,
        Operation::WriteIntent,
        Operation::FlushIntent,
        Operation::Rename,
        Operation::WriteCompletion,
        Operation::FlushCompletion,
    ]
    .into_iter()
    .enumerate()
    {
        for (side, failure) in [Barrier::Before(operation), Barrier::After(operation)]
            .into_iter()
            .enumerate()
        {
            let test = dir
                .create_private_child(&name(&format!("steps-{index}-{side}")))
                .unwrap();
            {
                let mut store = journal(&test, &mut no_fault).unwrap();
                assert_eq!(write(&mut store, 1, &mut no_fault).unwrap().generation, 1);
                let error = write(&mut store, 2, &mut |at| inject(at, failure)).unwrap_err();
                println!("{failure:?}: expected failure, observed {error}");
                assert!(error.error.to_string().contains("injected"));
                let published = matches!(
                    failure,
                    Barrier::After(Operation::Rename)
                        | Barrier::Before(Operation::WriteCompletion | Operation::FlushCompletion)
                        | Barrier::After(Operation::WriteCompletion | Operation::FlushCompletion)
                );
                let recovery_required = published
                    || matches!(
                        failure,
                        Barrier::After(Operation::WriteIntent)
                            | Barrier::Before(Operation::FlushIntent | Operation::Rename)
                            | Barrier::After(Operation::FlushIntent)
                    );
                assert_eq!(
                    error.progress,
                    if published {
                        Progress::Published
                    } else {
                        Progress::Unpublished
                    }
                );
                assert_eq!(error.recovery_required, recovery_required);
                assert_eq!(
                    read(&test, &name("current")),
                    payload(if published { 2 } else { 1 })
                );
                if recovery_required {
                    let retry = write(&mut store, 2, &mut no_fault).unwrap_err();
                    assert_eq!(retry.progress, error.progress);
                    assert!(retry.recovery_required);
                    assert!(!retry.retryable_sharing());
                }
            }
            // After a complete intent is written, the process's OS cache
            // still contains it even if the durability flush was interrupted.
            let replayed = matches!(
                operation,
                Operation::FlushIntent
                    | Operation::Rename
                    | Operation::WriteCompletion
                    | Operation::FlushCompletion
            ) || failure == Barrier::After(Operation::WriteIntent);
            let generation = if replayed { 2 } else { 1 };
            assert_eq!(
                require_generation(&test, generation, generation),
                generation
            );
            assert_eq!(
                require_generation(&test, generation, generation),
                generation
            );
            let mut store = journal(&test, &mut no_fault).unwrap();
            assert_eq!(
                write(&mut store, generation + 1, &mut no_fault)
                    .unwrap()
                    .generation,
                generation + 1
            );
        }
    }

    // Exercise both slots and their reuse, including failure in the second
    // chunk of the new payload while the previous complete generation remains.
    for (index, operation) in [Operation::WritePayload, Operation::WriteStage]
        .into_iter()
        .enumerate()
    {
        let test = dir
            .create_private_child(&name(&format!("second-chunk-{index}")))
            .unwrap();
        let mut store = journal(&test, &mut no_fault).unwrap();
        for generation in 1..=2 {
            write(&mut store, generation, &mut no_fault).unwrap();
        }
        let mut calls = 0;
        let result = write(&mut store, 3, &mut |at| {
            if at == Barrier::Before(operation) {
                calls += 1;
                if calls == 2 {
                    return inject(at, at);
                }
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(calls, 2);
        drop(store);
        assert_eq!(require_generation(&test, 2, 2), 2);
    }
}

#[test]
fn win_redo_reopen_preserves_publication_progress() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    for seed in [0, 1] {
        for (index, cut) in [
            Barrier::Before(Operation::ReplayRename),
            Barrier::After(Operation::ReplayRename),
            Barrier::Before(Operation::PinCurrent),
            Barrier::After(Operation::PinCurrent),
            Barrier::Before(Operation::FlushCompletion),
            Barrier::After(Operation::FlushCompletion),
            Barrier::Before(Operation::VerifyCurrent),
            Barrier::After(Operation::VerifyCurrent),
        ]
        .into_iter()
        .enumerate()
        {
            let case = root
                .create_private_child(&name(&format!("replay-{seed}-{index}")))
                .unwrap();
            let mut store = journal(&case, &mut no_fault).unwrap();
            if seed == 1 {
                write(&mut store, 1, &mut no_fault).unwrap();
            }
            let fail = write(&mut store, seed + 1, &mut |at| {
                inject(at, Barrier::After(Operation::WriteIntent))
            })
            .unwrap_err();
            assert!(fail.recovery_required);
            assert!(store.read(ReaderShare::Pinned).is_err());
            drop(store);

            let error = journal(&case, &mut |at| inject(at, cut)).err().unwrap();
            let failure = error
                .get_ref()
                .unwrap()
                .downcast_ref::<nacre_host::windows::commit::PublishError>()
                .unwrap();
            let current = case.probe(&target).unwrap();
            let expected = if cut == Barrier::Before(Operation::ReplayRename) {
                Progress::Unpublished
            } else {
                Progress::Published
            };
            println!("seed {seed}, {cut:?}: {failure}, target={current:?}");
            assert_eq!(failure.progress, expected);
            assert!(failure.recovery_required);
            if expected == Progress::Published {
                assert_eq!(read(&case, &target), payload(seed + 1));
            } else if seed == 1 {
                assert_eq!(read(&case, &target), payload(1));
            } else {
                assert!(current.is_none());
            }
            assert_eq!(require_generation(&case, seed + 1, seed + 1), seed + 1);
        }
    }
}

#[test]
fn win_redo_measures_volume_at_rename_and_completion() {
    let (_fixture, root) = Fixture::new();
    let budget = DiskBudget::new(root.handle().try_clone_to_owned().unwrap()).unwrap();
    let mut store = journal(&root, &mut no_fault).unwrap();
    for generation in 1..=2 {
        write(&mut store, generation, &mut |at| {
            if matches!(at, Barrier::Before(Operation::Rename)
                | Barrier::After(Operation::Rename | Operation::FlushCompletion))
            {
                let space = budget.measure()?;
                let unit = space.allocation_unit.get();
                let free = space.volume_free_bytes;
                let full_clusters = free - free % unit;
                let target = root.probe(&name("current"))?;
                let observed = [full_clusters.saturating_sub(unit), full_clusters].map(|bytes| {
                    budget.try_reserve_growth(&[DiskGrowth {
                        physical_bytes: bytes,
                        stream_bytes: 0,
                    }]).map(|guard| guard.is_some())
                });
                println!(
                    "generation {generation} {at:?} unit={unit} physical_free={free} caller_free={} target={target:?} competing={observed:?}",
                    space.available_bytes
                );
            }
            Ok(())
        }).unwrap();
    }
}

#[test]
fn win_redo_short_payload_bounds_and_conflicting_destination() {
    let (_fixture, dir) = Fixture::new();
    for (index, input) in [b"ab".as_slice(), b"abc".as_slice(), b"abcd".as_slice()]
        .into_iter()
        .enumerate()
    {
        let case = dir
            .create_private_child(&name(&format!("length-{index}")))
            .unwrap();
        let mut store = journal(&case, &mut no_fault).unwrap();
        let observed = store.commit(input, 3, false, |_| Ok(()), &mut no_fault);
        println!(
            "{} input bytes against 3 declared: expected success={}, observed {observed:?}",
            input.len(),
            index == 1
        );
        assert_eq!(observed.is_ok(), index == 1);
        drop(store);
        assert_eq!(
            require_generation_without_payload(&case),
            u64::from(index == 1)
        );
    }
    let target = name("current");
    for (label, contents) in [
        ("different", b"external winner".to_vec()),
        ("identical", payload(1)),
    ] {
        let case = dir.create_private_child(&name(label)).unwrap();
        let mut store = journal(&case, &mut no_fault).unwrap();
        let mut winner = Stage::create(&case).unwrap();
        winner.write_at(0, &contents).unwrap();
        winner.seal().unwrap();
        let mut inserted = None;
        let error = write(&mut store, 1, &mut |at| {
            if at == Barrier::Before(Operation::Rename) {
                inserted = Some(winner.publish_new(&case, &target, &mut no_fault).unwrap());
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.progress, Progress::Unpublished);
        assert!(error.recovery_required);
        assert_eq!(error.error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(error.recovery_state(), RecoveryState::DestinationOccupied);
        assert_eq!(
            write(&mut store, 1, &mut no_fault)
                .unwrap_err()
                .recovery_state(),
            RecoveryState::DestinationOccupied
        );
        drop(store);
        for _ in 0..2 {
            let failure = Journal::open_with_progress(&case, &name("redo"), &target, &mut no_fault)
                .err()
                .unwrap();
            assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(failure.recovery_state(), RecoveryState::DestinationOccupied);
            assert_eq!(
                case.probe(&target).unwrap().map(|stamp| stamp.identity),
                inserted
            );
            assert_eq!(read(&case, &target), contents);
        }
        case.with_native_path(|path| fs::remove_file(path.join("current")))
            .unwrap();
        assert_eq!(require_generation(&case, 1, 1), 1);
    }

    let case = dir
        .create_private_child(&name("previous-identity"))
        .unwrap();
    let mut store = journal(&case, &mut no_fault).unwrap();
    let previous = write(&mut store, 1, &mut no_fault).unwrap().identity;
    let error = write(&mut store, 2, &mut |at| {
        inject(at, Barrier::After(Operation::WriteIntent))
    })
    .unwrap_err();
    assert!(error.recovery_required);
    drop(store);
    let lease = Lease::acquire_writer(&case).unwrap();
    let mut stage = Stage::create(&case).unwrap();
    stage.write_at(0, &payload(1)).unwrap();
    stage.seal().unwrap();
    let independent = stage
        .replace(&case, &target, previous, &lease, &mut no_fault)
        .unwrap();
    drop(lease);
    assert_eq!(
        journal(&case, &mut no_fault).err().unwrap().kind(),
        io::ErrorKind::InvalidData,
    );
    assert_eq!(case.probe(&target).unwrap().unwrap().identity, independent);
    assert_eq!(read(&case, &target), payload(1));
}

fn require_generation_without_payload(dir: &Directory) -> u64 {
    journal(dir, &mut no_fault)
        .unwrap()
        .generation()
        .unwrap_or(0)
}

#[test]
fn win_redo_restores_acknowledged_target_then_replays_idempotently() {
    let (fixture, directory) = Fixture::new();
    for generation in 1..=3 {
        let expected = {
            let mut store = journal(&directory, &mut no_fault).unwrap();
            write(&mut store, generation, &mut no_fault).unwrap()
        };
        fs::remove_file(fixture.0.join("current")).unwrap();
        assert_eq!(
            require_generation(&directory, generation, generation),
            generation
        );
        let rebuilt = directory.probe(&name("current")).unwrap().unwrap().identity;
        println!(
            "generation {generation}: expected rebuilt identity and the acknowledged bytes, observed {rebuilt:?}"
        );
        // NTFS can recycle a record number after the last open closes, so
        // correctness hinges on exact bytes and stable identity on replay.
        assert_eq!(expected.generation, generation);
        assert_eq!(
            require_generation(&directory, generation, generation),
            generation
        );
        assert_eq!(
            directory.probe(&name("current")).unwrap().unwrap().identity,
            rebuilt
        );
    }
}

const UNLIMITED: StorageAllowance = StorageAllowance::UNLIMITED;
const MUTABLE: CommitOptions = CommitOptions {
    sealed: false,
    allowance: UNLIMITED,
};

fn replace_bytes(
    store: &mut Journal<'_>,
    bytes: &[u8],
    options: CommitOptions,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<nacre_host::windows::commit::Receipt, PublishError> {
    store.commit_with_allowance(bytes, bytes.len() as u64, options, |_| Ok(()), hook)
}

fn recover_only<'a>(
    dir: &'a Directory,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<Journal<'a>, PublishError> {
    Journal::open_for_recovery(
        dir,
        &name("redo"),
        &name("current"),
        UNLIMITED,
        |_| Ok(()),
        hook,
    )
    .map(|(journal, _)| journal)
}

fn create_private_bytes(dir: &Directory, target: &Name, contents: &[u8]) {
    let file = dir.create_file(target).unwrap();
    file.io().write_all_at(0, contents).unwrap();
    file.io().flush().unwrap();
}

fn assert_cleanup_flush(cleanup: &[Barrier], intent: bool) {
    // A write that reached its intent keeps the log for recovery. An earlier
    // error can truncate and flush the slot, reported as one flush pair.
    const FLUSH: [Barrier; 2] = [
        Barrier::Before(Operation::RollbackFlush),
        Barrier::After(Operation::RollbackFlush),
    ];
    assert!(
        cleanup.is_empty() || (!intent && cleanup == FLUSH),
        "{cleanup:?}"
    );
}

fn write_intent_reached(trace: &[Barrier], interrupt_at: usize) -> bool {
    trace[..=interrupt_at].contains(&Barrier::After(Operation::WriteIntent))
}

#[test]
fn win_adopted_file_survives_every_first_replacement_barrier() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let old = b"existing standalone file";
    let new = b"first journal replacement";
    let prepare = |label: &str| {
        let case = root.create_private_child(&name(label)).unwrap();
        create_private_bytes(&case, &target, old);
        case
    };
    let options = CommitOptions {
        sealed: true,
        ..MUTABLE
    };
    let control = prepare("adoption-control");
    let mut trace = Vec::new();
    replace_bytes(
        &mut journal(&control, &mut no_fault).unwrap(),
        new,
        options,
        &mut |at| {
            trace.push(at);
            Ok(())
        },
    )
    .unwrap();
    for (interrupt_at, barrier) in trace.iter().enumerate() {
        let case = prepare(&format!("adoption-{interrupt_at}"));
        let id = case.probe(&target).unwrap().unwrap().identity;
        let mut store = journal(&case, &mut no_fault).unwrap();
        assert_eq!(store.generation(), Some(0));
        assert_eq!(store.read(ReaderShare::Replaceable).unwrap().identity(), id);
        let mut step = 0;
        let mut cleanup = Vec::new();
        let error = replace_bytes(&mut store, new, options, &mut |at| {
            if step > interrupt_at {
                // Only the measured cleanup may follow the injected error.
                cleanup.push(at);
                return Ok(());
            }
            assert_eq!(at, trace[step]);
            let current = step;
            step += 1;
            if current == interrupt_at {
                inject(at, at)
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(step, interrupt_at + 1);
        assert_cleanup_flush(&cleanup, write_intent_reached(&trace, interrupt_at));
        assert!(error.error.to_string().contains("injected"));
        drop(store);
        let expected = write_intent_reached(&trace, interrupt_at);
        for _ in 0..2 {
            let reopened = journal(&case, &mut no_fault).unwrap();
            assert_eq!(reopened.generation(), Some(u64::from(expected)));
            assert_eq!(
                bytes(&reopened.read(ReaderShare::Pinned).unwrap()),
                if expected { new.as_slice() } else { old }
            );
        }
        println!(
            "adoption barrier {interrupt_at} {barrier:?}: recovered generation {}",
            u64::from(expected)
        );
    }
}

fn damaged_target(root: &Directory, label: &str) -> (Directory, RepairAuthorization) {
    let case = root.create_private_child(&name(label)).unwrap();
    replace_bytes(
        &mut journal(&case, &mut no_fault).unwrap(),
        b"old complete payload",
        MUTABLE,
        &mut no_fault,
    )
    .unwrap();
    let file = case.open_mutable(&name("current")).unwrap();
    file.io().set_len(3).unwrap();
    file.io().write_all_at(0, b"bad").unwrap();
    file.io().flush().unwrap();
    let stamp = file.stamp().unwrap();
    drop(file);
    (
        case,
        RepairAuthorization {
            identity: stamp.identity,
            length: stamp.length,
        },
    )
}

fn repair_fixture(
    store: &mut Journal<'_>,
    authorization: RepairAuthorization,
    hook: &mut impl FnMut(Barrier) -> io::Result<()>,
) -> Result<nacre_host::windows::commit::RepairReceipt, PublishError> {
    let new = b"repaired complete payload";
    let options = CommitOptions {
        sealed: true,
        ..MUTABLE
    };
    store.repair(
        authorization,
        new.as_slice(),
        new.len() as u64,
        options,
        |_| Ok(()),
        hook,
    )
}

fn check_repair(case: &Directory, expected: bool) {
    let reopened = recover_only(case, &mut no_fault).unwrap();
    assert_eq!(reopened.generation(), Some(if expected { 2 } else { 1 }));
    let contents = bytes(&reopened.read(ReaderShare::Pinned).unwrap());
    assert_eq!(
        contents.as_slice(),
        if expected {
            b"repaired complete payload".as_slice()
        } else {
            b"bad"
        }
    );
    assert_eq!(reopened.validate_current().is_ok(), expected);
}

#[test]
fn win_exact_repair_survives_every_publication_barrier() {
    let (_fixture, root) = Fixture::new();
    let (control, authorization) = damaged_target(&root, "repair-control");
    assert!(journal(&control, &mut no_fault).is_err());
    let mut store = recover_only(&control, &mut no_fault).unwrap();
    for length in [authorization.length - 1, authorization.length + 1] {
        let wrong = RepairAuthorization {
            length,
            ..authorization
        };
        let failure = repair_fixture(&mut store, wrong, &mut no_fault).unwrap_err();
        assert_eq!(failure.recovery_state(), RecoveryState::None);
    }
    let pin = store.read(ReaderShare::Pinned).unwrap();
    let failure = repair_fixture(&mut store, authorization, &mut no_fault).unwrap_err();
    assert_eq!(failure.error.raw_os_error(), Some(32));
    assert!(failure.retryable_sharing());
    drop(pin);
    let mut trace = Vec::new();
    let receipt = repair_fixture(&mut store, authorization, &mut |at| {
        trace.push(at);
        Ok(())
    })
    .unwrap();
    assert_eq!(receipt.predecessor, authorization);
    assert_eq!(receipt.publication.generation, 2);
    assert_ne!(receipt.publication.identity, authorization.identity);
    assert!(trace.contains(&Barrier::After(Operation::FlushCompletion)));
    for (interrupt_at, barrier) in trace.iter().enumerate() {
        let (case, authorization) = damaged_target(&root, &format!("repair-{interrupt_at}"));
        let mut store = recover_only(&case, &mut no_fault).unwrap();
        assert!(store.validate_current().is_err());
        let mut step = 0;
        let mut cleanup = Vec::new();
        let failure = repair_fixture(&mut store, authorization, &mut |at| {
            if step > interrupt_at {
                // Only the measured cleanup may follow the injected error.
                cleanup.push(at);
                return Ok(());
            }
            assert_eq!(at, trace[step]);
            let current = step;
            step += 1;
            if current == interrupt_at {
                inject(at, at)
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        assert_eq!(step, interrupt_at + 1);
        assert_cleanup_flush(&cleanup, write_intent_reached(&trace, interrupt_at));
        let published = trace[..=interrupt_at].contains(&Barrier::After(Operation::Rename));
        assert_eq!(
            failure.progress,
            if published {
                Progress::Published
            } else {
                Progress::Unpublished
            }
        );
        assert!(failure.error.to_string().contains("injected"));
        let expected = write_intent_reached(&trace, interrupt_at);
        assert_eq!(failure.recovery_required, expected);
        drop(store);
        check_repair(&case, expected);
        check_repair(&case, expected);
        println!(
            "repair barrier {interrupt_at} {barrier:?}: recovered generation {}",
            if expected { 2 } else { 1 }
        );
    }
}

#[test]
fn win_exact_repair_replays_after_recovery_barriers_and_refuses_another_identity() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let interrupt = |case: &Directory, authorization| {
        let mut store = recover_only(case, &mut no_fault).unwrap();
        let error = repair_fixture(&mut store, authorization, &mut |at| {
            inject(at, Barrier::After(Operation::FlushIntent))
        })
        .unwrap_err();
        assert!(error.recovery_required);
    };
    let (control, authorization) = damaged_target(&root, "repair-replay-control");
    interrupt(&control, authorization);
    let mut trace = Vec::new();
    drop(
        recover_only(&control, &mut |at| {
            trace.push(at);
            Ok(())
        })
        .unwrap(),
    );
    for (interrupt_at, barrier) in trace.iter().enumerate() {
        let (case, authorization) = damaged_target(&root, &format!("repair-replay-{interrupt_at}"));
        interrupt(&case, authorization);
        let mut step = 0;
        let failure = recover_only(&case, &mut |at| {
            assert_eq!(at, trace[step]);
            let current = step;
            step += 1;
            if current == interrupt_at {
                inject(at, at)
            } else {
                Ok(())
            }
        })
        .err()
        .unwrap();
        assert_eq!(step, interrupt_at + 1);
        assert!(failure.error.to_string().contains("injected"));
        check_repair(&case, true);
        println!("repair replay barrier {interrupt_at} {barrier:?}: recovered generation 2");
    }

    let (case, authorization) = damaged_target(&root, "repair-foreign");
    let sibling = name("foreign");
    create_private_bytes(&case, &sibling, b"bad");
    let foreign = case.probe(&sibling).unwrap().unwrap().identity;
    assert_ne!(foreign, authorization.identity);
    let mut store = recover_only(&case, &mut no_fault).unwrap();
    let failure = repair_fixture(
        &mut store,
        RepairAuthorization {
            identity: foreign,
            ..authorization
        },
        &mut no_fault,
    )
    .unwrap_err();
    assert_eq!(failure.recovery_state(), RecoveryState::None);
    drop(store);
    interrupt(&case, authorization);
    case.with_native_path(|path| {
        fs::remove_file(path.join("current"))?;
        fs::rename(path.join("foreign"), path.join("current"))
    })
    .unwrap();
    let failure = recover_only(&case, &mut no_fault).err().unwrap();
    assert_eq!(failure.recovery_state(), RecoveryState::DestinationOccupied);
    assert_eq!(case.probe(&target).unwrap().unwrap().identity, foreign);
    case.with_native_path(|path| fs::remove_file(path.join("current")))
        .unwrap();
    check_repair(&case, true);
}

#[test]
fn win_redo_allowance_accounts_for_bootstrap_log_and_target() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let workspace = name("redo");
    for entries in [3, 4, 5] {
        let case = root
            .create_private_child(&name(&format!("open-credit-{entries}")))
            .unwrap();
        let allowance = StorageAllowance { bytes: 0, entries };
        let observed = Journal::open_with_allowance(
            &case,
            &workspace,
            &target,
            allowance,
            |_| Ok(()),
            &mut no_fault,
        );
        if entries == 3 {
            let failure = observed.err().unwrap();
            assert_eq!(failure.error.kind(), io::ErrorKind::StorageFull);
            assert_eq!(failure.charge.unwrap().entries, 3);
            let (_, retry) = Journal::open_with_allowance(
                &case,
                &workspace,
                &target,
                StorageAllowance {
                    bytes: 0,
                    entries: 1,
                },
                |_| Ok(()),
                &mut no_fault,
            )
            .unwrap();
            assert_eq!(retry.entries, 1);
        } else {
            let (_, charge) = observed.unwrap();
            assert_eq!(charge.entries, 4);
            assert_eq!(charge.allocation_units, 0);
        }
        println!(
            "bootstrap entry supply {entries}: admitted={}",
            entries >= 4
        );
    }

    let budget = DiskBudget::new(root.handle().try_clone_to_owned().unwrap()).unwrap();
    let unit = budget.measure().unwrap().allocation_unit.get();
    let payload = vec![0x51; 4_137];
    let log_len = 75 + 2 * "current".len() as u64 + payload.len() as u64 + 4 + 16;
    let units = log_len.div_ceil(unit) + (payload.len() as u64).div_ceil(unit);
    let exact = units * unit;
    for (index, (bytes, entries, expected)) in [
        (exact - 1, 1, false),
        (exact, 1, true),
        (exact + 1, 1, true),
        (exact, 0, false),
        (exact, 2, true),
    ]
    .into_iter()
    .enumerate()
    {
        let case = root
            .create_private_child(&name(&format!("write-credit-{index}")))
            .unwrap();
        let mut store = journal(&case, &mut no_fault).unwrap();
        let allowance = StorageAllowance { bytes, entries };
        let result = replace_bytes(
            &mut store,
            &payload,
            CommitOptions {
                allowance,
                ..MUTABLE
            },
            &mut no_fault,
        );
        assert_eq!(result.is_ok(), expected);
        match result {
            Ok(receipt) => {
                assert_eq!(receipt.charge.allocation_units, units);
                assert_eq!(receipt.charge.entries, 1);
            }
            Err(error) => {
                assert_eq!(error.error.kind(), io::ErrorKind::StorageFull);
                assert_eq!(error.recovery_state(), RecoveryState::None);
                assert!(case.probe(&target).unwrap().is_none());
            }
        }
        println!(
            "allocation unit {unit}, supply {bytes} B / {entries} entries: admitted={expected}"
        );
    }
}

#[test]
fn win_cancelled_replacement_charges_only_retained_storage() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let payload = [0x51; 4_137];
    let unit = DiskBudget::new(root.handle().try_clone_to_owned().unwrap())
        .unwrap()
        .measure()
        .unwrap()
        .allocation_unit
        .get();
    let redo_units =
        (75 + 2 * "current".len() as u64 + payload.len() as u64 + 4 + 16).div_ceil(unit);
    let exact = (redo_units + (payload.len() as u64).div_ceil(unit)) * unit;

    for (index, cut) in [
        Some(Barrier::After(Operation::WriteStage)),
        Some(Barrier::Before(Operation::WriteIntent)),
        Some(Barrier::After(Operation::WriteIntent)),
        None,
    ]
    .into_iter()
    .enumerate()
    {
        for supplied in [exact - 1, exact, exact + 1] {
            let case = root
                .create_private_child(&name(&format!("cancel-{index}-{supplied}")))
                .unwrap();
            let workspace = name("redo");
            let (mut store, bootstrap) = Journal::open_with_allowance(
                &case,
                &workspace,
                &target,
                StorageAllowance {
                    bytes: 0,
                    entries: 4,
                },
                |_| Ok(()),
                &mut no_fault,
            )
            .unwrap();
            assert_eq!((bootstrap.allocation_units, bootstrap.entries), (0, 4));
            let original = replace_bytes(&mut store, b"old", MUTABLE, &mut no_fault).unwrap();
            let mut reached = false;
            let result = replace_bytes(
                &mut store,
                &payload,
                CommitOptions {
                    allowance: StorageAllowance {
                        bytes: supplied,
                        entries: 1,
                    },
                    ..MUTABLE
                },
                &mut |at| {
                    if cut == Some(at) {
                        reached = true;
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
                    }
                    Ok(())
                },
            );
            let expected = if supplied < exact {
                let error = result.unwrap_err();
                assert_eq!(error.error.kind(), io::ErrorKind::StorageFull);
                assert!(!error.recovery_required);
                assert!(!reached);
                (error.charge.unwrap(), 0, 0)
            } else if let Some(cut) = cut {
                let error = result.unwrap_err();
                assert_eq!(error.error.kind(), io::ErrorKind::Interrupted);
                assert!(reached);
                let intent = cut == Barrier::After(Operation::WriteIntent);
                assert_eq!(error.recovery_required, intent);
                assert_eq!(error.recovery_receipt.is_some(), intent);
                assert_eq!(
                    case.probe(&target).unwrap().unwrap().identity,
                    original.identity
                );
                assert_eq!(read(&case, &target), b"old");
                (
                    error.charge.unwrap(),
                    if intent { redo_units } else { 0 },
                    0,
                )
            } else {
                let receipt = result.unwrap();
                assert_eq!(read(&case, &target), payload);
                (receipt.charge, exact / unit, 1)
            };
            let (charge, units, entries) = expected;
            println!(
                "{cut:?}, allowance {supplied}: charged {} units, {} entries",
                charge.allocation_units, charge.entries
            );
            assert_eq!((charge.allocation_units, charge.entries), (units, entries));
            let redo = case.open_private_child(&workspace).unwrap();
            assert!(redo.probe(&name("pending-stage")).unwrap().is_none());
            assert_eq!(
                redo.probe(&name("slot-b")).unwrap().unwrap().length != 0,
                units != 0
            );
            drop(store);
            if units == 0 {
                let (reopened, charge) = Journal::open_with_allowance(
                    &case,
                    &workspace,
                    &target,
                    StorageAllowance {
                        bytes: 0,
                        entries: 0,
                    },
                    |_| Ok(()),
                    &mut no_fault,
                )
                .unwrap();
                assert_eq!((charge.allocation_units, charge.entries), (0, 0));
                assert_eq!(reopened.generation(), Some(1));
                assert_eq!(
                    reopened.read(ReaderShare::Pinned).unwrap().identity(),
                    original.identity
                );
            }
        }
    }
}

#[test]
fn win_blocked_save_replays_with_the_unspent_allowance() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let workspace = name("redo");
    let payload = [0x51; 4_137];
    let unit = DiskBudget::new(root.handle().try_clone_to_owned().unwrap())
        .unwrap()
        .measure()
        .unwrap()
        .allocation_unit
        .get();
    let stage_units = (payload.len() as u64).div_ceil(unit);
    let intent = 75 + 2 * "current".len() as u64 + payload.len() as u64 + 4;
    let redo_units = intent.div_ceil(unit);
    let commit_bytes = ((intent + 16).div_ceil(unit) + stage_units) * unit;
    let replay_bytes = ((intent + 16 + 44 + 40).div_ceil(unit) - redo_units + stage_units) * unit;
    if unit == 4_096 {
        assert_eq!((commit_bytes, replay_bytes), (16_384, 8_192));
    }

    for supplied in [replay_bytes - 1, replay_bytes, replay_bytes + 1] {
        let case = root
            .create_private_child(&name(&format!("blocked-{supplied}")))
            .unwrap();
        let mut store = journal(&case, &mut no_fault).unwrap();
        let error = replace_bytes(
            &mut store,
            &payload,
            CommitOptions {
                allowance: StorageAllowance {
                    bytes: commit_bytes,
                    entries: 1,
                },
                ..MUTABLE
            },
            &mut |at| {
                if at == Barrier::Before(Operation::Rename) {
                    create_private_bytes(&case, &target, b"occupied");
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(error.recovery_state(), RecoveryState::DestinationOccupied);
        let receipt = error.recovery_receipt.unwrap();
        let charge = error.charge.unwrap();
        assert_eq!((charge.allocation_units, charge.entries), (redo_units, 0));
        drop(store);
        let elsewhere = root
            .create_private_child(&name(&format!("elsewhere-{supplied}")))
            .unwrap();
        drop(journal(&elsewhere, &mut no_fault).unwrap());
        let mismatch = Journal::reopen_with_receipt(
            &elsewhere,
            &workspace,
            &target,
            &receipt,
            UNLIMITED,
            |_| Ok(()),
            &mut no_fault,
        )
        .err()
        .unwrap();
        assert_eq!(mismatch.error.kind(), io::ErrorKind::InvalidInput);
        assert!(elsewhere.probe(&target).unwrap().is_none());

        // Reopening while blocked preserves the receipt and the foreign file.
        let remainder = StorageAllowance {
            bytes: commit_bytes - charge.allocation_units * unit,
            entries: 1 - charge.entries,
        };
        assert_eq!(remainder.bytes, replay_bytes);
        let blocked = Journal::reopen_with_receipt(
            &case,
            &workspace,
            &target,
            &receipt,
            remainder,
            |_| Ok(()),
            &mut no_fault,
        )
        .err()
        .unwrap();
        assert_eq!(blocked.recovery_state(), RecoveryState::DestinationOccupied);
        assert_eq!(blocked.recovery_receipt.as_deref(), Some(receipt.as_ref()));
        assert_eq!(read(&case, &target), b"occupied");
        case.with_native_path(|path| fs::remove_file(path.join("current")))
            .unwrap();

        let allowance = StorageAllowance {
            bytes: supplied,
            entries: 1,
        };
        let (store, replay_charge) = if supplied < replay_bytes {
            let refusal = Journal::open_with_allowance(
                &case,
                &workspace,
                &target,
                allowance,
                |_| Ok(()),
                &mut no_fault,
            )
            .err()
            .unwrap();
            assert_eq!(refusal.error.kind(), io::ErrorKind::StorageFull);
            assert_eq!(refusal.charge.unwrap().allocation_units, 0);
            assert!(case.probe(&target).unwrap().is_none());
            Journal::reopen_with_receipt(
                &case,
                &workspace,
                &target,
                &receipt,
                remainder,
                |_| Ok(()),
                &mut no_fault,
            )
            .unwrap()
        } else {
            Journal::open_with_allowance(
                &case,
                &workspace,
                &target,
                allowance,
                |_| Ok(()),
                &mut no_fault,
            )
            .unwrap()
        };
        println!(
            "blocked save charged {redo_units} redo units; replay supply {supplied} against {replay_bytes}"
        );
        assert_eq!(
            (replay_charge.allocation_units, replay_charge.entries),
            (replay_bytes / unit, 1)
        );
        assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), payload);
        drop(store);

        let (mut store, clean) = Journal::open_with_allowance(
            &case,
            &workspace,
            &target,
            StorageAllowance {
                bytes: 0,
                entries: 0,
            },
            |_| Ok(()),
            &mut no_fault,
        )
        .unwrap();
        assert_eq!((clean.allocation_units, clean.entries), (0, 0));
        let next = replace_bytes(&mut store, b"next", MUTABLE, &mut |at| {
            inject(at, Barrier::After(Operation::FlushIntent))
        })
        .unwrap_err();
        assert!(next.recovery_receipt.is_some());
        drop(store);
        let stale = Journal::reopen_with_receipt(
            &case,
            &workspace,
            &target,
            &receipt,
            UNLIMITED,
            |_| Ok(()),
            &mut no_fault,
        )
        .err()
        .unwrap();
        assert_eq!(stale.error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(read(&case, &target), payload);
    }
}

#[test]
fn win_replay_reuses_paid_target_credit_if_the_name_is_lost_before_completion() {
    let (_fixture, case) = Fixture::new();
    let target = name("current");
    let workspace = name("redo");
    let contents = [0x51; 4_137];
    let mut store = journal(&case, &mut no_fault).unwrap();
    let failure = replace_bytes(&mut store, &contents, MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::Rename))
    })
    .unwrap_err();
    assert_eq!(failure.progress, Progress::Published);
    assert_eq!(failure.charge.unwrap().entries, 1);
    let receipt = failure.recovery_receipt.unwrap();
    drop(store);
    case.with_native_path(|path| fs::remove_file(path.join("current")))
        .unwrap();

    let slot = case
        .open_private_child(&workspace)
        .unwrap()
        .probe(&name("slot-a"))
        .unwrap()
        .unwrap();
    let unit = failure.charge.unwrap().allocation_unit.get();
    let redo_growth =
        ((slot.length + 16 + 44 + 40).div_ceil(unit) - slot.length.div_ceil(unit)) * unit;
    let exact = StorageAllowance {
        bytes: redo_growth,
        entries: 0,
    };
    let failed_replay = Journal::reopen_with_receipt(
        &case,
        &workspace,
        &target,
        &receipt,
        exact,
        |_| Ok(()),
        &mut |at| inject(at, Barrier::Before(Operation::ReplayRename)),
    )
    .err()
    .unwrap();
    let charged = failed_replay.charge.unwrap();
    assert_eq!(charged.entries, 0);
    assert!(case.probe(&target).unwrap().is_none());

    let (store, charge) = Journal::reopen_with_receipt(
        &case,
        &workspace,
        &target,
        &failed_replay.recovery_receipt.unwrap(),
        StorageAllowance {
            bytes: redo_growth - charged.allocation_units * unit,
            ..exact
        },
        |_| Ok(()),
        &mut no_fault,
    )
    .unwrap();
    assert_eq!(charge.entries, 0);
    assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), contents);
    drop(store);

    let spent = Journal::reopen_with_receipt(
        &case,
        &workspace,
        &target,
        &receipt,
        UNLIMITED,
        |_| Ok(()),
        &mut no_fault,
    )
    .err()
    .unwrap();
    assert_eq!(spent.error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn win_pinned_reader_refuses_adopted_and_journaled_replacements_before_intent() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let workspace = name("redo");
    for adopted in [true, false] {
        let case = root
            .create_private_child(&name(&format!("pinned-{adopted}")))
            .unwrap();
        if adopted {
            create_private_bytes(&case, &target, b"old");
        }
        let mut store = journal(&case, &mut no_fault).unwrap();
        if !adopted {
            replace_bytes(&mut store, b"old", MUTABLE, &mut no_fault).unwrap();
        }
        let generation = store.generation();
        let reader = store.read(ReaderShare::Pinned).unwrap();
        let identity = reader.identity();
        let error = replace_bytes(&mut store, b"new", MUTABLE, &mut |at| {
            panic!("pinned reader allowed publication barrier {at:?}");
        })
        .unwrap_err();
        assert!(error.retryable_sharing());
        assert_eq!(error.progress, Progress::Unpublished);
        assert_eq!(error.recovery_state(), RecoveryState::None);
        assert!(error.recovery_receipt.is_none());
        let charge = error.charge.unwrap();
        assert_eq!((charge.allocation_units, charge.entries), (0, 0));
        assert_eq!(bytes(&reader), b"old");
        drop(reader);
        drop(store);

        let redo = case.open_private_child(&workspace).unwrap();
        assert_eq!(redo.probe(&name("slot-b")).unwrap().unwrap().length, 0);
        let mut reopened = journal(&case, &mut |at| {
            assert_ne!(at, Barrier::Before(Operation::ReplayRename));
            Ok(())
        })
        .unwrap();
        assert_eq!(reopened.generation(), generation);
        assert_eq!(
            reopened.read(ReaderShare::Pinned).unwrap().identity(),
            identity
        );
        assert_eq!(read(&case, &target), b"old");
        replace_bytes(&mut reopened, b"new", MUTABLE, &mut no_fault).unwrap();
        assert_eq!(read(&case, &target), b"new");
    }
}

#[test]
fn win_recovery_receipt_charges_only_missing_log_allocation_and_the_new_target() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let workspace = name("redo");
    let contents = [0x51; 4_137];
    let length = contents.len() as u64;
    let budget = DiskBudget::new(root.handle().try_clone_to_owned().unwrap()).unwrap();
    let unit = budget.measure().unwrap().allocation_unit.get();

    for (index, (extra_bytes, entries, expected)) in [
        (-1_i64, 1, false),
        (0, 1, true),
        (1, 1, true),
        (0, 0, false),
        (0, 2, true),
    ]
    .into_iter()
    .enumerate()
    {
        let case = root
            .create_private_child(&name(&format!("replay-credit-{index}")))
            .unwrap();
        let mut store = journal(&case, &mut no_fault).unwrap();
        replace_bytes(&mut store, &contents, MUTABLE, &mut |at| {
            inject(at, Barrier::After(Operation::FlushIntent))
        })
        .unwrap_err();
        drop(store);

        let redo = case.open_private_child(&workspace).unwrap();
        let slot = redo.probe(&name("slot-a")).unwrap().unwrap();
        // Completion marker, replay authorization and replay completion.
        let replay_end = slot.length + 16 + 44 + 40;
        let needed = replay_end
            .div_ceil(unit)
            .saturating_sub(slot.length.div_ceil(unit))
            + length.div_ceil(unit);
        let supplied = (needed * unit).checked_add_signed(extra_bytes).unwrap();
        let allowance = StorageAllowance {
            bytes: supplied,
            entries,
        };
        let observed = Journal::open_with_allowance(
            &case,
            &workspace,
            &target,
            allowance,
            |_| Ok(()),
            &mut no_fault,
        );
        assert_eq!(observed.is_ok(), expected);
        if expected {
            let (store, receipt) = observed.unwrap();
            assert_eq!(receipt.allocation_units, needed);
            assert_eq!(receipt.entries, 1);
            assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), contents);
        } else {
            let failure = observed.err().unwrap();
            assert_eq!(failure.error.kind(), io::ErrorKind::StorageFull);
            assert!(failure.recovery_required);
            assert!(case.probe(&target).unwrap().is_none());
            assert_eq!(require_generation_without_payload(&case), 1);
        }
        println!(
            "replay supply {supplied} B / {entries} entries against {needed} units: admitted={expected}"
        );
    }
}

#[test]
fn win_redo_recovery_length_refusal_can_retry() {
    let (_fixture, dir) = Fixture::new();
    let mut store = journal(&dir, &mut no_fault).unwrap();
    let contents = [0x42; 41];
    replace_bytes(&mut store, &contents, MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::FlushIntent))
    })
    .unwrap_err();
    drop(store);
    let target = name("current");
    for limit in [40, 41, 42] {
        let mut lengths = Vec::new();
        let mut saw_replay = false;
        let result = Journal::open_with_allowance(
            &dir,
            &name("redo"),
            &target,
            UNLIMITED,
            |length| {
                lengths.push(length);
                if length > limit {
                    Err(io::ErrorKind::FileTooLarge.into())
                } else {
                    Ok(())
                }
            },
            &mut |at| {
                saw_replay |= at == Barrier::Before(Operation::ReplayRename);
                Ok(())
            },
        );
        assert_eq!(lengths, [41]);
        if limit == 40 {
            assert_eq!(
                result.err().unwrap().error.kind(),
                io::ErrorKind::FileTooLarge
            );
            assert!(dir.probe(&target).unwrap().is_none());
        } else {
            let (store, _) = result.unwrap();
            assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), contents);
        }
        assert_eq!(saw_replay, limit == 41);
        println!(
            "length 41 against limit {limit}: admitted={}, replayed={saw_replay}",
            limit >= 41
        );
    }
}

#[test]
fn win_exact_predecessor_record_byte_boundaries() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let workspace = name("redo");
    // 75 fixed bytes, 14 name bytes, 8 exact length bytes, 3 payload
    // bytes and 4 checksum bytes. Then completion (16), replay
    // authorization (44) and replay completion (40).
    for boundary in [16_u64, 48, 72, 75, 89, 97, 100, 104, 120, 164, 204] {
        for cut in [boundary - 1, boundary, boundary + 1] {
            let case = root
                .create_private_child(&name(&format!("record-{boundary}-{cut}")))
                .unwrap();
            create_private_bytes(&case, &target, b"old");
            let adopted = case.probe(&target).unwrap().unwrap().identity;
            let mut store = journal(&case, &mut no_fault).unwrap();
            if boundary == 120 {
                replace_bytes(&mut store, b"new", MUTABLE, &mut no_fault).unwrap();
            } else {
                replace_bytes(&mut store, b"new", MUTABLE, &mut |at| {
                    inject(at, Barrier::After(Operation::WriteIntent))
                })
                .unwrap_err();
            }
            drop(store);
            if boundary == 164 {
                let error = Journal::open_with_progress(&case, &workspace, &target, &mut |at| {
                    inject(at, Barrier::Before(Operation::ReplayRename))
                })
                .err()
                .unwrap();
                assert!(error.recovery_required);
            } else if boundary == 204 {
                drop(journal(&case, &mut no_fault).unwrap());
            }
            let namespace = case.probe(&target).unwrap().unwrap().identity;
            let redo = case.open_private_child(&workspace).unwrap();
            let slot = redo.open_mutable(&name("slot-b")).unwrap();
            assert_eq!(slot.stamp().unwrap().length, boundary.max(104));
            slot.io().set_len(cut).unwrap();
            slot.io().flush().unwrap();
            drop(slot);

            let reopened = Journal::open_with_progress(&case, &workspace, &target, &mut no_fault);
            if cut == 205 {
                assert_eq!(
                    reopened.err().unwrap().error.kind(),
                    io::ErrorKind::InvalidData
                );
                assert_eq!(case.probe(&target).unwrap().unwrap().identity, namespace);
                assert_eq!(read(&case, &target), b"new");
                continue;
            }

            let reopened = reopened.unwrap();
            let file = reopened.read(ReaderShare::Pinned).unwrap();
            if cut < 104 {
                assert_eq!(reopened.generation(), Some(0));
                assert_eq!(file.identity(), adopted);
                assert_eq!(bytes(&file), b"old");
            } else {
                assert_eq!(reopened.generation(), Some(1));
                assert_ne!(file.identity(), adopted);
                if matches!(boundary, 120 | 204) {
                    assert_eq!(file.identity(), namespace);
                }
                assert_eq!(bytes(&file), b"new");
            }
            let identity = file.identity();
            drop((file, reopened));
            let again = journal(&case, &mut no_fault).unwrap();
            assert_eq!(again.generation(), Some(u64::from(cut >= 104)));
            assert_eq!(
                again.read(ReaderShare::Pinned).unwrap().identity(),
                identity
            );
            println!(
                "record cut {cut} at boundary {boundary}: generation {:?}",
                again.generation()
            );
        }
    }
}

#[test]
fn win_pending_scan_finds_other_writer_and_skips_a_damaged_completed_object() {
    let (fixture, dir) = Fixture::new();
    let scan = || {
        let mut pending = Vec::new();
        visit_pending(
            &dir,
            |entry| {
                entry
                    .name
                    .to_str()
                    .and_then(|name| name.strip_prefix("redo-"))
                    .map(Name::text)
                    .transpose()
            },
            |workspace, target| {
                pending.push((workspace.clone(), target.clone()));
                Ok(())
            },
        )
        .unwrap();
        pending
    };

    let damaged = name("damaged");
    let damaged_redo = name("redo-damaged");
    {
        let mut store = Journal::open(&dir, &damaged_redo, &damaged, &mut no_fault).unwrap();
        replace_bytes(&mut store, b"original", MUTABLE, &mut no_fault).unwrap();
    }
    dir.open_mutable(&damaged)
        .unwrap()
        .io()
        .write_all_at(0, b"damage")
        .unwrap();
    assert!(scan().is_empty());
    assert!(Journal::open(&dir, &damaged_redo, &damaged, &mut no_fault).is_err());
    let (store, _) = Journal::open_for_recovery(
        &dir,
        &damaged_redo,
        &damaged,
        UNLIMITED,
        |_| Ok(()),
        &mut |at| {
            assert!(!matches!(
                at,
                Barrier::Before(Operation::FlushCompletion | Operation::ReplayRename)
            ));
            Ok(())
        },
    )
    .unwrap();
    assert!(store.validate_current().is_err());
    drop(store);

    let torn = name("torn");
    let torn_redo = name("redo-torn");
    let mut store = Journal::open(&dir, &torn_redo, &torn, &mut no_fault).unwrap();
    let original = replace_bytes(&mut store, b"complete", MUTABLE, &mut no_fault).unwrap();
    replace_bytes(&mut store, b"interrupted", MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::WriteIntent))
    })
    .unwrap_err();
    drop(store);
    let redo = dir.open_private_child(&torn_redo).unwrap();
    let slot = redo.open_mutable(&name("slot-b")).unwrap();
    let last = slot.stamp().unwrap().length - 1;
    let mut checksum_tail = [0];
    slot.io().read_exact_at(last, &mut checksum_tail).unwrap();
    checksum_tail[0] ^= 0xff;
    slot.io().write_all_at(last, &checksum_tail).unwrap();
    slot.io().flush().unwrap();
    drop(slot);
    assert_eq!(scan(), [(torn_redo.clone(), torn.clone())]);
    let (recovered, charge) = Journal::open_for_recovery(
        &dir,
        &torn_redo,
        &torn,
        StorageAllowance {
            bytes: 0,
            entries: 0,
        },
        |_| Ok(()),
        &mut no_fault,
    )
    .unwrap();
    assert_eq!((charge.allocation_units, charge.entries), (0, 0));
    assert_eq!(recovered.generation(), Some(1));
    let file = recovered.read(ReaderShare::Pinned).unwrap();
    assert_eq!(file.identity(), original.identity);
    assert_eq!(bytes(&file), b"complete");
    drop((file, recovered));
    assert_eq!(redo.probe(&name("slot-b")).unwrap().unwrap().length, 0);
    assert!(scan().is_empty());

    for (label, barrier) in [
        ("other-intent", "After(FlushIntent)"),
        ("other-renamed", "After(Rename)"),
        ("other-marker", "After(WriteCompletion)"),
    ] {
        let mut child = ChildFixture::start(
            "powercut_guest_driver",
            &[
                ("NACRE_TEST_CRASH_ROOT", &OsStrOrPath::Path(&fixture.0)),
                ("LEDGER_CRASH_PHASE", &OsStrOrPath::Text("Discovery")),
                ("LEDGER_CRASH_CASE", &OsStrOrPath::Text(label)),
                ("LEDGER_CRASH_BARRIER", &OsStrOrPath::Text(barrier)),
            ],
        );
        child.wait_for(&format!("LEDGER CUT {label} {barrier} 1"));
        child.child.kill().unwrap();
        child.child.wait().unwrap();
        let pending = scan();
        println!("after {barrier}: {} recovery candidates", pending.len());
        assert_eq!(pending, [(name(&format!("redo-{label}")), name(label))]);
        let mut completion_flushes = 0;
        for (workspace, target) in pending {
            let (recovered, _) = Journal::open_for_recovery(
                &dir,
                &workspace,
                &target,
                UNLIMITED,
                |_| Ok(()),
                &mut |at| {
                    completion_flushes +=
                        usize::from(at == Barrier::After(Operation::FlushCompletion));
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(
                bytes(&recovered.read(ReaderShare::Pinned).unwrap()),
                payload(1)
            );
        }
        assert_eq!(completion_flushes, 1);
        assert!(scan().is_empty());
    }
}

#[test]
fn win_acknowledged_restoration_credits_survive_two_replay_interruptions() {
    let (fixture, directory) = Fixture::new();
    let workspace = name("redo");
    let target = name("current");
    let contents = [0x62; 4137];
    let length = contents.len() as u64;
    let mut store = journal(&directory, &mut no_fault).unwrap();
    // An old save receipt must stay stale while this generation restores.
    let old = replace_bytes(&mut store, &contents, MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::Rename))
    })
    .unwrap_err()
    .recovery_receipt
    .unwrap();
    drop(store);
    drop(
        Journal::reopen_with_receipt(
            &directory,
            &workspace,
            &target,
            &old,
            UNLIMITED,
            |_| Ok(()),
            &mut no_fault,
        )
        .unwrap(),
    );

    let remove_target = || fs::remove_file(fixture.0.join("current")).unwrap();
    let mut cut = |at| inject(at, Barrier::After(Operation::ReplayRename));
    remove_target();
    let failure = Journal::open_with_progress(&directory, &workspace, &target, &mut cut)
        .err()
        .unwrap();
    assert_eq!(failure.progress, Progress::Published);
    let charge = failure.charge.unwrap();
    let unit = charge.allocation_unit.get();
    let redo = directory.open_private_child(&workspace).unwrap();
    let authorized = redo.probe(&name("slot-a")).unwrap().unwrap().length;
    let completion_growth = ((authorized + 40).div_ceil(unit) - authorized.div_ceil(unit)) * unit;
    assert_eq!(charge.entries, 1);
    assert!(charge.allocation_units >= length.div_ceil(unit));
    let paid = failure.recovery_receipt.unwrap();
    let stale = Journal::reopen_with_receipt(
        &directory,
        &workspace,
        &target,
        &old,
        UNLIMITED,
        |_| Ok(()),
        &mut no_fault,
    )
    .err()
    .unwrap();
    assert_eq!(stale.error.kind(), io::ErrorKind::InvalidInput);

    remove_target();
    let remaining = StorageAllowance {
        bytes: completion_growth,
        entries: 0,
    };
    let second = Journal::reopen_with_receipt(
        &directory,
        &workspace,
        &target,
        &paid,
        remaining,
        |_| Ok(()),
        &mut cut,
    )
    .err()
    .unwrap();
    assert_eq!(second.progress, Progress::Published);
    let second_charge = second.charge.unwrap();
    assert_eq!(
        (second_charge.allocation_units, second_charge.entries),
        (0, 0)
    );
    let second_paid = second.recovery_receipt.unwrap();
    remove_target();
    let (store, final_charge) = Journal::reopen_with_receipt(
        &directory,
        &workspace,
        &target,
        &second_paid,
        remaining,
        |_| Ok(()),
        &mut no_fault,
    )
    .unwrap();
    assert_eq!(store.generation(), Some(1));
    assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), contents);
    assert_eq!(
        (final_charge.allocation_units * unit, final_charge.entries),
        (completion_growth, 0)
    );
    println!(
        "acknowledged restoration: expected one paid stage entry and zero repeat entry charges, observed {}, {}, {}; last redo growth {} bytes",
        charge.entries,
        second_charge.entries,
        final_charge.entries,
        final_charge.allocation_units * unit
    );
    drop(store);
    let stale = Journal::reopen_with_receipt(
        &directory,
        &workspace,
        &target,
        &second_paid,
        UNLIMITED,
        |_| Ok(()),
        &mut no_fault,
    )
    .err()
    .unwrap();
    assert_eq!(stale.error.kind(), io::ErrorKind::InvalidInput);
    fs::rename(fixture.0.join("current"), fixture.0.join("retired-current")).unwrap();
    let later = Journal::open_with_progress(&directory, &workspace, &target, &mut cut)
        .err()
        .unwrap();
    assert_eq!(later.progress, Progress::Published);
    assert!(later.recovery_receipt.is_some());
    let refused = Journal::reopen_with_receipt(
        &directory,
        &workspace,
        &target,
        &second_paid,
        UNLIMITED,
        |_| Ok(()),
        &mut no_fault,
    )
    .err()
    .unwrap();
    assert_eq!(refused.error.kind(), io::ErrorKind::InvalidInput);
    drop(journal(&directory, &mut no_fault).unwrap());
}

#[test]
fn win_repeated_restoration_accepts_every_authorization_prefix() {
    let (_fixture, root) = Fixture::new();
    let content = vec![b'x'; 3947];
    for prefix in 0..=44 {
        let directory = root
            .create_private_child(&name(&format!("restore-{prefix}")))
            .unwrap();
        let rename = |destination: &str| {
            directory
                .with_native_path(|path| fs::rename(path.join("current"), path.join(destination)))
                .unwrap();
        };
        let mut store = journal(&directory, &mut no_fault).unwrap();
        replace_bytes(&mut store, &content, MUTABLE, &mut no_fault).unwrap();
        drop(store);
        rename("old");
        drop(journal(&directory, &mut no_fault).unwrap());
        rename("restored");

        let redo = directory.open_private_child(&name("redo")).unwrap();
        let slot_name = name("slot-a");
        let before = bytes(&redo.open_mutable(&slot_name).unwrap());
        let authorization = 4056;
        assert_eq!(before.len(), authorization + 44 + 40);
        let interrupted = journal(&directory, &mut |at| {
            if at == Barrier::After(Operation::RecoveryFlushIntent) {
                return Err(io::Error::other("cut before replay rename"));
            }
            Ok(())
        });
        assert!(interrupted.is_err());
        let slot = redo.open_mutable(&slot_name).unwrap();
        let after = bytes(&slot);
        assert_ne!(
            before[authorization + 16..authorization + 40],
            after[authorization + 16..authorization + 40]
        );
        slot.io()
            .write_all_at(
                (authorization + prefix) as u64,
                &before[authorization + prefix..authorization + 44],
            )
            .unwrap();
        slot.io().flush().unwrap();
        drop(slot);

        for _ in 0..2 {
            let store = journal(&directory, &mut no_fault)
                .unwrap_or_else(|error| panic!("authorization prefix {prefix}: {error}"));
            assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), content);
        }
    }
}

#[test]
fn win_preintent_payload_text_is_not_completion() {
    const CHILD: &str = "NACRE_TEST_PAYLOAD_TEXT_CHILD";
    let content = |text| {
        let mut payload = [b'A'; 50];
        if text {
            let note = b"notes: NACW03OK in text.";
            payload[..note.len()].copy_from_slice(note);
            payload[34..42].copy_from_slice(b"NACW03RC");
            payload[42..50].copy_from_slice(&2_u64.to_le_bytes());
        }
        payload
    };
    if let Some(path) = std::env::var_os(CHILD) {
        let directory = Directory::open_private(std::path::Path::new(&path)).unwrap();
        let mut store = journal(&directory, &mut no_fault).unwrap();
        replace_bytes(
            &mut store,
            &content(std::env::var_os("NACRE_TEST_EMBED_MARKER").is_some()),
            MUTABLE,
            &mut |at| {
                if at == Barrier::After(Operation::WritePayload) {
                    std::process::exit(73);
                }
                Ok(())
            },
        )
        .unwrap();
        panic!("child missed the payload cut");
    }
    let (fixture, root) = Fixture::new();
    for text in [false, true] {
        let label = format!("payload-{text}");
        let directory = root.create_private_child(&name(&label)).unwrap();
        let mut store = journal(&directory, &mut no_fault).unwrap();
        replace_bytes(&mut store, b"acknowledged", MUTABLE, &mut no_fault).unwrap();
        drop(store);
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "win_preintent_payload_text_is_not_completion"])
            .env(CHILD, fixture.0.join(&label));
        if text {
            child.env("NACRE_TEST_EMBED_MARKER", "1");
        }
        let status = child.status().unwrap();
        assert_eq!(status.code(), Some(73));
        for _ in 0..2 {
            let store = journal(&directory, &mut no_fault).unwrap();
            assert_eq!(
                bytes(&store.read(ReaderShare::Pinned).unwrap()),
                b"acknowledged"
            );
        }
    }
}

#[test]
fn win_conflicting_completion_is_reported_before_any_target_publication() {
    let (_fixture, root) = Fixture::new();
    let workspace = name("redo");
    let target = name("current");
    for (label, offset) in [("payload", 89), ("magic", 0), ("length", 16)] {
        let directory = root.create_private_child(&name(label)).unwrap();
        let mut store = journal(&directory, &mut no_fault).unwrap();
        replace_bytes(&mut store, b"old", MUTABLE, &mut no_fault).unwrap();
        replace_bytes(&mut store, b"new", MUTABLE, &mut no_fault).unwrap();
        drop(store);
        let redo = directory.open_private_child(&workspace).unwrap();
        let slot = redo.open_mutable(&name("slot-b")).unwrap();
        let intact = bytes(&slot);
        let mut damaged = intact.clone();
        damaged[offset] ^= 0x80;
        slot.io()
            .write_all_at(offset as u64, &damaged[offset..offset + 1])
            .unwrap();
        slot.io().flush().unwrap();
        drop(slot);
        directory
            .with_native_path(|path| fs::remove_file(path.join("current")))
            .unwrap();

        for scan in 1..=2 {
            let failure =
                Journal::open_with_progress(&directory, &workspace, &target, &mut no_fault)
                    .err()
                    .unwrap();
            println!(
                "{label}, open {scan}: expected InvalidData, unpublished and no target, observed {failure:?}"
            );
            assert_eq!(failure.error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(failure.progress, Progress::Unpublished);
            let record = failure.recovery_record().unwrap();
            assert_eq!(record.directory, directory.identity());
            assert_eq!((&record.workspace, &record.target), (&workspace, &target));
            assert!(directory.probe(&target).unwrap().is_none());
            assert_eq!(bytes(&redo.open_mutable(&name("slot-b")).unwrap()), damaged);
        }
        let slot = redo.open_mutable(&name("slot-b")).unwrap();
        slot.io().write_all_at(0, &intact).unwrap();
        slot.io().flush().unwrap();
        drop(slot);
        let store = journal(&directory, &mut no_fault).unwrap();
        assert_eq!(store.generation(), Some(2));
        assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), b"new");
    }
}

#[test]
fn win_recovery_replaces_same_id_damage_and_names_conflicting_record() {
    let (_fixture, directory) = Fixture::new();
    {
        let target = name("mutable");
        let workspace = name("redo-mutable");
        let mut store = Journal::open(&directory, &workspace, &target, &mut no_fault).unwrap();
        let failure = replace_bytes(&mut store, b"verified redo", MUTABLE, &mut |at| {
            inject(at, Barrier::After(Operation::Rename))
        })
        .unwrap_err();
        assert_eq!(failure.progress, Progress::Published);
        drop(store);
        let id = directory.probe(&target).unwrap().unwrap().identity;
        directory
            .open_mutable(&target)
            .unwrap()
            .io()
            .set_len(3)
            .unwrap();
        assert_eq!(directory.probe(&target).unwrap().unwrap().identity, id);
        let recovered = Journal::open(&directory, &workspace, &target, &mut no_fault).unwrap();
        let file = recovered.read(ReaderShare::Replaceable).unwrap();
        assert_eq!(bytes(&file), b"verified redo");
        let replaced = file.identity() != id;
        println!(
            "pending {target:?}: expected verified bytes and a replacement ID, observed replacement={replaced}"
        );
        assert!(replaced);
    }

    let damaged_replay = name("damaged-replay");
    let replay_redo = name("redo-damaged-replay");
    let mut store =
        Journal::open(&directory, &replay_redo, &damaged_replay, &mut no_fault).unwrap();
    replace_bytes(&mut store, b"verified redo", MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::WriteIntent))
    })
    .unwrap_err();
    drop(store);
    assert_eq!(
        Journal::open_with_progress(&directory, &replay_redo, &damaged_replay, &mut |at| {
            inject(at, Barrier::After(Operation::ReplayRename))
        })
        .err()
        .unwrap()
        .progress,
        Progress::Published
    );
    let file = directory.open_mutable(&damaged_replay).unwrap();
    let damaged_id = file.identity();
    file.io().set_len(3).unwrap();
    drop(file);
    let interrupted =
        Journal::open_with_progress(&directory, &replay_redo, &damaged_replay, &mut |at| {
            inject(at, Barrier::Before(Operation::ReplayRename))
        })
        .err()
        .unwrap();
    assert!(interrupted.recovery_required);
    assert_eq!(
        directory.probe(&damaged_replay).unwrap().unwrap().identity,
        damaged_id
    );
    let store = Journal::open(&directory, &replay_redo, &damaged_replay, &mut no_fault).unwrap();
    assert_eq!(
        bytes(&store.read(ReaderShare::Pinned).unwrap()),
        b"verified redo"
    );
    drop(store);

    let target = name("blocked");
    let workspace = name("redo-blocked");
    let mut store = Journal::open(&directory, &workspace, &target, &mut no_fault).unwrap();
    replace_bytes(&mut store, b"verified redo", MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::Rename))
    })
    .unwrap_err();
    drop(store);
    directory
        .with_native_path(|path| fs::rename(path.join("blocked"), path.join("displaced")))
        .unwrap();
    create_private_bytes(&directory, &target, b"foreign");
    let foreign = directory.probe(&target).unwrap().unwrap().identity;

    let healthy_target = name("healthy");
    let healthy_workspace = name("redo-healthy");
    let mut store = Journal::open(
        &directory,
        &healthy_workspace,
        &healthy_target,
        &mut no_fault,
    )
    .unwrap();
    replace_bytes(&mut store, b"healthy", MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::WriteIntent))
    })
    .unwrap_err();
    drop(store);
    let scan = || {
        let mut candidates = Vec::new();
        visit_pending(
            &directory,
            |entry| {
                entry
                    .name
                    .to_str()
                    .and_then(|name| name.strip_prefix("redo-"))
                    .map(Name::text)
                    .transpose()
            },
            |workspace, target| {
                candidates.push((workspace.clone(), target.clone()));
                Ok(())
            },
        )
        .unwrap();
        candidates
    };
    assert_eq!(scan().len(), 2);
    let failure = Journal::open_with_progress(&directory, &workspace, &target, &mut no_fault)
        .err()
        .unwrap();
    assert_eq!(failure.recovery_state(), RecoveryState::DestinationOccupied);
    let record = failure.recovery_record().unwrap();
    assert_eq!(
        (&record.workspace, &record.target, record.generation),
        (&workspace, &target, Some(1))
    );
    assert_eq!(directory.probe(&target).unwrap().unwrap().identity, foreign);
    assert_eq!(read(&directory, &target), b"foreign");

    let mut store = Journal::open(
        &directory,
        &healthy_workspace,
        &healthy_target,
        &mut no_fault,
    )
    .unwrap();
    assert_eq!(bytes(&store.read(ReaderShare::Pinned).unwrap()), b"healthy");
    assert_eq!(
        replace_bytes(&mut store, b"healthy again", MUTABLE, &mut no_fault)
            .unwrap()
            .generation,
        2
    );
    drop(store);
    let pending = scan();
    println!(
        "after handling adjacent journals: expected one unavailable candidate, observed {pending:?}"
    );
    assert_eq!(pending, [(workspace, target)]);
}

#[test]
fn win_rollback_and_retirement_flushes_are_measured_at_both_cuts() {
    let (_fixture, root) = Fixture::new();
    let workspace = name("redo");
    let target = name("current");
    {
        let directory = root
            .create_private_child(&name("sticky-cancellation"))
            .unwrap();
        let mut store = journal(&directory, &mut no_fault).unwrap();
        let mut cancelled = false;
        let mut rollback_flushes = 0;
        let result = replace_bytes(&mut store, b"cancelled", MUTABLE, &mut |at| {
            cancelled |= at == Barrier::Before(Operation::WriteIntent);
            rollback_flushes += usize::from(at == Barrier::After(Operation::RollbackFlush));
            if cancelled {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        })
        .unwrap_err();
        let charge = result.charge.unwrap();
        println!(
            "persistent cancellation: expected one rollback flush and zero retained allocation units, observed {rollback_flushes} flushes and {} units",
            charge.allocation_units
        );
        assert_eq!(
            (rollback_flushes, charge.allocation_units, charge.entries),
            (1, 0, 0)
        );
        assert_eq!(result.error.kind(), io::ErrorKind::Interrupted);
        assert!(!result.recovery_required);
        assert!(directory.probe(&target).unwrap().is_none());
    }
    for (operation, after) in [
        (Operation::RollbackFlush, false),
        (Operation::RollbackFlush, true),
        (Operation::RetireFlush, false),
        (Operation::RetireFlush, true),
    ] {
        let label = format!("{operation:?}-{after}");
        let directory = root.create_private_child(&name(&label)).unwrap();
        let mut store = journal(&directory, &mut no_fault).unwrap();
        let original = replace_bytes(&mut store, b"old", MUTABLE, &mut no_fault).unwrap();
        let mut count = 0;
        let mut elapsed = Duration::ZERO;
        let mut started = None;
        let mut measure = |at| {
            match at {
                Barrier::Before(op) if op.is_flush() => started = Some(Instant::now()),
                Barrier::After(op) if op.is_flush() => {
                    count += 1;
                    elapsed += started.take().unwrap().elapsed();
                }
                _ => {}
            }
            inject(
                at,
                if after {
                    Barrier::After(operation)
                } else {
                    Barrier::Before(operation)
                },
            )
        };
        let cut = if operation == Operation::RollbackFlush {
            Barrier::Before(Operation::WriteIntent)
        } else {
            Barrier::After(Operation::WriteIntent)
        };
        replace_bytes(&mut store, b"new", MUTABLE, &mut |at| {
            measure(at)?;
            inject(at, cut)
        })
        .unwrap_err();
        drop(store);
        let scan = || {
            let mut candidates = 0;
            visit_pending(
                &directory,
                |entry| Ok((entry.name == workspace.to_os_string()).then(|| target.clone())),
                |_, _| {
                    candidates += 1;
                    Ok(())
                },
            )
            .unwrap();
            candidates
        };
        if operation == Operation::RetireFlush {
            let redo = directory.open_private_child(&workspace).unwrap();
            let slot = redo.open_mutable(&name("slot-b")).unwrap();
            let last = slot.stamp().unwrap().length - 1;
            let mut checksum = [0];
            slot.io().read_exact_at(last, &mut checksum).unwrap();
            slot.io().write_all_at(last, &[checksum[0] ^ 1]).unwrap();
            slot.io().flush().unwrap();
            drop(slot);
            assert_eq!(scan(), 1);
            let failure = recover_only(&directory, &mut measure).err().unwrap();
            assert!(failure.recovery_required);
        }
        let expected = 1 + usize::from(after);
        println!(
            "{label}: expected {expected} measured flushes before the failed call returned, observed {count} in {elapsed:?}"
        );
        assert_eq!(count, expected);
        assert_eq!(scan(), usize::from(!after));
        let mut recovered_flushes = 0;
        let recovered = recover_only(&directory, &mut |at| {
            if let Barrier::After(op) = at {
                recovered_flushes += usize::from(op.is_flush());
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            recovered.read(ReaderShare::Pinned).unwrap().identity(),
            original.identity
        );
        drop(recovered);
        let expected_recovery = usize::from(!after);
        let second_scan = scan();
        println!(
            "{label}: expected {expected_recovery} retry flushes and zero candidates, observed {recovered_flushes} flushes and {second_scan} candidates"
        );
        assert_eq!(recovered_flushes, expected_recovery);
        assert_eq!(second_scan, 0);
        drop(
            recover_only(&directory, &mut |at| {
                assert!(!matches!(at, Barrier::Before(op) if op.is_flush()));
                Ok(())
            })
            .unwrap(),
        );
        assert_eq!(scan(), 0);
    }
}

#[test]
fn win_planned_redo_size_includes_adopted_current_predecessor_bytes() {
    let (_fixture, root) = Fixture::new();
    let target = name("current");
    let contents = [0x91; 82];
    for (label, expected_redo, threshold) in [("ordinary", 191, 355), ("adopted", 199, 363)] {
        let directory = root.create_private_child(&name(label)).unwrap();
        if label == "adopted" {
            create_private_bytes(&directory, &target, &contents);
        }
        let mut store = journal(&directory, &mut no_fault).unwrap();
        let redo = store.planned_redo_size(contents.len() as u64).unwrap();
        assert_eq!(redo, expected_redo);
        for bytes in [threshold - 1, threshold, threshold + 1] {
            let needed = 2 * contents.len() as u64 + redo;
            let expected = bytes >= threshold;
            let observed = bytes >= needed;
            println!(
                "{label}: {bytes} stream bytes, need {needed} bytes including {redo} bytes of redo, expected admission {expected}, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
        let next = contents.map(|byte| byte ^ 1);
        replace_bytes(&mut store, &next, MUTABLE, &mut no_fault).unwrap();
        let redo_workspace = directory.open_private_child(&name("redo")).unwrap();
        let slot = if label == "adopted" {
            "slot-b"
        } else {
            "slot-a"
        };
        assert_eq!(
            redo_workspace.probe(&name(slot)).unwrap().unwrap().length,
            redo
        );
        assert_eq!(store.planned_redo_size(contents.len() as u64).unwrap(), 191);
    }
}

#[test]
fn win_replay_growth_uses_rounded_eof_and_independent_allowance_dimensions() {
    let (_fixture, root) = Fixture::new();
    let workspace = name("redo");
    let target = name("current");
    let budget = DiskBudget::new(root.handle().try_clone_to_owned().unwrap()).unwrap();
    let unit = budget.measure().unwrap().allocation_unit.get();
    for boundary in [3903_u64, 3987, 4003, 4096] {
        for length in [boundary - 1, boundary, boundary + 1] {
            let contents = vec![0xc7; length as usize];
            for operation in [Operation::FlushIntent, Operation::Rename] {
                let paid_stage = operation == Operation::Rename;
                let stage_units = length.div_ceil(unit);
                let intent = length + 93;
                let replay = intent + 100;
                let redo_growth = replay.div_ceil(unit) - intent.div_ceil(unit);
                let expected_entries = u64::from(!paid_stage);
                let byte_limit = (redo_growth + stage_units * expected_entries) * unit;
                let supplies = [
                    (byte_limit.checked_sub(1), expected_entries),
                    (Some(byte_limit), expected_entries),
                    (Some(byte_limit + 1), expected_entries),
                    (Some(byte_limit + 1), 0),
                    (Some(byte_limit + 1), 1),
                    (Some(byte_limit + 1), 2),
                ];
                for (index, (bytes, entries)) in supplies.into_iter().enumerate() {
                    let Some(supplied_bytes) = bytes else {
                        continue;
                    };
                    let case = root
                        .create_private_child(&name(&format!("{length}-{operation:?}-{index}")))
                        .unwrap();
                    let mut store = journal(&case, &mut no_fault).unwrap();
                    let failure = replace_bytes(&mut store, &contents, MUTABLE, &mut |at| {
                        inject(at, Barrier::After(operation))
                    })
                    .unwrap_err();
                    let prior = failure.recovery_receipt.unwrap();
                    let charge = failure.charge.unwrap();
                    assert_eq!(
                        (charge.allocation_units, charge.entries),
                        (
                            intent.div_ceil(unit) + stage_units * u64::from(paid_stage),
                            u64::from(paid_stage)
                        )
                    );
                    drop(store);
                    let remove_target = || {
                        case.with_native_path(|path| fs::remove_file(path.join("current")))
                            .unwrap()
                    };
                    if paid_stage {
                        remove_target();
                    }
                    let allowance = StorageAllowance {
                        bytes: supplied_bytes,
                        entries,
                    };
                    let expected = supplied_bytes >= byte_limit && entries >= expected_entries;
                    let result = Journal::reopen_with_receipt(
                        &case,
                        &workspace,
                        &target,
                        &prior,
                        allowance,
                        |_| Ok(()),
                        &mut |at| inject(at, Barrier::After(Operation::ReplayRename)),
                    );
                    let failure = result.err().unwrap();
                    let observed = failure.progress == Progress::Published;
                    println!(
                        "payload {length} bytes at {boundary} bytes, {operation:?}, supply {supplied_bytes} bytes and {entries} entries for {byte_limit} bytes and {expected_entries} entries: expected replay rename {expected}, observed {observed}"
                    );
                    assert_eq!(observed, expected);
                    if !expected {
                        assert_eq!(failure.error.kind(), io::ErrorKind::StorageFull);
                        continue;
                    }
                    assert!(failure.error.to_string().contains("injected"));
                    let next = failure.recovery_receipt.unwrap();
                    let first = failure.charge.unwrap();
                    remove_target();
                    let remaining = StorageAllowance {
                        bytes: supplied_bytes - first.allocation_units * unit,
                        entries: entries - first.entries,
                    };
                    let (store, second) = Journal::reopen_with_receipt(
                        &case,
                        &workspace,
                        &target,
                        &next,
                        remaining,
                        |_| Ok(()),
                        &mut no_fault,
                    )
                    .unwrap();
                    assert_eq!(
                        crate::bytes(&store.read(ReaderShare::Pinned).unwrap()),
                        contents
                    );
                    let total_bytes = (first.allocation_units + second.allocation_units) * unit;
                    let total_entries = first.entries + second.entries;
                    println!(
                        "second replay: expected {byte_limit} bytes and {expected_entries} entries across both retries, observed {total_bytes} bytes and {total_entries} entries"
                    );
                    assert_eq!((total_bytes, total_entries), (byte_limit, expected_entries));
                }
            }
        }
    }
}

#[test]
fn win_link_faults_keep_correct_names() {
    let (_fixture, dir) = Fixture::new();
    for (index, failure) in [
        Barrier::Before(Operation::Link),
        Barrier::After(Operation::Link),
    ]
    .into_iter()
    .enumerate()
    {
        let source = name(&format!("source-{index}"));
        let target = name(&format!("link-{index}"));
        let mut stage = Stage::create(&dir).unwrap();
        stage.write_at(0, b"valid").unwrap();
        stage.seal().unwrap();
        assert!(stage.publish_new(&dir, &source, &mut no_fault).is_ok());
        let error = link_sealed(&dir, &source, &dir, &target, |_| Ok(()), &mut |at| {
            inject(at, failure)
        })
        .unwrap_err();
        let exists = dir.probe(&target).unwrap();
        if index == 0 {
            assert!(exists.is_none());
            assert_eq!(error.progress, Progress::Unpublished);
        } else {
            assert_eq!(
                exists.unwrap().identity,
                dir.probe(&source).unwrap().unwrap().identity
            );
            assert_eq!(error.progress, Progress::Published);
        }
    }

    let source = name("source-0");
    let occupied = name("link-1");
    let previous = dir.probe(&occupied).unwrap().unwrap();
    let error = link_sealed(&dir, &source, &dir, &occupied, |_| Ok(()), &mut no_fault).unwrap_err();
    assert_eq!(error.progress, Progress::Unpublished);
    assert_eq!(error.error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(dir.probe(&occupied).unwrap().unwrap(), previous);

    // A native link error must restore the seal before a retry can link it.
    let retry = name("link-retry");
    let identity = link_sealed(&dir, &source, &dir, &retry, |_| Ok(()), &mut no_fault).unwrap();
    assert_eq!(dir.probe(&retry).unwrap().unwrap().identity, identity);
}

#[test]
fn win_guest_crash_replays_without_drop() {
    let (fixture, dir) = Fixture::new();
    let crash = |case: &str, phase, barrier: &str, occurrence: usize, seed: u64| {
        let mut child = ChildFixture::start(
            "powercut_guest_driver",
            &[
                ("NACRE_TEST_CRASH_ROOT", &OsStrOrPath::Path(&fixture.0)),
                ("LEDGER_CRASH_PHASE", &OsStrOrPath::Text(phase)),
                ("LEDGER_CRASH_CASE", &OsStrOrPath::Text(case)),
                ("LEDGER_CRASH_BARRIER", &OsStrOrPath::Text(barrier)),
                ("LEDGER_CRASH_SEED", &OsStrOrPath::Text(&seed.to_string())),
                (
                    "LEDGER_CRASH_OCCURRENCE",
                    &OsStrOrPath::Text(&occurrence.to_string()),
                ),
            ],
        );
        child.wait_for(&format!("LEDGER CUT {case} {barrier} {occurrence}"));
        child.child.kill().unwrap();
        child.child.wait().unwrap();
    };

    let check_reopens = |case: &str, expected: u64| {
        let directory = dir.open_private_child(&name(case)).unwrap();
        assert_eq!(require_generation(&directory, expected, expected), expected);
        let id = directory
            .probe(&name("current"))
            .unwrap()
            .map(|stamp| stamp.identity);
        assert_eq!(require_generation(&directory, expected, expected), expected);
        assert_eq!(
            directory
                .probe(&name("current"))
                .unwrap()
                .map(|stamp| stamp.identity),
            id
        );
        id
    };

    // Get real barrier counts for virgin, seeded and rotating journals. This
    // includes each bootstrap slot, write block and both stage flushes.
    for seed in 0..=2 {
        let control = dir
            .create_private_child(&name(&format!("control-{seed}")))
            .unwrap();
        if seed != 0 {
            let mut store = journal(&control, &mut no_fault).unwrap();
            for generation in 1..=seed {
                write(&mut store, generation, &mut no_fault).unwrap();
            }
        }
        let mut barriers = Vec::new();
        let mut hook = |at| {
            barriers.push(at);
            Ok(())
        };
        let mut store = journal(&control, &mut hook).unwrap();
        write(&mut store, seed + 1, &mut hook).unwrap();
        drop(store);

        let mut written = false;
        let mut occurrences = std::collections::BTreeMap::new();
        for (index, at) in barriers.into_iter().enumerate() {
            written |= at == Barrier::After(Operation::WriteIntent);
            let barrier = format!("{at:?}");
            let occurrence = occurrences.entry(barrier.clone()).or_insert(0);
            *occurrence += 1;
            let case = format!("commit-{seed}-{index}");
            crash(&case, "Exercise", &barrier, *occurrence, seed);
            check_reopens(&case, seed + u64::from(written));
        }
    }

    for seed in 0..=1 {
        for (index, operation) in [
            Operation::CleanStage,
            Operation::CreateStage,
            Operation::WriteStage,
            Operation::SealStage,
            Operation::RecoveryFlushIntent,
            Operation::FlushStage,
            Operation::ReplayRename,
            Operation::PinCurrent,
            Operation::WriteCompletion,
            Operation::FlushCompletion,
            Operation::VerifyCurrent,
            Operation::MarkClean,
        ]
        .into_iter()
        .enumerate()
        {
            let count = if seed == 1 && operation == Operation::WriteStage {
                2
            } else {
                1
            };
            for occurrence in 1..=count {
                for (side, at) in [Barrier::Before(operation), Barrier::After(operation)]
                    .into_iter()
                    .enumerate()
                {
                    let case = format!("replay-{seed}-{index}-{side}-{occurrence}");
                    crash(&case, "Exercise", "After(FlushIntent)", 1, seed);
                    crash(&case, "Replay", &format!("{at:?}"), occurrence, seed);
                    let published = at == Barrier::After(Operation::ReplayRename)
                        || matches!(
                            operation,
                            Operation::PinCurrent
                                | Operation::WriteCompletion
                                | Operation::FlushCompletion
                                | Operation::VerifyCurrent
                                | Operation::MarkClean
                        );
                    let directory = dir.open_private_child(&name(&case)).unwrap();
                    let before = directory
                        .probe(&name("current"))
                        .unwrap()
                        .map(|stamp| stamp.identity);
                    let visible = seed + u64::from(published);
                    assert_eq!(before.is_some(), visible != 0);
                    if visible != 0 {
                        assert_eq!(read(&directory, &name("current")), payload(visible));
                    }
                    let recovered = check_reopens(&case, seed + 1);
                    if published {
                        assert_eq!(recovered, before);
                    }
                }
            }
        }
    }

    for (index, side) in ["Before", "After"].into_iter().enumerate() {
        let case = format!("rollback-{index}");
        crash(&case, "Exercise", &format!("{side}(RollbackFlush)"), 1, 1);
        check_reopens(&case, 1);

        let case = format!("retirement-{index}");
        crash(&case, "Exercise", "After(WritePayload)", 1, 1);
        crash(&case, "Replay", &format!("{side}(RetireFlush)"), 1, 1);
        check_reopens(&case, 1);

        let case = format!("link-{index}");
        crash(&case, "Exercise", &format!("{side}(Link)"), 1, 1);
        let directory = dir.open_private_child(&name(&case)).unwrap();
        let source = directory.probe(&name("link-source")).unwrap().unwrap();
        let alias = directory.probe(&name("link-alias")).unwrap();
        assert_eq!(source.links, if side == "After" { 2 } else { 1 });
        assert_eq!(
            alias.map(|stamp| stamp.identity),
            (side == "After").then_some(source.identity)
        );
        check_reopens(&case, 1);
    }

    let case = "scanner-held-stage";
    crash(case, "Exercise", "After(FlushIntent)", 1, 0);
    let directory = dir.open_private_child(&name(case)).unwrap();
    let redo = directory.open_private_child(&name("redo")).unwrap();
    let stage = name("pending-stage");
    let held = redo.open_read(&stage, ReaderShare::Pinned).unwrap();
    let failure =
        Journal::open_with_progress(&directory, &name("redo"), &name("current"), &mut no_fault)
            .err()
            .unwrap();
    assert!(failure.recovery_required);
    assert_eq!(failure.error.raw_os_error(), Some(32));
    assert_eq!(
        redo.probe(&stage).unwrap().unwrap().identity,
        held.identity()
    );
    drop(held);
    check_reopens(case, 1);

    for (index, barrier) in [
        "Before(RetireReplayCompletion)",
        "After(RetireReplayCompletion)",
        "Before(RecoveryFlushIntent)",
        "After(RecoveryFlushIntent)",
    ]
    .into_iter()
    .enumerate()
    {
        let case = format!("restoration-{index}");
        let directory = dir.create_private_child(&name(&case)).unwrap();
        let rename = |destination: &str| {
            directory
                .with_native_path(|path| fs::rename(path.join("current"), path.join(destination)))
                .unwrap();
        };
        let mut store = journal(&directory, &mut no_fault).unwrap();
        write(&mut store, 1, &mut no_fault).unwrap();
        drop(store);
        rename("original");
        assert_eq!(require_generation(&directory, 1, 1), 1);
        rename("restored");
        crash(&case, "Replay", barrier, 1, 1);
        check_reopens(&case, 1);
    }
}

fn cut(case: &str, barrier: &str, occurrence: u64) -> ! {
    println!("LEDGER CUT {case} {barrier} {occurrence}");
    io::stdout().flush().unwrap();
    loop {
        thread::park();
    }
}

#[test]
#[ignore = "driven by tools/windows/powercut.ps1 with a host-side log"]
fn powercut_guest_driver() {
    // Keep host-parsed records on their own lines after libtest's prefix.
    println!();
    let root = PathBuf::from(std::env::var_os("NACRE_TEST_CRASH_ROOT").unwrap());
    let parent = Directory::open(&root).unwrap();
    let phase = std::env::var("LEDGER_CRASH_PHASE").unwrap();
    let case = std::env::var("LEDGER_CRASH_CASE").unwrap();
    let number = |key| {
        std::env::var(key)
            .ok()
            .map_or(0_u64, |value| value.parse().unwrap())
    };
    let case_name = name(&case);
    let barrier_name = std::env::var("LEDGER_CRASH_BARRIER").unwrap();
    let linking = barrier_name.contains("(Link)");
    if phase == "Verify" {
        let ack = number("LEDGER_CRASH_ACK");
        let attempted = number("LEDGER_CRASH_SEED").checked_add(1).unwrap();
        let observed = match parent.open_private_child(&case_name) {
            Ok(dir) => {
                if ack != 0 {
                    let redo = dir.open_private_child(&name("redo")).unwrap();
                    for slot in ["slot-a", "slot-b"] {
                        assert!(
                            redo.probe(&name(slot)).unwrap().is_some(),
                            "missing {slot} with acknowledgement {ack}"
                        );
                    }
                }
                let first = require_generation(&dir, ack, attempted);
                let identity = dir
                    .probe(&name("current"))
                    .unwrap()
                    .map(|stamp| stamp.identity);
                assert_eq!(require_generation(&dir, first, first), first);
                assert_eq!(
                    dir.probe(&name("current"))
                        .unwrap()
                        .map(|stamp| stamp.identity),
                    identity,
                );
                if linking {
                    let source = dir.probe(&name("link-source")).unwrap();
                    let alias = dir.probe(&name("link-alias")).unwrap();
                    if let Some(alias) = alias {
                        let source = source.expect("a durable alias must retain its source");
                        assert_eq!(source.identity, alias.identity);
                        assert_eq!(source.links, 2);
                        dir.with_native_path(|path| {
                            assert_eq!(
                                fs::read(path.join("link-alias"))?,
                                b"complete link payload"
                            );
                            Ok(())
                        })
                        .unwrap();
                    } else if let Some(source) = source {
                        assert_eq!(source.links, 1);
                    }
                    println!(
                        "LEDGER LINK recovered links={}",
                        source.map_or(0, |info| info.links)
                    );
                }
                first
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && ack == 0 => 0,
            Err(error) => {
                panic!("missing recoverable test directory with acknowledgement {ack}: {error}")
            }
        };
        println!("LEDGER VERIFIED {case} {observed}");
        return;
    }
    let occurrence = number("LEDGER_CRASH_OCCURRENCE").max(1);
    let mut seen = 0;
    let mut hook = |barrier| {
        if format!("{barrier:?}") == barrier_name {
            seen += 1;
            if seen == occurrence {
                cut(&case, &barrier_name, occurrence);
            }
        }
        Ok(())
    };
    if phase == "Replay" {
        let dir = parent.open_private_child(&case_name).unwrap();
        let _journal = journal(&dir, &mut hook).unwrap();
        panic!("requested replay barrier {barrier_name} occurrence {occurrence} not reached");
    }
    if phase == "Discovery" {
        // The parent passes its private fixture directory; open it as private.
        let private = Directory::open_private(&root).unwrap();
        let workspace = name(&format!("redo-{case}"));
        let mut journal = Journal::open(&private, &workspace, &case_name, &mut no_fault).unwrap();
        write(&mut journal, 1, &mut hook).unwrap();
        panic!("requested discovery barrier {barrier_name} not reached");
    }
    assert_eq!(phase, "Exercise");
    let seed = number("LEDGER_CRASH_SEED");
    let dir = parent.create_private_child(&case_name).unwrap();
    let ack = |generation| {
        println!("LEDGER ACK {case} {generation}");
        io::stdout().flush().unwrap();
    };
    if seed != 0 {
        let mut store = journal(&dir, &mut no_fault).unwrap();
        for generation in 1..=seed {
            ack(write(&mut store, generation, &mut no_fault)
                .unwrap()
                .generation);
        }
    }
    if barrier_name.contains("CleanStage") {
        assert_ne!(seed, 0, "orphan scenario requires a seeded store");
        let workspace = dir.open_private_child(&name("redo")).unwrap();
        workspace
            .create_file(&name("pending-stage"))
            .unwrap()
            .io()
            .write_all_at(0, b"orphan")
            .unwrap();
    }
    if linking {
        let source = name("link-source");
        let mut stage = Stage::create(&dir).unwrap();
        stage.write_at(0, b"complete link payload").unwrap();
        stage.seal().unwrap();
        stage.publish_new(&dir, &source, &mut no_fault).unwrap();
        link_sealed(
            &dir,
            &source,
            &dir,
            &name("link-alias"),
            |_| Ok(()),
            &mut hook,
        )
        .unwrap();
        panic!("requested link barrier {barrier_name} occurrence {occurrence} not reached");
    }
    let mut store = journal(&dir, &mut hook).unwrap();
    let receipt = write(&mut store, seed + 1, &mut |at| {
        if barrier_name.contains("(RollbackFlush)") && at == Barrier::Before(Operation::WriteIntent)
        {
            return Err(io::Error::other("abandon the staged publication"));
        }
        hook(at)
    })
    .unwrap();
    ack(receipt.generation);
    if barrier_name == "Acknowledged" && occurrence == 1 {
        cut(&case, &barrier_name, occurrence);
    }
    panic!("requested barrier {barrier_name} occurrence {occurrence} not reached");
}

#[test]
fn win_read_verified_current_rejects_same_id_damage_and_pending_redo() {
    let (fixture, directory) = Fixture::new();
    let workspace = name("redo");
    let target = name("current");
    create_private_bytes(&directory, &target, b"adopted");
    let inspect = || {
        read_verified_current(&directory, &workspace, &target, |size| {
            if size == 7 {
                Ok(())
            } else {
                Err(io::ErrorKind::FileTooLarge.into())
            }
        })
    };
    let adopted = inspect().unwrap();
    assert_eq!(bytes(&adopted), b"adopted");
    assert!(directory.probe(&workspace).unwrap().is_none());
    assert!(directory.probe(&name(".publish-lease")).unwrap().is_none());
    assert_eq!(
        directory
            .open_mutable(&target)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(32)
    );
    assert!(fs::rename(fixture.0.join("current"), fixture.0.join("moved")).is_err());
    drop(adopted);

    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(fixture.0.join("current"))
        .unwrap();
    assert_eq!(inspect().err().unwrap().kind(), io::ErrorKind::WouldBlock);
    drop(held);
    drop(inspect().unwrap());

    let mut store = journal(&directory, &mut no_fault).unwrap();
    assert_eq!(store.generation(), Some(0));
    assert_eq!(bytes(&inspect().unwrap()), b"adopted");
    let clean = replace_bytes(&mut store, b"written", MUTABLE, &mut no_fault).unwrap();
    drop(store);
    assert_eq!(bytes(&inspect().unwrap()), b"written");

    let slot_bytes =
        || ["slot-a", "slot-b"].map(|slot| fs::read(fixture.0.join("redo").join(slot)).unwrap());
    let before = slot_bytes();
    let short = directory.open_mutable(&target).unwrap();
    assert_eq!(short.identity(), clean.identity);
    short.io().set_len(1).unwrap();
    short.io().flush().unwrap();
    drop(short);
    assert_eq!(
        inspect().err().unwrap().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(read(&directory, &target), b"w");
    assert_eq!(slot_bytes(), before);

    let damaged = directory.open_mutable(&target).unwrap();
    assert_eq!(damaged.identity(), clean.identity);
    damaged.io().write_all_at(0, b"changed").unwrap();
    damaged.io().flush().unwrap();
    drop(damaged);
    assert_eq!(inspect().err().unwrap().kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        directory.probe(&target).unwrap().unwrap().identity,
        clean.identity
    );
    assert_eq!(read(&directory, &target), b"changed");
    assert_eq!(slot_bytes(), before);

    let file = directory.open_mutable(&target).unwrap();
    file.io().write_all_at(0, b"written").unwrap();
    drop(file);
    let mut store = journal(&directory, &mut no_fault).unwrap();
    let failure = replace_bytes(&mut store, b"pending", MUTABLE, &mut |at| {
        inject(at, Barrier::After(Operation::Rename))
    })
    .unwrap_err();
    assert_eq!(failure.progress, Progress::Published);
    drop(store);
    let pending_slots = slot_bytes();
    let pending_target = directory.probe(&target).unwrap();
    assert_eq!(inspect().err().unwrap().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(directory.probe(&target).unwrap(), pending_target);
    assert_eq!(read(&directory, &target), b"pending");
    assert_eq!(slot_bytes(), pending_slots);

    drop(journal(&directory, &mut no_fault).unwrap());
    assert_eq!(bytes(&inspect().unwrap()), b"pending");
}

#[test]
#[ignore = "spawned by the read-only redo fixture"]
fn read_verified_current_writer_child() {
    let directory = Directory::open_private(Path::new(
        &std::env::var_os("NACRE_TEST_REDO_READER_ROOT").unwrap(),
    ))
    .unwrap();
    let mut store = recover_only(&directory, &mut no_fault).unwrap();
    println!("\nWRITER READY");
    io::stdout().flush().unwrap();
    let mut line = String::new();
    io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "publish");
    replace_bytes(&mut store, b"second", MUTABLE, &mut no_fault).unwrap();
    println!("\nWRITER PUBLISHED");
    io::stdout().flush().unwrap();
    line.clear();
    io::stdin().read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "release");
}

#[test]
fn win_read_verified_current_detects_publication_during_check() {
    let (fixture, directory) = Fixture::new();
    let workspace = name("redo");
    let target = name("current");
    let mut store = journal(&directory, &mut no_fault).unwrap();
    let first = replace_bytes(&mut store, b"first", MUTABLE, &mut no_fault).unwrap();
    drop(store);

    let mut writer = ChildFixture::start(
        "read_verified_current_writer_child",
        &[(
            "NACRE_TEST_REDO_READER_ROOT",
            &OsStrOrPath::Path(&fixture.0),
        )],
    );
    writer.wait_for("WRITER READY");
    assert_eq!(
        bytes(&read_verified_current(&directory, &workspace, &target, |_| Ok(())).unwrap()),
        b"first"
    );
    let mut published = false;
    let result = read_verified_current(&directory, &workspace, &target, |_| {
        if !published {
            writeln!(writer.stdin, "publish").unwrap();
            writer.wait_for("WRITER PUBLISHED");
            published = true;
        }
        Ok(())
    });
    assert!(published);
    assert_eq!(result.err().unwrap().kind(), io::ErrorKind::WouldBlock);
    let pin = read_verified_current(&directory, &workspace, &target, |_| Ok(())).unwrap();
    assert_ne!(pin.identity(), first.identity);
    assert_eq!(bytes(&pin), b"second");
    writeln!(writer.stdin, "release").unwrap();
    assert!(writer.child.wait().unwrap().success());
    assert_eq!(
        directory
            .open_mutable(&target)
            .err()
            .unwrap()
            .raw_os_error(),
        Some(32)
    );
}
