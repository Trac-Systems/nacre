use std::{
    fs::{self, OpenOptions},
    io::{Seek, SeekFrom, Write},
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::Command,
    sync::Barrier,
    thread,
};

use super::{fs as at, *};
use crate::local::roots::tests::{TestTree, with_child_before_exec};

const GRANT: GrantId = GrantId([1; 32]);
const OTHER: GrantId = GrantId([2; 32]);
const FIRST: AttemptId = AttemptId([3; 32]);
const RETRY: AttemptId = AttemptId([4; 32]);
const EFFECT: EffectId = EffectId([5; 32]);

fn data(path: &Path) -> Root {
    Root::approve_data(path.to_str().unwrap()).unwrap()
}

#[test]
fn writer_can_reopen_while_child_waits_to_exec() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let journal = Journal::open(&root).unwrap();
    with_child_before_exec(|| {
        assert!(matches!(Journal::open(&root), Err(Error::Busy)));
        drop(journal);
        let _reopened = Journal::open(&root).unwrap();
        assert!(matches!(Journal::open(&root), Err(Error::Busy)));
    });
}

fn path(tree: &TestTree, file: &str) -> PathBuf {
    tree.0.join("journal").join(file)
}

fn caps(requests: u32) -> Budget {
    Budget {
        requests,
        amounts: Debit::default(),
    }
}

fn reservation() -> Reservation {
    Reservation {
        effect: EFFECT,
        debit: Debit::default(),
    }
}

#[test]
fn stable_grant_replay_cannot_reset_or_repeat_attempts() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    {
        let mut journal = Journal::open(&root).unwrap();
        assert!(matches!(
            journal.reserve(GRANT, FIRST, reservation(), &caps(2)),
            Err(Error::UnknownGrant)
        ));
        journal.register_grant(GRANT).unwrap();
        assert_eq!(
            journal
                .reserve(GRANT, FIRST, reservation(), &caps(2))
                .unwrap(),
            Reserve::Recorded
        );
    }
    let mut journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
    assert_eq!(
        journal.reservation(GRANT, FIRST).unwrap(),
        Some(&reservation())
    );
    journal.register_grant(GRANT).unwrap();
    assert_eq!(
        journal
            .reserve(GRANT, FIRST, reservation(), &caps(2))
            .unwrap(),
        Reserve::AlreadyRecorded
    );
    let conflicting = Reservation {
        effect: EffectId([6; 32]),
        ..reservation()
    };
    assert!(matches!(
        journal.reserve(GRANT, FIRST, conflicting, &caps(2)),
        Err(Error::ConflictingAttempt)
    ));
    assert!(matches!(
        journal.reserve(GRANT, RETRY, reservation(), &caps(1)),
        Err(Error::LimitExceeded)
    ));
    assert_eq!(
        journal
            .reserve(GRANT, RETRY, reservation(), &caps(2))
            .unwrap(),
        Reserve::Recorded
    );
    assert!(matches!(
        journal.reserve(GRANT, AttemptId([7; 32]), reservation(), &caps(2)),
        Err(Error::LimitExceeded)
    ));
    assert_eq!(journal.usage(GRANT).unwrap().requests, 2);
}

#[test]
fn checks_separate_counters_without_partial_debit() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    let asset = AssetId::new([10; 32]).unwrap();
    let other = AssetId::new([11; 32]).unwrap();
    let mut limit = caps(2);
    limit.amounts.fees = BaseAmount::new(4);
    limit.amounts.spend = BaseAmount::new(8);
    limit.amounts.set_asset(asset.amount(2));
    limit.amounts.set_asset(other.amount(100));
    let mut value = reservation();
    value.debit.fees = BaseAmount::new(3);
    value.debit.spend = BaseAmount::new(7);
    value.debit.set_asset(asset.amount(2));
    value.debit.set_asset(other.amount(6));

    for narrowed in [
        Debit {
            fees: BaseAmount::new(2),
            ..limit.amounts.clone()
        },
        Debit {
            spend: BaseAmount::new(6),
            ..limit.amounts.clone()
        },
        {
            let mut narrowed = limit.amounts.clone();
            narrowed.set_asset(asset.amount(1));
            narrowed
        },
    ] {
        assert!(matches!(
            journal.reserve(
                GRANT,
                FIRST,
                value.clone(),
                &Budget {
                    requests: 2,
                    amounts: narrowed
                }
            ),
            Err(Error::LimitExceeded)
        ));
        assert_eq!(journal.reservation(GRANT, FIRST).unwrap(), None);
        assert_eq!(journal.usage(GRANT).unwrap(), &Budget::default());
    }
    journal
        .reserve(GRANT, FIRST, value.clone(), &limit)
        .unwrap();
    drop(journal);
    let journal = Journal::open(&root).unwrap();
    assert_eq!(journal.reservation(GRANT, FIRST).unwrap(), Some(&value));
    assert_eq!(
        journal.usage(GRANT).unwrap(),
        &Budget {
            requests: 1,
            amounts: value.debit
        }
    );
}

#[test]
fn overflow_cannot_wrap_budget_or_publish_an_attempt() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    let mut limit = caps(2);
    limit.amounts.fees = BaseAmount::new(u128::MAX);
    let mut value = reservation();
    value.debit.fees = limit.amounts.fees;
    journal.reserve(GRANT, FIRST, value, &limit).unwrap();
    let mut value = reservation();
    value.debit.fees = BaseAmount::new(1);
    assert!(matches!(
        journal.reserve(GRANT, RETRY, value, &limit),
        Err(Error::Overflow)
    ));
    assert_eq!(journal.reservation(GRANT, RETRY).unwrap(), None);
    assert_eq!(
        journal.usage(GRANT).unwrap().amounts.fees,
        limit.amounts.fees
    );
    let grant = Grant {
        used: Budget {
            requests: u32::MAX,
            amounts: Debit::default(),
        },
        ..Grant::default()
    };
    assert!(matches!(
        grant.checked_usage(&Debit::default(), None),
        Err(Error::Overflow)
    ));
}

#[test]
fn two_independent_writers_race_for_the_last_unit() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    Journal::open(&root).unwrap().register_grant(GRANT).unwrap();
    let barrier = Barrier::new(2);
    let outcomes = thread::scope(|scope| {
        let start = |attempt| {
            let (root, barrier) = (&root, &barrier);
            scope.spawn(move || {
                barrier.wait();
                let opened = Journal::open(root);
                barrier.wait(); // The winner holds the lock through both opens.
                let first = match opened {
                    Ok(mut journal) => {
                        Some(journal.reserve(GRANT, attempt, reservation(), &caps(1)))
                    }
                    Err(Error::Busy) => None,
                    Err(error) => Some(Err(error)),
                };
                barrier.wait(); // The first writer has closed before the retry.
                if let Some(result) = first {
                    assert_eq!(result.unwrap(), Reserve::Recorded);
                    false
                } else {
                    let mut journal = Journal::open(root).unwrap();
                    assert!(matches!(
                        journal.reserve(GRANT, attempt, reservation(), &caps(1)),
                        Err(Error::LimitExceeded)
                    ));
                    true
                }
            })
        };
        let first = start(FIRST);
        let second = start(RETRY);
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_ne!(outcomes[0], outcomes[1]);
    let journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
    assert_ne!(
        journal.reservation(GRANT, FIRST).unwrap().is_some(),
        journal.reservation(GRANT, RETRY).unwrap().is_some()
    );
}

fn attempt_bytes(attempt: AttemptId) -> Vec<u8> {
    let mut bytes = Vec::new();
    format::write_record(
        &mut bytes,
        format::Record::Attempt(GRANT, attempt, &reservation()),
    )
    .unwrap();
    bytes
}

fn append_raw(log: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new().append(true).open(log).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn interrupted_appends_drop_only_the_partial_frame() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    {
        let mut journal = Journal::open(&root).unwrap();
        journal.register_grant(GRANT).unwrap();
        journal
            .reserve(GRANT, FIRST, reservation(), &caps(2))
            .unwrap();
    }
    let log = path(&tree, LOG);
    let committed = fs::read(&log).unwrap();
    let frame = attempt_bytes(RETRY);
    for cut in [1, 8, 15, 16, 17, frame.len() - 32, frame.len() - 1] {
        append_raw(&log, &frame[..cut]);
        let journal = Journal::open(&root).unwrap();
        assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
        assert_eq!(
            journal.reservation(GRANT, FIRST).unwrap(),
            Some(&reservation())
        );
        assert_eq!(journal.reservation(GRANT, RETRY).unwrap(), None);
        assert_eq!(fs::read(&log).unwrap(), committed);
    }
    let mut journal = Journal::open(&root).unwrap();
    assert_eq!(
        journal
            .reserve(GRANT, RETRY, reservation(), &caps(2))
            .unwrap(),
        Reserve::Recorded
    );
}

#[test]
fn append_io_failure_requires_recovery_before_reusing_counters() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    journal.compact().unwrap();
    journal.log = File::open(path(&tree, LOG)).unwrap();
    assert!(matches!(
        journal.reserve(GRANT, FIRST, reservation(), &caps(1)),
        Err(Error::Io(_))
    ));
    assert!(matches!(journal.usage(GRANT), Err(Error::ReopenRequired)));
    assert!(matches!(
        journal.reserve(GRANT, FIRST, reservation(), &caps(1)),
        Err(Error::ReopenRequired)
    ));
    drop(journal);
    let mut journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 0);
    assert_eq!(
        journal
            .reserve(GRANT, FIRST, reservation(), &caps(1))
            .unwrap(),
        Reserve::Recorded
    );
}

#[test]
fn append_sync_errors_recover_the_same_journal() {
    for synced in [false, true] {
        for errno in [
            Errno::INTR,
            Errno::IO,
            Errno::ACCESS,
            Errno::MFILE,
            Errno::NOSPC,
            Errno::DQUOT,
        ] {
            let tree = TestTree::new();
            let root = data(&tree.0);
            let mut journal = Journal::open(&root).unwrap();
            journal.register_grant(GRANT).unwrap();
            journal
                .reserve(GRANT, FIRST, reservation(), &caps(2))
                .unwrap();
            let record = format::Record::Attempt(GRANT, RETRY, &reservation());
            let end = journal.end + record.frame_len().unwrap();
            journal.recovery.set(Recovery::CheckAppend(end));
            format::append(&mut journal.log, record).unwrap();
            if synced {
                journal.log.sync_all().unwrap();
            }
            assert!(matches!(
                journal.finish_append(end, Err(errno.into())),
                Err(Error::Io(error)) if error.raw_os_error() == Some(errno.raw_os_error())
            ));
            assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
            assert_eq!(journal.reservation(GRANT, RETRY).unwrap(), None);
            assert_eq!(
                journal
                    .reserve(GRANT, RETRY, reservation(), &caps(2))
                    .unwrap(),
                Reserve::Recorded
            );
            assert_eq!(
                journal
                    .reserve(GRANT, RETRY, reservation(), &caps(2))
                    .unwrap(),
                Reserve::AlreadyRecorded
            );
            journal.flush().unwrap();
            drop(journal);
            let journal = Journal::open(&root).unwrap();
            assert_eq!(journal.usage(GRANT).unwrap().requests, 2);
            assert_eq!(
                journal.reservation(GRANT, FIRST).unwrap(),
                Some(&reservation())
            );
            assert_eq!(
                journal.reservation(GRANT, RETRY).unwrap(),
                Some(&reservation())
            );
        }
    }
}

#[test]
fn compaction_rolls_back_a_pending_append_before_replacing_the_log() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    journal
        .reserve(GRANT, FIRST, reservation(), &caps(2))
        .unwrap();
    let pending = reservation();
    let record = format::Record::Attempt(GRANT, RETRY, &pending);
    let end = journal.end + record.frame_len().unwrap();
    journal.recovery.set(Recovery::CheckAppend(end));
    format::append(&mut journal.log, record).unwrap();
    journal.log.sync_all().unwrap();
    assert!(matches!(
        journal.finish_append(end, Err(Errno::IO.into())),
        Err(Error::Io(error)) if error.raw_os_error() == Some(Errno::IO.raw_os_error())
    ));

    journal.compact().unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Busy)));
    drop(journal);
    let mut journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
    assert_eq!(journal.reservation(GRANT, FIRST).unwrap(), Some(&pending));
    assert_eq!(journal.reservation(GRANT, RETRY).unwrap(), None);
    assert_eq!(
        journal.reserve(GRANT, RETRY, pending, &caps(2)).unwrap(),
        Reserve::Recorded
    );
    assert_eq!(journal.usage(GRANT).unwrap().requests, 2);
}

#[test]
fn restart_counts_the_durable_attempt_until_rollback_is_durable() {
    for rollback_first in [false, true] {
        let tree = TestTree::new();
        let root = data(&tree.0);
        let mut journal = Journal::open(&root).unwrap();
        journal.register_grant(GRANT).unwrap();
        let reservation = reservation();
        journal
            .reserve(GRANT, FIRST, reservation.clone(), &caps(2))
            .unwrap();

        let frame = format::Record::Attempt(GRANT, RETRY, &reservation);
        let end = journal.end + frame.frame_len().unwrap();
        journal.recovery.set(Recovery::CheckAppend(end));
        format::append(&mut journal.log, frame).unwrap();
        journal.log.sync_all().unwrap();
        assert!(journal.finish_append(end, Err(Errno::IO.into())).is_err());
        if rollback_first {
            journal.flush().unwrap();
        }
        drop(journal);

        let mut journal = Journal::open(&root).unwrap();
        assert_eq!(
            journal.usage(GRANT).unwrap().requests,
            if rollback_first { 1 } else { 2 }
        );
        assert_eq!(
            journal.reservation(GRANT, RETRY).unwrap(),
            (!rollback_first).then_some(&reservation)
        );
        assert_eq!(
            journal
                .reserve(GRANT, RETRY, reservation, &caps(2))
                .unwrap(),
            if rollback_first {
                Reserve::Recorded
            } else {
                Reserve::AlreadyRecorded
            }
        );
        assert_eq!(journal.usage(GRANT).unwrap().requests, 2);
    }
}

#[test]
fn checked_append_recovery_refuses_a_damaged_frame() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    let mut frame = attempt_bytes(FIRST);
    *frame.last_mut().unwrap() ^= 1;
    journal.log.write_all(&frame).unwrap();
    let length = journal.end + frame.len() as u64;
    journal.recovery.set(Recovery::CheckAppend(length));
    assert!(matches!(journal.flush(), Err(Error::ReopenRequired)));
    assert!(matches!(journal.usage(GRANT), Err(Error::ReopenRequired)));
    assert_eq!(journal.log.metadata().unwrap().len(), length);
    drop(journal);
    assert!(matches!(Journal::open(&root), Err(Error::Corrupt)));
}

#[test]
fn uncertain_compaction_rename_checks_the_installed_log() {
    for installed in [false, true] {
        let tree = TestTree::new();
        let root = data(&tree.0);
        let mut journal = Journal::open(&root).unwrap();
        journal.register_grant(GRANT).unwrap();
        journal
            .reserve(GRANT, FIRST, reservation(), &caps(2))
            .unwrap();
        stage(&journal.dir, &journal.grants, &BTreeSet::new()).unwrap();
        journal.recovery.set(Recovery::CheckRename);
        if installed {
            at::renameat(&journal.dir, NEXT, &journal.dir, LOG).unwrap();
            assert!(matches!(
                journal.reserve(GRANT, RETRY, reservation(), &caps(2)),
                Err(Error::ReopenRequired)
            ));
        } else {
            assert_eq!(
                journal
                    .reserve(GRANT, RETRY, reservation(), &caps(2))
                    .unwrap(),
                Reserve::Recorded
            );
        }
        drop(journal);
        let journal = Journal::open(&root).unwrap();
        assert_eq!(
            journal.usage(GRANT).unwrap().requests,
            if installed { 1 } else { 2 }
        );
    }
}

#[test]
fn complete_corruption_fails_closed_without_truncating() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    Journal::open(&root).unwrap().register_grant(GRANT).unwrap();
    let log = path(&tree, LOG);
    let end = fs::metadata(&log).unwrap().len();
    let frame = attempt_bytes(FIRST);
    append_raw(&log, &frame);
    let intact = fs::read(&log).unwrap();
    let mut file = OpenOptions::new().write(true).open(&log).unwrap();
    for offset in [end, end + 16, intact.len() as u64 - 1] {
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&[intact[offset as usize] ^ 1]).unwrap();
        file.sync_all().unwrap();
        assert!(matches!(Journal::open(&root), Err(Error::Corrupt)));
        assert_eq!(file.metadata().unwrap().len(), intact.len() as u64);
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&[intact[offset as usize]]).unwrap();
        file.sync_all().unwrap();
    }
    assert_eq!(
        Journal::open(&root).unwrap().usage(GRANT).unwrap().requests,
        1
    );
}

#[test]
fn abrupt_exit_before_and_after_durable_reservation() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    Journal::open(&root).unwrap().register_grant(GRANT).unwrap();
    for (point, count) in [("before", 0), ("after", 1)] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "local::journal::tests::crash_child"])
            .env("NACRE_C13_CRASH_DIR", &tree.0)
            .env("NACRE_C13_CRASH_POINT", point)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(93), "{output:?}");
        let journal = Journal::open(&root).unwrap();
        assert_eq!(journal.usage(GRANT).unwrap().requests, count);
        assert_eq!(
            journal.reservation(GRANT, FIRST).unwrap().is_some(),
            count == 1
        );
    }
}

#[test]
fn crash_child() {
    let Some(path) = std::env::var_os("NACRE_C13_CRASH_DIR") else {
        return;
    };
    let root = data(Path::new(&path));
    let mut journal = Journal::open(&root).unwrap();
    match std::env::var("NACRE_C13_CRASH_POINT").unwrap().as_str() {
        "before" => {
            journal.log.write_all(&attempt_bytes(FIRST)[..30]).unwrap();
            journal.log.sync_all().unwrap();
        }
        "after" => {
            assert_eq!(
                journal
                    .reserve(GRANT, FIRST, reservation(), &caps(1))
                    .unwrap(),
                Reserve::Recorded
            );
        }
        _ => panic!("unexpected crash point"),
    }
    std::process::exit(93);
}

#[test]
fn compaction_replaces_the_log_without_resetting_or_releasing_the_lock() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    journal.register_grant(OTHER).unwrap();
    for byte in 0..12 {
        journal
            .reserve(GRANT, AttemptId([byte; 32]), reservation(), &caps(12))
            .unwrap();
    }
    assert!(journal.compaction_due());
    let end = journal.end;
    journal.compact().unwrap();
    assert!(journal.end < end);
    assert!(matches!(Journal::open(&root), Err(Error::Busy)));
    let used = journal.usage(GRANT).unwrap().clone();
    drop(journal);
    let journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap(), &used);
    assert_eq!(journal.usage(OTHER).unwrap(), &Budget::default());
    for byte in 0..12 {
        assert_eq!(
            journal.reservation(GRANT, AttemptId([byte; 32])).unwrap(),
            Some(&reservation())
        );
    }
}

#[test]
fn closed_grant_compacts_to_counters_and_cannot_reuse_old_attempts() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    journal.register_grant(OTHER).unwrap();
    let asset = AssetId::new([10; 32]).unwrap();
    let other = AssetId::new([11; 32]).unwrap();
    let mut value = reservation();
    value.debit.fees = BaseAmount::new(2);
    value.debit.spend = BaseAmount::new(3);
    value.debit.set_asset(asset.amount(5));
    value.debit.set_asset(other.amount(7));
    let count = 128;
    let mut caps = caps(count + 1);
    caps.amounts.fees = BaseAmount::new(2 * u128::from(count));
    caps.amounts.spend = BaseAmount::new(3 * u128::from(count));
    caps.amounts.set_asset(asset.amount(5 * u128::from(count)));
    caps.amounts.set_asset(other.amount(7 * u128::from(count)));
    for i in 0..count {
        journal
            .reserve(GRANT, AttemptId([i as u8; 32]), value.clone(), &caps)
            .unwrap();
    }
    journal.reserve(OTHER, FIRST, value.clone(), &caps).unwrap();
    assert_eq!(journal.grants[&GRANT].attempts.len(), count as usize);
    let before = journal.end;
    journal.close_grant(GRANT).unwrap();
    // Also cover recovery of the terminal record before checkpoint publication.
    let (recovered, _, _) = format::recover(&mut File::open(path(&tree, LOG)).unwrap()).unwrap();
    assert!(recovered[&GRANT].closed);
    assert_eq!(recovered[&GRANT].used, *journal.usage(GRANT).unwrap());
    assert!(matches!(
        journal.reserve(GRANT, AttemptId([0; 32]), value.clone(), &caps),
        Err(Error::ClosedGrant)
    ));
    journal.compact().unwrap();
    assert_eq!(journal.grants[&GRANT].attempts.len(), 0);
    assert!(journal.end < before);
    drop(journal);

    let mut journal = Journal::open(&root).unwrap();
    assert_eq!(journal.grants[&GRANT].attempts.len(), 0);
    assert_eq!(
        journal.usage(GRANT).unwrap(),
        &Budget {
            requests: count,
            amounts: caps.amounts.clone()
        }
    );
    assert_eq!(journal.reservation(OTHER, FIRST).unwrap(), Some(&value));
    journal.register_grant(GRANT).unwrap();
    for attempt in [AttemptId([0; 32]), AttemptId([255; 32])] {
        assert!(matches!(
            journal.reserve(GRANT, attempt, value.clone(), &caps),
            Err(Error::ClosedGrant)
        ));
    }
}

#[test]
fn recovery_uses_only_the_published_name_at_each_side_of_rename() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    journal
        .reserve(GRANT, FIRST, reservation(), &caps(1))
        .unwrap();
    stage(&journal.dir, &BTreeMap::new(), &BTreeSet::new()).unwrap();
    drop(journal);
    let journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap().requests, 1);
    assert!(!path(&tree, NEXT).exists());
    stage(&journal.dir, &journal.grants, &BTreeSet::new()).unwrap();
    at::renameat(&journal.dir, NEXT, &journal.dir, LOG).unwrap();
    drop(journal);
    assert_eq!(
        Journal::open(&root).unwrap().usage(GRANT).unwrap().requests,
        1
    );
}

#[test]
fn requires_private_modes_and_reserves_the_path_for_trusted_access() {
    let tree = TestTree::new();
    let root = data(&tree.0);
    let ordinary = Root::test_approved(&tree.0);
    assert!(matches!(Journal::open(&ordinary), Err(Error::Io(_))));
    let journal = Journal::open(&root).unwrap();
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(tree.0.join("journal")), 0o700);
    assert_eq!(mode(path(&tree, LOCK)), 0o600);
    assert_eq!(mode(path(&tree, LOG)), 0o600);
    let overlap = Root::approve(tree.0.to_str().unwrap(), Some(&root)).unwrap();
    for approved in [&root, &overlap] {
        assert!(approved.open_dir("journal").is_err());
        assert!(approved.open_read("JOURNAL/attempts.v1").is_err());
    }
    drop(journal);
    fs::set_permissions(path(&tree, LOG), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Io(_))));
}

#[test]
fn rejects_symlink_and_hard_link_substitution() {
    let tree = TestTree::new();
    let target = TestTree::new();
    let root = data(&tree.0);
    let dir = tree.0.join("journal");
    symlink(&target.0, &dir).unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Io(_))));
    assert_eq!(fs::read_dir(&target.0).unwrap().count(), 0);
    fs::remove_file(dir).unwrap();
    drop(Journal::open(&root).unwrap());
    let log = path(&tree, LOG);
    let external = target.0.join("outside");
    fs::rename(&log, &external).unwrap();
    let original = fs::read(&external).unwrap();
    symlink(&external, &log).unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Io(_))));
    fs::remove_file(&log).unwrap();
    fs::hard_link(&external, &log).unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Io(_))));
    assert_eq!(fs::read(external).unwrap(), original);
}

#[test]
fn rejects_truncated_published_snapshot() {
    let t = TestTree::new();
    let root = data(&t.0);
    let mut journal = Journal::open(&root).unwrap();
    journal.register_grant(GRANT).unwrap();
    journal
        .reserve(GRANT, FIRST, reservation(), &caps(1))
        .unwrap();
    journal.close_grant(GRANT).unwrap();
    journal.compact().unwrap();
    drop(journal);

    let log = path(&t, LOG);
    let bytes = fs::read(&log).unwrap();
    let last = bytes.len() - 1;
    for cut in std::iter::once(last).chain(0..last) {
        fs::write(&log, &bytes[..cut]).unwrap();
        assert!(
            matches!(Journal::open(&root), Err(Error::Corrupt)),
            "snapshot cut at {cut}"
        );
        assert_eq!(fs::read(&log).unwrap(), bytes[..cut]);
    }
    let mut damaged = bytes;
    damaged[..8].copy_from_slice(b"NACJNL1\0");
    fs::write(&log, &damaged).unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Corrupt)));
    assert_eq!(fs::read(&log).unwrap(), damaged);
}

#[test]
fn reads_legacy_checkpoint_but_rejects_its_incomplete_snapshot() {
    let t = TestTree::new();
    let root = data(&t.0);
    drop(Journal::open(&root).unwrap());
    let log = path(&t, LOG);
    let mut bytes = b"NACJNL1\0".to_vec();
    let mut budget = caps(1);
    budget.amounts = reservation().debit;
    format::write_record(&mut bytes, format::Record::ClosedSnapshot(GRANT, &budget)).unwrap();
    fs::write(&log, &bytes[..bytes.len() - 1]).unwrap();
    assert!(matches!(Journal::open(&root), Err(Error::Corrupt)));
    fs::write(&log, &bytes).unwrap();
    let mut journal = Journal::open(&root).unwrap();
    assert_eq!(journal.usage(GRANT).unwrap(), &budget);
    journal.compact().unwrap();
    drop(journal);
    assert!(fs::read(&log).unwrap().starts_with(b"NACJNL2\0"));
    assert_eq!(Journal::open(&root).unwrap().usage(GRANT).unwrap(), &budget);
}
fn terminal_usage() -> Budget {
    let mut b = caps(1);
    b.amounts.fees = BaseAmount::new(u128::MAX - 19);
    b.amounts.spend = BaseAmount::new(u128::MAX - 18);
    b.amounts
        .set_asset(AssetId::new([7; 32]).unwrap().amount(u128::MAX - 17));
    b.amounts
        .set_asset(AssetId::new([8; 32]).unwrap().amount(15));
    b
}
fn open_with_one_reservation(root: &Root) -> Journal {
    let mut j = Journal::open(root).unwrap();
    j.register_grant(GRANT).unwrap();
    let mut r = reservation();
    r.debit = terminal_usage().amounts;
    j.reserve(GRANT, FIRST, r, &terminal_usage()).unwrap();
    j.compact().unwrap();
    j
}
fn assert_retired(j: &mut Journal) {
    assert_eq!(j.usage(GRANT).unwrap(), &terminal_usage());
    assert_eq!(j.grants[&GRANT].attempts.len(), 0);
    j.register_grant(GRANT).unwrap();
    for a in [FIRST, RETRY] {
        assert!(matches!(
            j.reserve(GRANT, a, reservation(), &caps(3)),
            Err(Error::ClosedGrant)
        ));
    }
}

#[test]
fn only_complete_close_frames_retire_a_grant() {
    let t = TestTree::new();
    let root = data(&t.0);
    drop(open_with_one_reservation(&root));
    let log = path(&t, LOG);
    let initial = fs::read(&log).unwrap();
    let mut bytes = Vec::new();
    format::write_record(&mut bytes, format::Record::Close(GRANT)).unwrap();
    assert_eq!(bytes.len(), 81);
    for cut in 0..bytes.len() {
        append_raw(&log, &bytes[..cut]);
        let j = Journal::open(&root).unwrap();
        assert_eq!(j.usage(GRANT).unwrap(), &terminal_usage());
        assert!(j.reservation(GRANT, FIRST).unwrap().is_some());
        assert!(!j.grants[&GRANT].closed);
        assert_eq!(fs::read(&log).unwrap(), initial);
    }
    append_raw(&log, &bytes);
    assert_retired(&mut Journal::open(&root).unwrap());
}

#[test]
fn partial_staging_and_rename_preserve_retired_grants() {
    let t = TestTree::new();
    let root = data(&t.0);
    let mut j = open_with_one_reservation(&root);
    j.close_grant(GRANT).unwrap();
    let log = path(&t, LOG);
    let next = path(&t, NEXT);
    let original = fs::read(&log).unwrap();
    let closed = stage(&j.dir, &j.grants, &BTreeSet::new()).unwrap();
    let size = closed.metadata().unwrap().len();
    drop(closed);
    drop(j);
    for cut in 0..=size {
        let j = Journal::open(&root).unwrap();
        let staged = stage(&j.dir, &j.grants, &BTreeSet::new()).unwrap();
        staged.set_len(cut).unwrap();
        staged.sync_all().unwrap();
        drop(staged);
        drop(j);
        assert_retired(&mut Journal::open(&root).unwrap());
        assert_eq!(fs::read(&log).unwrap(), original);
        assert!(!next.exists());
    }
    let j = Journal::open(&root).unwrap();
    drop(stage(&j.dir, &j.grants, &BTreeSet::new()).unwrap());
    at::renameat(&j.dir, NEXT, &j.dir, LOG).unwrap();
    drop(j);
    let mut j = Journal::open(&root).unwrap();
    assert_retired(&mut j);
    j.compact().unwrap();
    drop(j);
    assert_retired(&mut Journal::open(&root).unwrap());
}

#[test]
fn corrupt_terminal_records_and_illegal_replays_fail_closed() {
    for compact in [false, true] {
        let t = TestTree::new();
        let root = data(&t.0);
        let mut j = open_with_one_reservation(&root);
        j.close_grant(GRANT).unwrap();
        if compact {
            j.compact().unwrap();
        }
        drop(j);
        let log = path(&t, LOG);
        let mut bytes = fs::read(&log).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&log, &bytes).unwrap();
        assert!(matches!(Journal::open(&root), Err(Error::Corrupt)));
        assert_eq!(fs::read(&log).unwrap(), bytes);
        *bytes.last_mut().unwrap() ^= 1;
        for extra in [
            format::Record::Close(GRANT),
            format::Record::Close(OTHER),
            format::Record::Attempt(GRANT, RETRY, &reservation()),
        ] {
            let mut bad = bytes.clone();
            format::write_record(&mut bad, extra).unwrap();
            fs::write(&log, &bad).unwrap();
            assert!(matches!(Journal::open(&root), Err(Error::Corrupt)));
        }
    }
}

#[test]
fn large_journal_and_debit_overflow_preserve_accounting() {
    let t = TestTree::new();
    let root = data(&t.0);
    let mut j = open_with_one_reservation(&root);
    let mut limit = terminal_usage();
    limit.requests = u32::MAX;
    limit.amounts.spend = BaseAmount::new(u128::MAX);
    limit
        .amounts
        .set_asset(AssetId::new([7; 32]).unwrap().amount(u128::MAX));
    let mut r = reservation();
    r.debit.spend = BaseAmount::new(19);
    assert!(matches!(
        j.reserve(GRANT, RETRY, r, &limit),
        Err(Error::Overflow)
    ));
    let mut r = reservation();
    r.debit.set_asset(AssetId::new([7; 32]).unwrap().amount(18));
    assert!(matches!(
        j.reserve(GRANT, RETRY, r, &limit),
        Err(Error::Overflow)
    ));
    assert_eq!(j.usage(GRANT).unwrap(), &terminal_usage());
    assert_eq!(j.reservation(GRANT, RETRY).unwrap(), None);
    for i in 0u32..1025 {
        let mut h = [0; 32];
        h[..4].copy_from_slice(&i.to_le_bytes());
        j.register_grant(GrantId(h)).unwrap();
        j.reserve(GRANT, AttemptId(h), reservation(), &limit)
            .unwrap();
    }
    j.compact().unwrap();
    drop(j);
    let j = Journal::open(&root).unwrap();
    assert_eq!(j.grants.len(), 1026);
    assert_eq!(j.grants[&GRANT].attempts.len(), 1026);
    assert_eq!(j.usage(GRANT).unwrap().amounts, terminal_usage().amounts);
}
