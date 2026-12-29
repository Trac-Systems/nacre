use std::io::Write;

use super::*;
use crate::local::journal::storage::TestTree;

#[test]
fn reservations_reopen_across_compaction_and_partial_appends() {
    let tree = TestTree::new();
    let data = tree.root();
    let first = GrantId([1; 32]);
    let attempt = AttemptId([2; 32]);
    let reservation = Reservation {
        effect: EffectId([3; 32]),
        debit: Debit {
            fees: BaseAmount::new(4),
            spend: BaseAmount::new(5),
            ..Debit::default()
        },
    };
    let caps = Budget {
        requests: 1,
        amounts: reservation.debit.clone(),
    };
    let mut store = Journal::open(&data).unwrap();
    assert!(matches!(Journal::open(&data), Err(Error::Busy)));
    store.register_grant(first).unwrap();
    assert_eq!(
        store
            .reserve(first, attempt, reservation.clone(), &caps)
            .unwrap(),
        Reserve::Recorded
    );
    store.compact().unwrap();
    assert!(matches!(Journal::open(&data), Err(Error::Busy)));
    store.log.write_all(&[1, 2, 3]).unwrap();
    store.log.sync_all().unwrap();
    drop(store);

    // Replay the acknowledged selection after its published name is lost.
    storage::remove(&data.journal_dir().unwrap(), POINTER).unwrap();
    let mut store = Journal::open(&data).unwrap();
    assert_eq!(store.usage(first).unwrap(), &caps);
    assert_eq!(
        store.reservation(first, attempt).unwrap(),
        Some(&reservation)
    );
    assert_eq!(
        store
            .reserve(first, attempt, reservation.clone(), &caps)
            .unwrap(),
        Reserve::AlreadyRecorded
    );
    assert!(matches!(
        store.reserve(first, AttemptId([4; 32]), reservation, &caps),
        Err(Error::LimitExceeded)
    ));
    assert_eq!(store.usage(first).unwrap(), &caps);
}

#[test]
fn migrates_a_legacy_checkpoint_and_rejects_more_than_one_link() {
    let tree = TestTree::new();
    let data = tree.root();
    let dir = data.journal_dir().unwrap();
    let name = Name::text(LOG).unwrap();
    let file = dir.create_file(&name).unwrap();
    file.io().write_all_at(0, b"NACJNL1\0").unwrap();
    file.io().flush().unwrap();
    drop(file);
    let mut store = Journal::open(&data).unwrap();
    store.register_grant(GrantId([8; 32])).unwrap();
    store.compact().unwrap();
    drop(store);
    let file = PrivateFile::open(&dir, ALT_LOG, ReaderShare::Pinned).unwrap();
    let mut magic = [0; 8];
    file.read_exact_at(&mut magic, 0).unwrap();
    assert_eq!(&magic, b"NACJNL2\0");
    drop(file);
    dir.with_native_path(|path| std::fs::hard_link(path.join(ALT_LOG), path.join("alias")))
        .unwrap();
    assert!(matches!(Journal::open(&data), Err(Error::Io(_))));
}

const CRASH_ROOT: &str = "NACRE_STATE_JOURNAL_ROOT";
const CRASH_BARRIER: &str = "NACRE_STATE_JOURNAL_BARRIER";

#[test]
#[ignore = "subprocess entry point"]
fn compaction_child() {
    fn hook(barrier: Barrier) -> io::Result<()> {
        let marker = format!("{barrier:?}");
        if std::env::var(CRASH_BARRIER).as_deref() == Ok(&marker) {
            storage::pause_for_kill(&marker);
        }
        Ok(())
    }

    let data = Root::approve_data(&std::env::var(CRASH_ROOT).unwrap()).unwrap();
    let mut store = Journal::open(&data).unwrap();
    store.compaction_hook = Some(hook);
    store.compact_ended(|_, _| true).unwrap();
    panic!("child passed the selected publication step");
}

#[test]
fn killed_compactions_reopen_without_losing_reservations() {
    let grant = GrantId([7; 32]);
    let attempt = AttemptId([8; 32]);
    let reservation = Reservation {
        effect: EffectId([9; 32]),
        debit: Debit::default(),
    };
    let caps = Budget {
        requests: 1,
        amounts: Debit::default(),
    };
    for operation in [
        Operation::ResetSlot,
        Operation::WriteStage,
        Operation::FlushStage,
        Operation::WriteIntent,
        Operation::FlushIntent,
        Operation::Rename,
        Operation::FlushCompletion,
    ] {
        for barrier in [Barrier::Before(operation), Barrier::After(operation)] {
            let tree = TestTree::new();
            let data = tree.root();
            let mut store = Journal::open(&data).unwrap();
            store.register_grant(grant).unwrap();
            store
                .reserve(grant, attempt, reservation.clone(), &caps)
                .unwrap();
            drop(store);
            let stop = format!("{barrier:?}");
            storage::kill_at_marker(
                std::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "local::journal::windows::tests::compaction_child",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env(CRASH_ROOT, &tree.0)
                    .env(CRASH_BARRIER, &stop),
                &stop,
            );
            let must_retire = matches!(
                barrier,
                Barrier::After(Operation::FlushIntent)
                    | Barrier::Before(Operation::Rename)
                    | Barrier::After(Operation::Rename)
                    | Barrier::Before(Operation::FlushCompletion)
                    | Barrier::After(Operation::FlushCompletion)
            );
            let may_retire = must_retire
                || matches!(
                    barrier,
                    Barrier::After(Operation::WriteIntent)
                        | Barrier::Before(Operation::FlushIntent)
                );
            for _ in 0..2 {
                let mut store = Journal::open(&data).unwrap();
                assert_eq!(store.usage(grant).unwrap(), &caps);
                match store.reserve(grant, attempt, reservation.clone(), &caps) {
                    Err(Error::ClosedGrant) => assert!(may_retire, "{barrier:?}"),
                    Ok(Reserve::AlreadyRecorded) => assert!(!must_retire, "{barrier:?}"),
                    other => panic!("unexpected recovered grant at {barrier:?}: {other:?}"),
                }
            }
        }
    }
}

#[test]
fn missing_selection_cannot_choose_an_older_log_after_compaction() {
    let tree = TestTree::new();
    let data = tree.root();
    let mut store = Journal::open(&data).unwrap();
    let id = GrantId([7; 32]);
    store.register_grant(id).unwrap();
    store.compact_ended(|_, _| true).unwrap();
    drop(store);
    let dir = data.journal_dir().unwrap();
    storage::remove(&dir, POINTER).unwrap();
    dir.with_native_path(|path| std::fs::remove_dir_all(path.join(REDO_DIR)))
        .unwrap();
    assert!(matches!(Journal::open(&data), Err(Error::Corrupt)));
}
