use nacre_host::windows::files::{Name, ReaderShare};

use super::*;
use crate::local::journal::storage::TestTree;

#[test]
fn scoped_record_survives_reopen_and_refuses_uncertain_commit() {
    let tree = TestTree::new();
    let data = tree.root();
    let mut store = Jobs::open(&data).unwrap();
    let principal = principal_key("operator");
    let job = fixture_record();
    let measured = Allowance::measure().unwrap();
    store
        .save(principal, job, false, measured, &mut measured.clone())
        .unwrap();
    drop(store);
    let mut store = Jobs::open(&data).unwrap();
    assert!(matches!(
        store.entry((principal, job.id)).unwrap().record.state,
        State::Running
    ));

    let scope = records::principal_dir(&store.dir, principal, false)
        .unwrap()
        .unwrap();
    let target = Name::text(&records::name(principal, job.id)).unwrap();
    let before = scope.probe(&target).unwrap().unwrap();
    let blocker = PrivateFile::open(
        &scope,
        &records::name(principal, job.id),
        ReaderShare::Pinned,
    )
    .unwrap();
    let next = Record {
        state: State::Cancelled(None),
        ..job
    };
    assert!(
        store
            .save(principal, next, false, measured, &mut measured.clone())
            .is_err()
    );
    assert_eq!(scope.probe(&target).unwrap(), Some(before));
    drop(blocker);
    drop(store);
    let retired = |store: &Jobs| {
        let state = store.entry((principal, job.id)).unwrap().record.state;
        assert!(matches!(state, State::Running | State::Cancelled(None)));
        matches!(state, State::Cancelled(None))
    };
    let store = Jobs::open(&data).unwrap();
    let before = retired(&store);
    drop(store);
    assert_eq!(before, retired(&Jobs::open(&data).unwrap()));
}

pub(super) fn fixture_record() -> Record {
    Record {
        id: [1; 32],
        grant: Some([2; 32]),
        hosted: false,
        at: Point {
            network: 1,
            fork: 0,
            height: 3,
            block_id: [4; 32],
        },
        genesis: [5; 32],
        head: Point {
            network: 1,
            fork: 0,
            height: 3,
            block_id: [4; 32],
        },
        split_id: [6; 32],
        revision: 1,
        caps: Caps {
            requests: 1,
            fee_cap: 0,
            spend_cap: 0,
            expiry: None,
        }
        .into(),
        total: 1,
        done: 0,
        state: State::Running,
        collection: None,
        imported: None,
        verified_build: false,
        teacher_review: None,
        teacher_check: None,
        verification: None,
        follows_branch: false,
        chat: false,
        check_has_tips: false,
        operation: None,
    }
}

#[test]
fn legacy_flat_records_move_once_under_the_launch_ledger() {
    let tree = TestTree::new();
    let data = tree.root();
    let parent = data.objects_dir().unwrap();
    let principal = principal_key("legacy-operator");
    let job = fixture_record();
    let mut allowance = Allowance::measure().unwrap();
    let size = records::size(principal, job, None).unwrap();
    let bytes = records::encode(principal, job, size, None, &mut allowance).unwrap();
    let name = records::name(principal, job.id);
    let native = Name::text(&name).unwrap();
    let old = parent.create_file(&native).unwrap();
    old.io().write_all_at(0, &bytes).unwrap();
    old.io().flush().unwrap();
    let id = old.identity();
    drop(old);
    for _ in 0..2 {
        let jobs = Jobs::open(&data).unwrap();
        assert_eq!(jobs.entry((principal, job.id)).unwrap().record.id, job.id);
        assert!(parent.probe(&native).unwrap().is_none());
        let scope = records::principal_dir(&jobs.dir, principal, false)
            .unwrap()
            .unwrap();
        assert_eq!(scope.probe(&native).unwrap().unwrap().identity, id);
    }
}

#[test]
fn active_and_retained_slots_apply_per_principal() {
    assert_eq!((ACTIVE_JOBS, RETAINED_JOBS), (16, 1024));
    let first = principal_key("first");
    let other = principal_key("other");
    let mut index = Index::default();
    let mut sample = fixture_record();
    for slot in 0..RETAINED_JOBS {
        sample.id[..8].copy_from_slice(&(slot as u64).to_le_bytes());
        sample.state = if slot < ACTIVE_JOBS {
            State::Running
        } else {
            State::Cancelled(None)
        };
        let key = (first, sample.id);
        if slot < ACTIVE_JOBS {
            assert_eq!(index.check_start(key), Ok(()));
        } else {
            assert_eq!(index.check_start(key), Err(Code::Busy));
        }
        let usage = index.usage_after(key, 1024).unwrap();
        index.reserve(first, sample).unwrap();
        index.apply(key, sample, false, 1024, usage);
    }
    assert_eq!(index.active(first), ACTIVE_JOBS);
    assert_eq!(index.principal_entries(first).len(), RETAINED_JOBS);
    assert_eq!(index.check_retained((first, [0xff; 32])), Err(Code::Busy));
    assert_eq!(index.check_start((other, sample.id)), Ok(()));
}

#[test]
fn restored_mtime_and_equal_length_do_not_reuse_a_cached_file_stamp() {
    use std::{
        fs::{File, FileTimes},
        io::Read,
    };

    let tree = TestTree::new();
    let data = tree.root();
    let dir = data.objects_dir().unwrap();
    let name = "stamp";
    let target = Name::text(name).unwrap();
    let file = dir.create_file(&target).unwrap();
    file.io().write_all_at(0, b"old bytes").unwrap();
    file.io().flush().unwrap();
    drop(file);
    let modified = dir
        .with_native_path(|path| File::open(path.join(name))?.metadata()?.modified())
        .unwrap();
    let previous = PrivateFile::open(&dir, name, ReaderShare::Replaceable).unwrap();
    let before = Stamp::of(&previous, 9).unwrap();
    let raw = previous.stamp().unwrap();
    let mut high_identity = raw;
    high_identity.identity.id[15] ^= 1;
    assert!(Stamp::from_windows(high_identity, 9).unwrap() != before);
    let mut high_volume = raw;
    high_volume.identity.volume_serial ^= 1 << 63;
    assert!(Stamp::from_windows(high_volume, 9).unwrap() != before);

    crate::local::journal::storage::replace(&dir, name, b"new bytes", &mut |_| Ok(())).unwrap();
    dir.with_native_path(|path| {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path.join(name))?
            .set_times(FileTimes::new().set_modified(modified))
    })
    .unwrap();
    let current = PrivateFile::open(&dir, name, ReaderShare::Pinned).unwrap();
    assert_eq!(current.stamp().unwrap().last_write, raw.last_write);
    assert!(Stamp::of(&current, 9).unwrap() != before);
    let mut original = Vec::new();
    previous.snapshot().read_to_end(&mut original).unwrap();
    assert_eq!(original, b"old bytes");
    let mut new_bytes = Vec::new();
    current.snapshot().read_to_end(&mut new_bytes).unwrap();
    assert_eq!(new_bytes, b"new bytes");
}
