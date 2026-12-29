use std::{
    env, fs,
    io::{self, Read, Seek, Write},
    os::windows::io::AsHandle,
    path::PathBuf,
    process::Command,
};

use nacre_host::windows::{
    commit::{Barrier, Journal, Operation},
    files::{Name, stamp},
    security,
};

use super::{
    Sample, check_config_dir, config_dir, open, publish_durable, read, read_config, remove,
    replace, replace_bootstrap, replace_durable, replace_locked, sample, sample_generation,
    scratch, stage,
    windows::{
        SampleStep, account_dir, bootstrap_with, config_in, replace_locked_with, sample_with,
    },
};
use crate::local::roots::{FileAccess, Root, tests::TestTree};

#[test]
fn win_private_publication() {
    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let dir = data.mining_host(true).unwrap();
    let name = "sample";
    assert!(matches!(
        sample(&dir, name, 12, |_| Ok(())).unwrap(),
        Sample::Absent
    ));

    replace(&dir, name, b"old value").unwrap();
    let old = dir
        .open_named_file(&Name::text(name).unwrap(), FileAccess::Replaceable)
        .unwrap();
    assert_eq!(stamp(old.as_handle()).unwrap().links, 1);
    for boundary in [SampleStep::Opened, SampleStep::Inspected] {
        let result = sample_with(
            &dir,
            name,
            12,
            |_, _| Ok(()),
            |step| {
                if step == boundary {
                    replace(&dir, name, b"new value").unwrap();
                }
            },
        )
        .unwrap();
        assert!(matches!(result, Sample::Replaced));
    }
    let old_stamp = stamp(old.as_handle()).unwrap();
    assert_eq!(old_stamp.links, 0, "{old_stamp:?}");
    let mut bytes = Vec::new();
    (&old).read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"old value");
    assert_eq!(read(&dir, name, 9).unwrap(), b"new value");
    assert_eq!(
        read(&dir, name, 8).unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );

    let status_path = tree.0.join("mining-host").join(name);
    let linked = status_path.with_file_name("linked");
    fs::hard_link(&status_path, &linked).unwrap();
    let error = sample(&dir, name, 12, |_| Ok(()));
    assert!(matches!(error, Err(error) if error.kind() == io::ErrorKind::PermissionDenied));
    assert_eq!(
        dir.directory()
            .probe(&Name::text(name).unwrap())
            .unwrap()
            .unwrap()
            .links,
        2
    );
    fs::remove_file(linked).unwrap();

    let writing = dir
        .open_named_file(&Name::text("writing").unwrap(), FileAccess::Create)
        .unwrap();
    let observed = sample(&dir, "writing", 12, |_| Ok(()));
    assert!(matches!(observed, Err(error) if error.kind() == io::ErrorKind::WouldBlock));
    drop(writing);
    assert!(
        matches!(sample(&dir, "writing", 12, |_| Ok(())).unwrap(), Sample::Checked(bytes, ()) if bytes.is_empty())
    );

    let pinned = open(&dir, name).unwrap();
    let error = replace(&dir, name, b"blocked").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock, "{error:?}");
    drop(pinned);
    assert_eq!(read(&dir, name, 12).unwrap(), b"new value");
}

#[test]
fn win_private_remove_and_durable_replace() {
    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let dir = data.mining_host(true).unwrap();
    replace_durable(&dir, "record", b"first").unwrap();
    assert_eq!(read(&dir, "record", 16).unwrap(), b"first");
    replace_durable(&dir, "record", b"second").unwrap();
    assert_eq!(read(&dir, "record", 16).unwrap(), b"second");
    remove(&dir, "record").unwrap();
    // An absent name reports NotFound, as unlinkat does on Unix.
    assert_eq!(
        remove(&dir, "record").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        read(&dir, "record", 16).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    // A directory entry is not a private file.
    dir.private_child("nested", true).unwrap();
    assert_eq!(
        remove(&dir, "nested").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    // A second link is evidence, not a private file to remove.
    replace(&dir, "linked", b"bytes").unwrap();
    fs::hard_link(
        tree.0.join("mining-host").join("linked"),
        tree.0.join("alias"),
    )
    .unwrap();
    assert_eq!(
        remove(&dir, "linked").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn win_private_publication_bootstrap_stays_in_grants_until_rename() {
    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    let name = "api.token";
    replace_bootstrap(&data, name, b"old token").unwrap();
    let old = data
        .open_named_file(&Name::text(name).unwrap(), FileAccess::Replaceable)
        .unwrap();
    let old_id = stamp(old.as_handle()).unwrap().identity;
    let mut steps = Vec::new();
    bootstrap_with(&data, name, b"new token", &mut |boundary| {
        steps.push(boundary);
        assert_eq!(data.open_dir("grants").err().unwrap().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(data.open_read(name).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        let grants = data.storage_root("grants", false).unwrap();
        let mut stage_count = 0;
        grants.directory().entries(|entry| {
            if entry.name.to_string_lossy().starts_with("stage-") {
                stage_count += 1;
                let staged = grants
                    .directory()
                    .probe(&Name::native(&entry.name)?)?
                    .expect("staging entry remains pinned");
                assert_eq!(staged.links, 1);
                let empty = matches!(
                    boundary,
                    Barrier::After(Operation::CreateStage) | Barrier::Before(Operation::WriteStage)
                );
                assert_eq!(staged.length, if empty { 0 } else { 9 });
            }
            Ok(())
        })?;
        let current = data.directory().probe(&Name::text(name)?)?.unwrap();
        if boundary == Barrier::After(Operation::Rename) {
            assert_eq!(stage_count, 0);
            assert_ne!(current.identity, old_id);
            assert_eq!(current.links, 1);
            // The redo workspace still holds the stage's writable handle at this boundary.
            assert!(matches!(sample(&data, name, 9, |_| Ok(())), Err(error) if error.kind() == io::ErrorKind::WouldBlock));
        } else {
            let created = boundary != Barrier::Before(Operation::CreateStage);
            assert_eq!(stage_count, usize::from(created));
            assert_eq!(current.identity, old_id);
            assert_eq!(current.links, 1);
            assert!(matches!(sample(&data, name, 9, |_| Ok(()))?, Sample::Checked(bytes, ()) if bytes == b"old token"));
        }
        Ok(())
    }).unwrap();
    assert_eq!(
        steps,
        [
            Barrier::Before(Operation::CreateStage),
            Barrier::After(Operation::CreateStage),
            Barrier::Before(Operation::WriteStage),
            Barrier::After(Operation::WriteStage),
            Barrier::Before(Operation::FlushStage),
            Barrier::After(Operation::FlushStage),
            Barrier::Before(Operation::Rename),
            Barrier::After(Operation::Rename),
        ]
    );
    assert_eq!(stamp(old.as_handle()).unwrap().links, 0);
    assert!(
        matches!(sample(&data, name, 9, |_| Ok(())).unwrap(), Sample::Checked(bytes, ()) if bytes == b"new token")
    );
}

#[test]
fn win_private_publication_generation_lease_handoff() {
    let tree = TestTree::new();
    let dir = tree.root();
    let name = "status";
    let first = replace_locked(&dir, name, b"first").unwrap();
    assert!(
        matches!(sample_generation(&dir, name, 6).unwrap(), Sample::Checked(bytes, true) if bytes == b"first")
    );

    let interrupted = replace_locked_with(&dir, name, b"unpublished", &mut |step| {
        if step == Barrier::Before(Operation::Rename) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    });
    let Err(error) = interrupted else {
        panic!("interrupted generation published")
    };
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert!(
        matches!(sample_generation(&dir, name, u64::MAX).unwrap(), Sample::Checked(bytes, true) if bytes == b"first")
    );

    let second = replace_locked_with(&dir, name, b"second", &mut |step| {
        if step == Barrier::Before(Operation::Rename) {
            assert!(matches!(sample_generation(&dir, name, 6)?, Sample::Checked(bytes, true) if bytes == b"first"));
        }
        Ok(())
    }).unwrap();
    assert_ne!(first.identity(), second.identity());
    assert!(
        matches!(sample_generation(&dir, name, 6).unwrap(), Sample::Checked(bytes, true) if bytes == b"second")
    );
    drop(first);
    assert!(
        matches!(sample_generation(&dir, name, 6).unwrap(), Sample::Checked(bytes, true) if bytes == b"second")
    );

    let third = replace_locked(&dir, name, b"third").unwrap();
    assert_ne!(second.identity(), third.identity());
    drop(second);
    drop(third);
    assert!(
        matches!(sample_generation(&dir, name, 6).unwrap(), Sample::Checked(bytes, false) if bytes == b"third")
    );
    let fourth = replace_locked(&dir, name, b"fourth").unwrap();
    assert!(
        matches!(sample_generation(&dir, name, 6).unwrap(), Sample::Checked(bytes, true) if bytes == b"fourth")
    );
    drop(fourth);

    let lease = Name::text(".nacre-live-status-1").unwrap();
    let evidence = dir.directory().probe(&lease).unwrap().unwrap();
    let displaced = Name::text("displaced").unwrap();
    dir.directory()
        .rename_matching_entry(&lease, &displaced, evidence.identity)
        .unwrap();
    dir.open_named_file(&lease, FileAccess::Create).unwrap();
    assert!(
        matches!(sample_generation(&dir, name, 6), Err(error) if error.kind() == io::ErrorKind::InvalidData)
    );
}

#[test]
fn win_private_publication_delete_on_close_and_redo() {
    let tree = TestTree::new();
    let owner = tree.root();
    let config = config_in(&tree.0, true).unwrap();
    let checked = config_in(&tree.0, false).unwrap();
    assert_eq!(
        checked.directory().identity(),
        config.directory().identity()
    );
    check_config_dir(&config).unwrap();
    replace(&config, "approvals.json", b"{}").unwrap();
    assert_eq!(read_config(&checked, "approvals.json", 2).unwrap(), b"{}");

    let data = owner.private_child("approved", true).unwrap();
    assert_eq!(
        scratch(&data, &[&data]).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let mut file = scratch(&config, &[&data]).unwrap();
    let before = stamp(file.as_handle()).unwrap();
    assert_eq!(before.links, 1);
    file.write_all(b"scratch bytes").unwrap();
    file.rewind().unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"scratch bytes");
    let path = tree.0.join(".nacre");
    let names = || {
        fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with(".agent-scratch-"))
            .collect::<Vec<_>>()
    };
    // A delete-pending name may already be hidden by the filesystem.
    assert!(names().len() <= 1);
    drop(file);
    assert!(names().is_empty());

    match stage(&config, "recoverable-stage", b"before publish") {
        Ok(()) => assert_eq!(
            read(&config, "recoverable-stage", 14).unwrap(),
            b"before publish"
        ),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            assert_eq!(
                open(&config, "recoverable-stage").unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            println!("Namespace flush unavailable: {error}");
        }
        Err(error) => panic!("stage: {error:?}"),
    }

    let name = "durable";
    let workspace = "durable-redo";
    let receipt = publish_durable(
        &config,
        workspace,
        name,
        b"first".as_slice(),
        5,
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(receipt.generation, 1);
    let receipt = publish_durable(
        &config,
        workspace,
        name,
        b"second".as_slice(),
        6,
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(receipt.generation, 2);
    let directory = config.private_directory().unwrap();
    let journal = Journal::open(
        &directory,
        &Name::text(workspace).unwrap(),
        &Name::text(name).unwrap(),
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(journal.generation(), Some(2));
    assert_eq!(read(&config, name, 6).unwrap(), b"second");
}

#[test]
fn win_private_publication_effective_profile() {
    #[cfg(not(nacre_nt1_cli_test))]
    let expected = security::profile_dir().unwrap();
    #[cfg(nacre_nt1_cli_test)]
    let tree = TestTree::new();
    #[cfg(nacre_nt1_cli_test)]
    let expected = tree.0.clone();

    let sid = security::current_owner_sid().unwrap();
    let mut child = Command::new(env::current_exe().unwrap());
    #[cfg(not(nacre_nt1_cli_test))]
    child.env("NACRE_NT1_TEST_ACCOUNT_HOME", r"Z:\ignored-test-profile");
    #[cfg(nacre_nt1_cli_test)]
    child.env("NACRE_NT1_TEST_ACCOUNT_HOME", &expected);
    let result = child
        .args([
            "--ignored",
            "--exact",
            "local::private::tests::profile_child",
            "--nocapture",
        ])
        .env("HOME", r"Z:\ignored-home")
        .env("USERPROFILE", r"Z:\ignored-profile")
        .env("NACRE_TEST_ACCOUNT_EXPECT_PROFILE", &expected)
        .env("NACRE_TEST_ACCOUNT_EXPECT_SID", sid)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
}

#[test]
#[ignore = "spawned by the effective-profile test with intentionally false environment paths"]
fn profile_child() {
    let expected = PathBuf::from(env::var_os("NACRE_TEST_ACCOUNT_EXPECT_PROFILE").unwrap());
    assert_eq!(account_dir().unwrap(), expected);
    assert_eq!(
        security::current_owner_sid().unwrap(),
        env::var("NACRE_TEST_ACCOUNT_EXPECT_SID").unwrap()
    );
    // Observe the production selection without mutating the account.
    let actual = config_dir(false).map(|root| root.directory().identity());
    let by_profile = config_in(&expected, false).map(|root| root.directory().identity());
    match (actual, by_profile) {
        (Ok(actual), Ok(expected)) => assert_eq!(actual, expected),
        (Err(actual), Err(expected)) => assert_eq!(actual.kind(), expected.kind()),
        (actual, expected) => panic!("selection differs: {actual:?} vs {expected:?}"),
    }
}

#[test]
fn win_private_publication_disposable_accounts() {
    let tree = TestTree::new();
    let dir = tree.root();
    let observer =
        env::var("NACRE_TEST_ACCOUNT_OBSERVER_SID").expect("second standard account SID");
    assert_ne!(sid(), observer);
    let name = "exposed";
    replace(&dir, name, b"owner contents").unwrap();
    let file = tree.0.join(name);
    let result = Command::new("icacls.exe")
        .arg(&file)
        .args(["/grant", &format!("*{observer}:(R)")])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    // The calling owner can still read it with the OS. The private boundary
    // refuses a single-link file once its DACL grants another account access.
    assert_eq!(fs::read(file).unwrap(), b"owner contents");
    assert!(
        matches!(sample(&dir, name, 32, |_| Ok(())), Err(error) if error.kind() == io::ErrorKind::PermissionDenied)
    );
}

fn sid() -> String {
    security::current_owner_sid().unwrap()
}
