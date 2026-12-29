use std::{
    fs::{self, DirBuilder},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, symlink},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use super::*;

pub(crate) struct TestTree(pub(crate) PathBuf);

impl TestTree {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let temp = std::env::temp_dir().canonicalize().unwrap();
        loop {
            let path = temp.join(format!(
                "nacre-roots-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for TestTree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

/// Run a check while a new child still holds the parent's close-on-exec files.
#[allow(unsafe_code)]
pub(crate) fn with_child_before_exec<T>(check: impl FnOnce() -> T) -> T {
    use std::{
        os::unix::process::CommandExt,
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
        process::Command,
        thread,
    };

    let (mut ready, child_ready) = io::pipe().unwrap();
    let (child_gate, mut gate) = io::pipe().unwrap();
    let child = thread::spawn(move || {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        // SAFETY: The hook only reads and writes existing descriptors with
        // async-signal-safe syscalls.
        unsafe {
            command.pre_exec(move || {
                rustix::io::retry_on_intr(|| rustix::io::write(&child_ready, &[1]))?;
                rustix::io::retry_on_intr(|| rustix::io::read(&child_gate, &mut [0]))?;
                Ok(())
            });
        }
        command.status().unwrap()
    });

    ready.read_exact(&mut [0]).unwrap();
    let result = catch_unwind(AssertUnwindSafe(check));
    gate.write_all(&[1]).unwrap();
    assert!(child.join().unwrap().success());
    result.unwrap_or_else(|panic| resume_unwind(panic))
}

#[test]
fn rejects_absolute_noncanonical_and_encoded_paths_before_writes() {
    let tree = TestTree::new();
    let root = Root::test_approved(&tree.0);
    for path in [
        "",
        "/etc/passwd",
        "//root/file",
        "C:/file",
        "a/../c.json",
        "../c.json",
        "a//b",
        "a/./b",
        "a/b/",
        "a\\..\\b",
        "a/..\\b",
        "a/%2e%2E/b",
        "a/.%2e/b",
        "a%2f..%2fb",
        "%2froot/file",
        "a/%5C../b",
        "a/%252e%252e/b",
        "nul\0name",
    ] {
        assert_eq!(
            root.open_read(path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{path}"
        );
        assert_eq!(
            root.create_private(path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{path}"
        );
    }
    assert!(fs::read_dir(&tree.0).unwrap().next().is_none());
}

#[test]
fn rejects_symlink_roots_directories_and_leaf_files() {
    let tree = TestTree::new();
    let outside = TestTree::new();
    fs::write(outside.0.join("file"), b"outside").unwrap();
    symlink(&outside.0, tree.0.join("dir-link")).unwrap();
    symlink(outside.0.join("file"), tree.0.join("leaf-link")).unwrap();
    let root = Root::test_approved(&tree.0);

    assert!(Root::approve(tree.0.join("dir-link").to_str().unwrap(), None).is_err());
    assert!(root.open_read("dir-link/file").is_err());
    assert!(root.open_read("leaf-link").is_err());
    assert!(root.create_private("dir-link/new/file").is_err());
    assert!(root.create_private("leaf-link").is_err());
    assert!(!outside.0.join("new").exists());
    assert_eq!(fs::read(outside.0.join("file")).unwrap(), b"outside");
}

#[test]
fn rejects_a_component_replaced_after_the_first_walk_step() {
    let tree = TestTree::new();
    let outside = TestTree::new();
    fs::create_dir_all(tree.0.join("a/b")).unwrap();
    fs::write(outside.0.join("c"), b"outside").unwrap();
    let root = Root::test_approved(&tree.0);

    let first = root.open_dir("a").unwrap();
    fs::rename(tree.0.join("a/b"), tree.0.join("a/original-b")).unwrap();
    symlink(&outside.0, tree.0.join("a/b")).unwrap();

    assert!(first.open_read("b/c").is_err());
    assert!(first.create_private("b/new").is_err());
    assert!(!outside.0.join("new").exists());
}

#[test]
fn retains_the_open_root_if_its_name_is_replaced() {
    let tree = TestTree::new();
    let outside = TestTree::new();
    fs::create_dir(tree.0.join("approved")).unwrap();
    fs::write(tree.0.join("approved/file"), b"approved").unwrap();
    fs::write(outside.0.join("file"), b"outside").unwrap();
    let root = Root::test_approved(&tree.0.join("approved"));

    fs::rename(tree.0.join("approved"), tree.0.join("original")).unwrap();
    symlink(&outside.0, tree.0.join("approved")).unwrap();

    let mut bytes = Vec::new();
    root.open_read("file")
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    assert_eq!(bytes, b"approved");
}

#[test]
fn reserves_launcher_names_for_absent_entries_and_overlapping_roots() {
    let tree = TestTree::new();
    let path = tree.0.join("data");
    fs::create_dir(&path).unwrap();
    let data = Root::approve_data(path.to_str().unwrap()).unwrap();
    let ancestor = Root::approve(tree.0.to_str().unwrap(), Some(&data)).unwrap();

    for name in [
        "api.sock",
        "api.token",
        "api.port",
        "launch-jobs",
        "config",
        "grants",
        "journal",
        "local-objects",
        "mining-host",
        "obligations",
        "keys",
        "private",
        "private-config",
        "registrations-v1",
        "sessions",
        "sidecar",
    ] {
        let alias = name.to_ascii_uppercase();
        assert_eq!(
            data.create_private(&alias).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "{alias}"
        );
        assert_eq!(
            ancestor
                .create_private(&format!("data/{name}/new"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
            "{name}"
        );
        assert!(!path.join(name).exists());
        assert!(!path.join(alias).exists());
    }
}

#[test]
fn scratch_parent_must_be_outside_every_approved_root() {
    let tree = TestTree::new();
    let data = tree.0.join("data");
    let export = tree.0.join("export");
    let sibling = tree.0.join("export-sibling");
    fs::create_dir_all(data.join("nested")).unwrap();
    fs::create_dir_all(export.join("nested")).unwrap();
    fs::create_dir(&sibling).unwrap();
    let data_root = Root::approve_data(data.to_str().unwrap()).unwrap();
    let export_root = Root::approve(export.to_str().unwrap(), Some(&data_root)).unwrap();
    let roots = [&data_root, &export_root];

    Root::check_scratch_parent(&tree.0, &roots).unwrap();
    Root::check_scratch_parent(&sibling, &roots).unwrap();
    for path in [
        data.clone(),
        data.join("nested"),
        export.clone(),
        export.join("nested"),
    ] {
        assert_eq!(
            Root::check_scratch_parent(&path, &roots)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
            "{path:?}"
        );
    }
    let moved = tree.0.join("moved");
    fs::rename(&export, &moved).unwrap();
    fs::create_dir(&export).unwrap();
    Root::check_scratch_parent(&export, &roots).unwrap();
    assert_eq!(
        Root::check_scratch_parent(&moved.join("nested"), &roots)
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[test]
fn writer_lock_releases_on_unwind_while_child_waits_to_exec() {
    let tree = TestTree::new();
    let root = Root::test_approved(&tree.0);
    let lock = WriterLock::acquire(root.create_private("writer").unwrap()).unwrap();
    let open = || {
        fs::OpenOptions::new()
            .write(true)
            .open(tree.0.join("writer"))
            .unwrap()
    };

    with_child_before_exec(|| {
        assert!(matches!(
            WriterLock::acquire(open()),
            Err(TryLockError::WouldBlock)
        ));
        let unwind = std::panic::catch_unwind(move || {
            let _lock = lock;
            std::panic::panic_any("unwind with writer lock held");
        });
        assert_eq!(
            unwind.unwrap_err().downcast_ref::<&str>(),
            Some(&"unwind with writer lock held")
        );
        let _reopened = WriterLock::acquire(open()).unwrap();
        assert!(matches!(
            WriterLock::acquire(open()),
            Err(TryLockError::WouldBlock)
        ));
    });
}

#[test]
fn rejects_directories_as_files() {
    let tree = TestTree::new();
    let root = Root::test_approved(&tree.0);
    fs::create_dir(tree.0.join("dir")).unwrap();
    assert_eq!(
        root.open_read("dir").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn a_new_private_file_does_not_replace_an_existing_file() {
    let tree = TestTree::new();
    let root = Root::test_approved(&tree.0);
    root.create_private("file")
        .unwrap()
        .write_all(b"first")
        .unwrap();
    assert_eq!(
        root.create_private("file").unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(tree.0.join("file")).unwrap(), b"first");
}

#[test]
fn windows_path_limits_measure_protocol_bytes_and_native_units_separately() {
    for (bytes, accepted) in [(4095, true), (4096, true), (4097, false)] {
        let path = format!("{}{}", "😀".repeat(bytes / 4), "a".repeat(bytes % 4));
        assert_eq!(path.len(), bytes);
        assert_eq!(super::windows_protocol_path(&path).is_ok(), accepted);
    }
    for (units, accepted) in [(254, true), (255, true), (256, false)] {
        let name = format!("{}{}", "😀".repeat(units / 2), "a".repeat(units % 2));
        assert_eq!(
            super::windows_child_units(49, name.encode_utf16().count(), 255).is_ok(),
            accepted
        );
    }
    for (units, accepted) in [(32766, true), (32767, true), (32768, false)] {
        // 49 volume-prefix units (including its backslash), plus NUL.
        assert_eq!(
            super::windows_child_units(units - 2, 1, 255).is_ok(),
            accepted
        );
    }
}
