#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use std::{
    ffi::OsStr,
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
    sync::Barrier,
    thread,
};

use nacre_host::publish::{
    Directory, DirectorySync, Entry, EntryIdentity, PublishError, allocation_unit,
    publish_directory, remove_entry, sync_directory,
};

struct Fixture(PathBuf);

impl Fixture {
    #[cfg(unix)]
    fn new() -> (Self, Directory) {
        use std::{
            os::unix::fs::DirBuilderExt,
            sync::atomic::{AtomicU64, Ordering},
        };
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        loop {
            let path = std::env::temp_dir().join(format!(
                "nacre-publish-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match builder.create(&path) {
                Ok(()) => return (Self(path.clone()), fs::File::open(path).unwrap()),
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => panic!("create fixture at {}: {error}", path.display()),
            }
        }
    }

    #[cfg(windows)]
    fn new() -> (Self, Directory) {
        let path = PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("NACRE_TEST_FILE_ROOT must name a local NTFS fixture root"),
        );
        let root = Directory::open(&path).unwrap();
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let label = format!("publish-{:016x}", u64::from_le_bytes(random));
        let dir = root.create_private_child(&windows_name(&label)).unwrap();
        (Self(path.join(label)), dir)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("cleanup {}: {error}", self.0.display());
        }
    }
}

#[cfg(windows)]
fn windows_name(name: &str) -> nacre_host::windows::files::Name {
    nacre_host::windows::files::Name::text(name).unwrap()
}

fn directory(parent: &Directory, path: &Path, name: &str) -> Directory {
    #[cfg(unix)]
    {
        let _ = parent;
        fs::create_dir(path.join(name)).unwrap();
        fs::File::open(path.join(name)).unwrap()
    }
    #[cfg(windows)]
    {
        let _ = path;
        parent.create_private_child(&windows_name(name)).unwrap()
    }
}

fn identity(parent: &Directory, path: &Path, name: &str) -> EntryIdentity {
    #[cfg(unix)]
    {
        let _ = parent;
        EntryIdentity::from_metadata(&fs::symlink_metadata(path.join(name)).unwrap())
    }
    #[cfg(windows)]
    {
        let _ = path;
        parent.probe(&windows_name(name)).unwrap().unwrap().identity
    }
}

fn entry<'a>(parent: &'a Directory, path: &Path, name: &str) -> Entry<'a> {
    Entry::open(parent, OsStr::new(name), identity(parent, path, name)).unwrap()
}

#[test]
fn destination_created_after_stage_open_is_preserved() {
    let (fixture, parent) = Fixture::new();
    let source = directory(&parent, &fixture.0, "source");
    let source_path = fixture.0.join("source");
    for (index, kind) in ["empty", "populated", "file"].into_iter().enumerate() {
        let stage_name = format!("pending-{index}");
        drop(directory(&source, &source_path, &stage_name));
        let staged = source_path.join(&stage_name);
        fs::write(staged.join("payload"), b"staged").unwrap();
        let stage = entry(&source, &source_path, &stage_name);
        let target = fixture.0.join(kind);
        assert!(!target.exists());
        match kind {
            "empty" => fs::create_dir(&target).unwrap(),
            "populated" => {
                fs::create_dir(&target).unwrap();
                fs::write(target.join("marker"), b"existing directory").unwrap();
            }
            "file" => fs::write(&target, b"existing file").unwrap(),
            _ => unreachable!(),
        }
        let previous = identity(&parent, &fixture.0, kind);
        assert!(matches!(
            publish_directory(&stage, &parent, OsStr::new(kind)),
            Err(PublishError::AlreadyExists)
        ));
        assert_eq!(identity(&parent, &fixture.0, kind), previous);
        assert_eq!(fs::read(staged.join("payload")).unwrap(), b"staged");
        match kind {
            "empty" => assert_eq!(fs::read_dir(target).unwrap().count(), 0),
            "populated" => assert_eq!(
                fs::read(target.join("marker")).unwrap(),
                b"existing directory"
            ),
            "file" => assert_eq!(fs::read(target).unwrap(), b"existing file"),
            _ => unreachable!(),
        }
    }
}

#[test]
fn racing_publishers_move_exactly_one_directory_then_sync() {
    let (fixture, parent) = Fixture::new();
    let source = directory(&parent, &fixture.0, "source");
    let source_path = fixture.0.join("source");
    let stages = ["one", "two"].map(|name| {
        drop(directory(&source, &source_path, name));
        fs::write(source_path.join(name).join("payload"), name).unwrap();
        let id = identity(&source, &source_path, name);
        let stage = Entry::open(&source, OsStr::new(name), id).unwrap();
        (name, id, stage)
    });
    let ready = Barrier::new(2);
    let results = thread::scope(|scope| {
        let workers = stages.map(|(name, id, stage)| {
            let (parent, ready) = (&parent, &ready);
            scope.spawn(move || {
                ready.wait();
                (
                    name,
                    id,
                    publish_directory(&stage, parent, OsStr::new("final")),
                )
            })
        });
        workers.map(|worker| worker.join().unwrap())
    });
    let mut winners = 0;
    for (name, id, result) in results {
        let old = source_path.join(name);
        match result {
            Ok(()) => {
                winners += 1;
                assert!(!old.exists());
                assert_eq!(identity(&parent, &fixture.0, "final"), id);
                assert_eq!(
                    fs::read_to_string(fixture.0.join("final").join("payload")).unwrap(),
                    name
                );
            }
            Err(PublishError::AlreadyExists) => {
                assert_eq!(identity(&source, &source_path, name), id);
                assert_eq!(fs::read_to_string(old.join("payload")).unwrap(), name);
            }
            Err(error) => panic!("publisher {name} failed: {error:?}"),
        }
    }
    assert_eq!(winners, 1);
    #[cfg(unix)]
    let expected = DirectorySync::Synced;
    #[cfg(windows)]
    let expected = DirectorySync::Flushed;
    assert_eq!(sync_directory(&parent).unwrap(), expected);
    assert_eq!(sync_directory(&source).unwrap(), expected);
}

#[test]
fn same_parent_publication_refuses_its_own_name_then_moves_to_a_vacant_name() {
    let (fixture, parent) = Fixture::new();
    drop(directory(&parent, &fixture.0, "pending"));
    let id = identity(&parent, &fixture.0, "pending");
    let stage = Entry::open(&parent, OsStr::new("pending"), id).unwrap();
    assert!(matches!(
        publish_directory(&stage, &parent, OsStr::new("pending")),
        Err(PublishError::AlreadyExists)
    ));
    publish_directory(&stage, &parent, OsStr::new("final")).unwrap();
    drop(stage);
    assert_eq!(identity(&parent, &fixture.0, "final"), id);
    assert!(!fixture.0.join("pending").exists());
}

#[test]
fn removes_a_file_and_an_empty_directory_but_refuses_a_populated_directory() {
    let (fixture, parent) = Fixture::new();
    let file = fixture.0.join("file");
    let empty = fixture.0.join("empty");
    fs::write(&file, b"staged").unwrap();
    drop(directory(&parent, &fixture.0, "empty"));
    drop(directory(&parent, &fixture.0, "populated"));
    let marker = fixture.0.join("populated").join("marker");
    fs::write(&marker, b"preserve").unwrap();
    remove_entry(entry(&parent, &fixture.0, "file")).unwrap();
    remove_entry(entry(&parent, &fixture.0, "empty")).unwrap();
    assert_eq!(
        file.symlink_metadata().unwrap_err().kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        empty.symlink_metadata().unwrap_err().kind(),
        ErrorKind::NotFound
    );
    remove_entry(entry(&parent, &fixture.0, "populated")).unwrap_err();
    assert_eq!(fs::read(marker).unwrap(), b"preserve");
}

#[test]
fn removal_handle_refuses_reopening_a_swapped_entry() {
    let (fixture, parent) = Fixture::new();
    for is_directory in [false, true] {
        let (name, moved) = if is_directory {
            ("dir", "moved-dir")
        } else {
            ("file", "moved-file")
        };
        let path = fixture.0.join(name);
        let moved = fixture.0.join(moved);
        if is_directory {
            drop(directory(&parent, &fixture.0, name));
        } else {
            fs::write(&path, b"original").unwrap();
        }
        let expected = identity(&parent, &fixture.0, name);
        fs::rename(&path, &moved).unwrap();
        if is_directory {
            drop(directory(&parent, &fixture.0, name));
        } else {
            fs::write(&path, b"replacement").unwrap();
        }
        let error = Entry::open(&parent, OsStr::new(name), expected)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(path.exists());
        assert!(moved.exists());
    }
}

#[test]
fn opened_stage_checks_the_source_name_at_operation_time() {
    let (fixture, parent) = Fixture::new();
    let path = fixture.0.join("pending");
    let moved = fixture.0.join("moved");
    drop(directory(&parent, &fixture.0, "pending"));
    let stage = entry(&parent, &fixture.0, "pending");

    #[cfg(unix)]
    {
        fs::rename(&path, &moved).unwrap();
        drop(directory(&parent, &fixture.0, "pending"));
        assert!(matches!(
            publish_directory(&stage, &parent, OsStr::new("final")),
            Err(PublishError::Io(error)) if error.kind() == ErrorKind::InvalidData
        ));
        assert_eq!(
            remove_entry(stage).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert!(path.is_dir());
        assert!(moved.is_dir());
    }

    #[cfg(windows)]
    {
        fs::rename(&path, &moved).unwrap_err();
        assert!(path.is_dir());
        assert!(!moved.exists());
        remove_entry(stage).unwrap();
        assert!(!path.exists());
    }
}

#[test]
fn removes_only_the_staged_name_with_one_two_or_three_links() {
    let (fixture, parent) = Fixture::new();
    let staging = directory(&parent, &fixture.0, "staging");
    let stage_path = fixture.0.join("staging");
    for links in 1..=3 {
        let name = format!("payload-{links}");
        let staged = stage_path.join(&name);
        let survivors: Vec<_> = (1..links)
            .map(|index| format!("{name}-link-{index}"))
            .collect();
        let bytes = name.as_bytes();
        if let Some(original) = survivors.first() {
            let original = fixture.0.join(original);
            fs::write(&original, bytes).unwrap();
            fs::hard_link(&original, &staged).unwrap();
            for other in &survivors[1..] {
                fs::hard_link(&original, fixture.0.join(other)).unwrap();
            }
        } else {
            fs::write(&staged, bytes).unwrap();
        }

        let expected = identity(&staging, &stage_path, &name);
        assert_eq!(link_count(&staging, &stage_path, &name), links);
        #[cfg(unix)]
        let observed = fs::File::open(&staged).unwrap();

        remove_entry(Entry::open(&staging, OsStr::new(&name), expected).unwrap()).unwrap();

        assert_eq!(
            staged.symlink_metadata().unwrap_err().kind(),
            ErrorKind::NotFound
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(observed.metadata().unwrap().nlink(), links - 1);
        }
        for survivor in survivors {
            assert_eq!(fs::read(fixture.0.join(&survivor)).unwrap(), bytes);
            assert_eq!(identity(&parent, &fixture.0, &survivor), expected);
            assert_eq!(link_count(&parent, &fixture.0, &survivor), links - 1);
        }
    }
}

fn link_count(parent: &Directory, path: &Path, name: &str) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = parent;
        fs::symlink_metadata(path.join(name)).unwrap().nlink()
    }
    #[cfg(windows)]
    {
        let _ = path;
        u64::from(parent.probe(&windows_name(name)).unwrap().unwrap().links)
    }
}

#[test]
fn removal_refuses_a_swapped_hard_link() {
    let (fixture, parent) = Fixture::new();
    let original = fixture.0.join("original");
    let replacement = fixture.0.join("replacement");
    let staged = fixture.0.join("staged");
    let moved = fixture.0.join("moved");
    fs::write(&original, b"original bytes").unwrap();
    fs::write(&replacement, b"replacement bytes").unwrap();
    fs::hard_link(&original, &staged).unwrap();
    let expected = identity(&parent, &fixture.0, "staged");
    #[cfg(unix)]
    let opened = Entry::open(&parent, OsStr::new("staged"), expected).unwrap();

    fs::rename(&staged, &moved).unwrap();
    fs::hard_link(&replacement, &staged).unwrap();

    let error = Entry::open(&parent, OsStr::new("staged"), expected)
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::InvalidData);
    #[cfg(unix)]
    assert_eq!(
        remove_entry(opened).unwrap_err().kind(),
        ErrorKind::InvalidData
    );
    for (name, bytes) in [
        ("staged", b"replacement bytes".as_slice()),
        ("replacement", b"replacement bytes"),
        ("moved", b"original bytes"),
        ("original", b"original bytes"),
    ] {
        assert_eq!(fs::read(fixture.0.join(name)).unwrap(), bytes);
        assert_eq!(link_count(&parent, &fixture.0, name), 2);
    }
}

#[test]
fn allocation_unit_for_the_fixture_directory() {
    let (_fixture, parent) = Fixture::new();
    let unit = allocation_unit(&parent).unwrap().get();
    assert!(unit >= 512 && unit.is_power_of_two(), "{unit} bytes");
}

#[test]
fn rejects_parent_traversal() -> io::Result<()> {
    let (fixture, parent) = Fixture::new();
    drop(directory(&parent, &fixture.0, "pending"));
    let stage = entry(&parent, &fixture.0, "pending");
    assert!(matches!(
        publish_directory(&stage, &parent, OsStr::new("../final")),
        Err(PublishError::Io(error)) if error.kind() == ErrorKind::InvalidInput
    ));
    remove_entry(stage)
}
