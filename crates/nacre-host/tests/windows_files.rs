#![cfg(windows)]

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::{self, File, FileTimes, OpenOptions},
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    process::Command,
    ptr::{null, null_mut},
    thread,
    time::{Duration, Instant},
};

use nacre_host::windows::{
    commit::{Barrier, Operation, Stage, link_sealed},
    files::{Directory, Name, ReaderShare, relative_names},
    offset::checked_end,
    security::{UnexpectedOwner, own_new_objects, profile_dir},
};
use windows_sys::Win32::{
    Foundation::{ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, LUID, LocalFree},
    Security::{
        AdjustTokenPrivileges,
        Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
        EqualSid, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
        OWNER_SECURITY_INFORMATION, PSID, SE_BACKUP_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
        SID_AND_ATTRIBUTES, TOKEN_ADJUST_PRIVILEGES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS,
        TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenGroups, TokenOwner,
        TokenPrivileges, TokenUser,
    },
    Storage::FileSystem::{
        FILE_APPEND_DATA, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, GetShortPathNameW, READ_CONTROL,
        WRITE_OWNER,
    },
    System::{
        IO::DeviceIoControl,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

fn name(value: &str) -> Name {
    Name::text(value).unwrap()
}

fn fixture_root() -> PathBuf {
    std::env::var_os("NACRE_TEST_FILE_ROOT")
        .map(PathBuf::from)
        .expect("NACRE_TEST_FILE_ROOT must name a checked local NTFS fixture root")
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> (Self, Directory) {
        Self::in_parent(fixture_root())
    }

    fn in_parent(parent: PathBuf) -> (Self, Directory) {
        let base = Directory::open(&parent).unwrap();
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).unwrap();
        let label = format!("files-{:016x}", u64::from_le_bytes(random));
        let directory = base.create_private_child(&name(&label)).unwrap();
        (Self(parent.join(label)), directory)
    }
}

fn in_fresh_process(test: &str) -> bool {
    const CHILD: &str = "NACRE_TEST_PRIVATE_FILES_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(test) {
        return true;
    }
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, test)
        .status()
        .unwrap();
    assert!(status.success(), "{test} child exited with {status}");
    false
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("cleanup {}: {error}", self.0.display());
        }
    }
}

fn run(program: &str, args: &[&OsStr]) -> Vec<u8> {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn wait_for_acl_reply(exchange: &Path, marker: &str) -> String {
    let path = exchange.join(marker);
    let failure = exchange.join("observer-error");
    let start = Instant::now();
    loop {
        match fs::read_to_string(&failure) {
            Ok(error) => panic!("second SID observer while waiting for {marker}: {error}"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => panic!("{}: {error}", failure.display()),
        }
        match fs::read_to_string(&path) {
            Ok(reply) => return reply,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => panic!("{}: {error}", path.display()),
        }
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "no second SID response at {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(40));
    }
}

fn acl_checkpoint(exchange: &Path, request: &str, phase: &str) {
    let staged = exchange.join("request.tmp");
    fs::write(&staged, phase).unwrap();
    fs::rename(&staged, exchange.join(request)).unwrap();
    assert_eq!(
        wait_for_acl_reply(exchange, &format!("{phase}-ok")),
        "passed"
    );
}

#[test]
fn win_private_directory_under_default_temp() {
    let (fixture, directory) = Fixture::in_parent(std::env::temp_dir());
    directory.revalidate().unwrap();
    let reopened = Directory::open_private(&fixture.0).unwrap();
    assert_eq!(reopened.identity(), directory.identity());
}

#[test]
fn win_non_root_delete_grant_is_refused() {
    let (fixture, directory) = Fixture::in_parent(std::env::temp_dir());
    drop(directory);
    run(
        "icacls.exe",
        &[
            fixture.0.as_os_str(),
            OsStr::new("/grant"),
            OsStr::new("*S-1-1-0:(DE)"),
        ],
    );
    let error = Directory::open(&fixture.0).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "untrusted directory mutation rights");
}

#[test]
fn win_private_creation_two_sids_before_first_byte_and_dacl_downgrade() {
    // The observer runs as a second standard SID in a separate logon session.
    own_new_objects().unwrap();
    let shared = fixture_root();
    let exchange =
        PathBuf::from(std::env::var_os("NACRE_TEST_ACL_EXCHANGE").expect("second SID exchange"));
    assert_ne!(shared, exchange);
    for marker in [
        "observer-error",
        "request",
        "empty-ok",
        "written",
        "written-ok",
    ] {
        assert!(
            !exchange.join(marker).exists(),
            "stale observer marker {marker}"
        );
    }
    let secondary_sid = wait_for_acl_reply(&exchange, "ready");
    let owner = run(
        "whoami.exe",
        &[
            OsStr::new("/user"),
            OsStr::new("/fo"),
            OsStr::new("csv"),
            OsStr::new("/nh"),
        ],
    );
    let owner = String::from_utf8_lossy(&owner);
    let primary_sid = owner
        .split('"')
        .find(|field| field.starts_with("S-1-"))
        .unwrap();
    assert_ne!(
        primary_sid,
        secondary_sid.trim(),
        "observer must use a different user SID"
    );
    assert!(secondary_sid.trim().starts_with("S-1-5-21-"));
    println!("effective profile {}", profile_dir().unwrap().display());

    let parent = Directory::open(&shared).unwrap();
    let direct = name("private-first-byte.bin");
    let file = parent.create_file(&direct).unwrap();
    assert_eq!(file.stamp().unwrap().length, 0);
    // Close the write handle so a sharing violation cannot hide a permissive ACL.
    drop(file);
    let private = parent.create_private_child(&name("private-dir")).unwrap();
    let inside = name("owned.bin");
    let file = private.create_file(&inside).unwrap();
    assert_eq!(file.stamp().unwrap().length, 0);
    drop(file);
    let grant = "*S-1-1-0:(R)";
    run(
        "icacls.exe",
        &[
            shared.join("private-dir").join("owned.bin").as_os_str(),
            OsStr::new("/grant"),
            OsStr::new(grant),
        ],
    );
    let error = private
        .open_read(&inside, ReaderShare::Pinned)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    run(
        "icacls.exe",
        &[
            shared.join("private-dir").join("owned.bin").as_os_str(),
            OsStr::new("/remove:g"),
            OsStr::new("*S-1-1-0"),
        ],
    );
    assert!(private.open_read(&inside, ReaderShare::Pinned).is_ok());

    let direct_id = parent.probe(&direct).unwrap().unwrap().identity;
    let inside_id = private.probe(&inside).unwrap().unwrap().identity;
    acl_checkpoint(&exchange, "request", "empty");
    assert_eq!(parent.probe(&direct).unwrap().unwrap().length, 0);
    assert_eq!(private.probe(&inside).unwrap().unwrap().length, 0);
    // The observer repeats every operation after the first bytes are present.
    fs::write(shared.join("private-first-byte.bin"), b"direct synthetic").unwrap();
    let data = private.open_mutable(&inside).unwrap();
    data.io().write_all_at(0, b"nested synthetic").unwrap();
    drop(data);
    acl_checkpoint(&exchange, "written", "written");
    assert_eq!(parent.probe(&direct).unwrap().unwrap().identity, direct_id);
    assert_eq!(private.probe(&inside).unwrap().unwrap().identity, inside_id);
    assert_eq!(
        fs::read(shared.join("private-first-byte.bin")).unwrap(),
        b"direct synthetic"
    );
    assert_eq!(
        fs::read(shared.join("private-dir").join("owned.bin")).unwrap(),
        b"nested synthetic"
    );
    let foreign = shared.join("foreign-owner");
    assert!(foreign.is_dir());
    let wrong = Directory::open(&foreign).err().unwrap();
    assert_eq!(wrong.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(wrong.to_string(), "untrusted directory owner");
    let expected = parent
        .with_native_path(|path| Ok(path.join("foreign-owner")))
        .unwrap();
    for error in [
        Directory::open_private(&foreign).err().unwrap(),
        parent
            .open_private_child(&name("foreign-owner"))
            .err()
            .unwrap(),
    ] {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let mismatch = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<UnexpectedOwner>())
            .expect("typed private directory owner mismatch");
        assert_eq!(
            mismatch.actual_sid.as_deref().unwrap(),
            secondary_sid.trim()
        );
        assert_eq!(mismatch.path.as_ref().unwrap(), &expected);
    }
    println!(
        "wrong owner refused: {wrong}; second SID denied read/write/rename/delete before and after the first byte"
    );

    fs::remove_file(shared.join(direct.to_os_string())).unwrap();
    drop(private);
    fs::remove_dir_all(shared.join("private-dir")).unwrap();
    fs::remove_dir(&foreign).unwrap();
    for marker in ["ready", "request", "empty-ok", "written", "written-ok"] {
        fs::remove_file(exchange.join(marker)).unwrap();
    }
}

#[test]
fn win_names_reparse_and_short_aliases() {
    let (fixture, directory) = Fixture::new();
    for invalid in [
        "",
        ".",
        "..",
        "aux.dat",
        "NUL .x",
        "COM¹.bin",
        "LPT2",
        "conin$",
        "name:stream",
        "trailing ",
        "trailing.",
        "embedded\0zero",
        "a\\b",
        "a/b",
        "a?b",
    ] {
        let observed = Name::text(invalid).is_err();
        println!("{invalid:?}: expected refusal, observed refusal={observed}");
        assert!(observed);
    }
    for path in [
        "/disk",
        "a//b",
        "a/../b",
        "b%2fother",
        "x%00",
        "x%252e",
        "x%5Cb",
        "C:leaf",
    ] {
        assert!(relative_names(path).is_err(), "{path}");
    }
    for path in [
        r"C:relative",
        r"\\.\C:\device",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        r"\\machine\share",
        r"\escape",
    ] {
        assert_eq!(
            Directory::open(Path::new(path)).err().unwrap().kind(),
            io::ErrorKind::InvalidInput,
            "{path}"
        );
    }

    let long = name("a-real-long-filename-for-short-alias.bin");
    let data = directory.create_file(&long).unwrap();
    let id = data.identity();
    drop(data);
    let actual = fixture.0.join(long.to_os_string());
    let short = short_name(&actual);
    assert_ne!(
        actual.file_name(),
        short.file_name(),
        "enable 8.3 creation on the disposable NTFS volume before testing"
    );
    let short = Name::native(short.file_name().unwrap()).unwrap();
    for alias in [short, name("A-REAL-LONG-FILENAME-FOR-SHORT-ALIAS.BIN")] {
        assert_eq!(
            directory.probe(&alias).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    let mut matched = false;
    directory
        .entries(|entry| {
            if entry.name == long.to_os_string() {
                assert_eq!(entry.identity, id);
                assert!(!entry.reparse);
                matched = true;
            }
            Ok(())
        })
        .unwrap();
    assert!(matched);
    let path = fixture.0.join("target");
    let child = directory.create_private_child(&name("target")).unwrap();
    child.create_private_child(&name("leaf")).unwrap();
    drop(child);
    let ancestor = Directory::open_private(&path).unwrap();
    let descendant = ancestor.open_private_child(&name("leaf")).unwrap();
    drop(ancestor);
    let relocated = fixture.0.join("relocated");
    assert!(fs::rename(&path, &relocated).is_err());
    descendant.revalidate().unwrap();
    drop(descendant);
    fs::rename(&path, &relocated).unwrap();
    fs::rename(&relocated, &path).unwrap();
    let junction = fixture.0.join("junction");
    let created = Command::new("pwsh")
        .args(["-NoProfile", "-Command", "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:FILES_TEST_JUNCTION -Target $env:FILES_TEST_JUNCTION_TARGET"])
        .env("FILES_TEST_JUNCTION", &junction)
        .env("FILES_TEST_JUNCTION_TARGET", &path)
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert!(Directory::open(&junction.join("leaf")).is_err());
    assert!(directory.open_child(&name("junction")).is_err());
    fs::remove_dir(&junction).unwrap();
}

#[allow(unsafe_code)]
fn short_name(path: &Path) -> PathBuf {
    let words: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: NUL terminated input and a valid size probe.
    let size = unsafe { GetShortPathNameW(words.as_ptr(), null_mut(), 0) };
    assert!(size != 0, "{}", io::Error::last_os_error());
    let mut buffer = vec![0_u16; size as usize];
    // SAFETY: The buffer has the reported size in UTF-16 units.
    let used = unsafe { GetShortPathNameW(words.as_ptr(), buffer.as_mut_ptr(), size) };
    assert!(used != 0 && used < size);
    PathBuf::from(OsString::from_wide(&buffer[..used as usize]))
}

#[test]
fn win_component_and_legacy_path_boundaries() {
    let (fixture, directory) = Fixture::new();
    let limit = directory.max_component_units();
    for (length, expected) in [(limit - 1, true), (limit, true), (limit + 1, false)] {
        let long = format!("{}💧", "c".repeat(length - 2));
        let long = name(&long);
        let observed = directory.create_file(&long).is_ok();
        println!(
            "{length} UTF-16 component units: expected create={expected}, observed create={observed}"
        );
        assert_eq!(observed, expected);
    }
    let parent_name = format!("{} space e\u{301} 💧", "nest".repeat(12));
    let parent = directory.create_private_child(&name(&parent_name)).unwrap();
    let parent_path = fixture.0.join(parent_name);
    let root_length = parent_path.as_os_str().encode_wide().count();
    for terminated in [259, 260, 261] {
        let component_size = terminated - root_length - 2;
        let finish = name(&"a".repeat(component_size));
        let child = parent.create_private_child(&finish).unwrap();
        let path = parent_path.join(finish.to_os_string());
        assert_eq!(path.as_os_str().encode_wide().count() + 1, terminated);
        assert_eq!(
            Directory::open_private(&path).unwrap().identity(),
            child.identity()
        );
        let mut verbatim = OsString::from(r"\\?\");
        verbatim.push(path.as_os_str());
        assert_eq!(
            Directory::open_private(Path::new(&verbatim))
                .unwrap()
                .identity(),
            child.identity()
        );
        child.with_native_path(|native| {
            let extended = native.as_os_str().encode_wide().count() + 1;
            assert!(native.as_os_str().to_string_lossy().starts_with(r"\\?\Volume{"));
            assert!(fs::metadata(native)?.is_dir());
            println!("{terminated} DOS UTF-16 units with NUL: expected open, observed open via {extended} volume-GUID units");
            Ok(())
        }).unwrap();
        // CreateProcessW refuses a volume-GUID application name. The drive
        // spelling names the same directory up to the MAX_PATH limit.
        let drive = child.with_drive_path(|drive| {
            assert!(!drive.as_os_str().to_string_lossy().starts_with(r"\\"));
            assert_eq!(drive.as_os_str().encode_wide().count() + 1, terminated);
            Ok(Directory::open_private(drive)?.identity())
        });
        println!(
            "{terminated} drive-letter UTF-16 units with NUL: expected open={}, observed {drive:?}",
            terminated <= 260
        );
        if terminated <= 260 {
            assert_eq!(drive.unwrap(), child.identity());
        } else {
            assert_eq!(drive.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }
}

#[test]
fn win_seal_links_and_same_stamp_replacement() {
    if !in_fresh_process("win_seal_links_and_same_stamp_replacement") {
        return;
    }
    disable_backup_and_restore();
    let (fixture, dir) = Fixture::new();
    let original = name("record");
    let mut stage = Stage::create(&dir).unwrap();
    stage.write_at(0, b"old!").unwrap();
    stage.seal().unwrap();
    assert_eq!(
        stage.write_at(0, b"x").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    stage.publish_new(&dir, &original, &mut |_| Ok(())).unwrap();
    let path = fixture.0.join(original.to_os_string());
    assert_sealed(&path);
    let old = dir.open_read(&original, ReaderShare::Replaceable).unwrap();
    let old_stamp = old.stamp().unwrap();
    assert_eq!(old_stamp.links, 1);
    let old_mtime = fs::metadata(&path).unwrap().modified().unwrap();
    let renamed = name("old-renamed");
    // Open the new object with a distinctly different full ID and the same
    // length and LastWriteTime as the original.
    let other = name("other");
    let new = dir.create_file(&other).unwrap();
    new.io().write_all_at(0, b"new!").unwrap();
    drop(new);
    let new_path = fixture.0.join(other.to_os_string());
    let metadata = OpenOptions::new().write(true).open(&new_path).unwrap();
    metadata
        .set_times(FileTimes::new().set_modified(old_mtime))
        .unwrap();
    drop(metadata);
    fs::rename(&path, fixture.0.join(renamed.to_os_string())).unwrap();
    fs::rename(new_path, &path).unwrap();
    let swapped = dir
        .open_read(&original, ReaderShare::Pinned)
        .unwrap()
        .stamp()
        .unwrap();
    assert_eq!(
        (swapped.length, swapped.last_write),
        (old_stamp.length, old_stamp.last_write)
    );
    assert_ne!(swapped.identity, old_stamp.identity);
    assert!(dir.verify_name(&original, old_stamp.identity).is_err());

    drop(old);
    let alias_parent = dir.create_private_child(&name("alias-dir")).unwrap();
    let alias = name("old-alias");
    let source_path = fixture.0.join(renamed.to_os_string());
    let alias_path = fixture.0.join("alias-dir").join(alias.to_os_string());
    link_sealed(
        &dir,
        &renamed,
        &alias_parent,
        &alias,
        |reader| {
            let mut bytes = [0; 4];
            reader.read_exact_at(0, &mut bytes)?;
            assert_eq!(&bytes, b"old!");
            Ok(())
        },
        &mut |at| {
            assert_sealed(&source_path);
            if at == Barrier::After(Operation::Link) {
                assert_sealed(&alias_path);
            }
            Ok(())
        },
    )
    .unwrap();
    let linked = alias_parent.probe(&alias).unwrap().unwrap();
    assert_eq!(linked.links, 2);
    assert_eq!(linked.identity, old_stamp.identity);
    assert!(dir.open_read(&renamed, ReaderShare::Pinned).is_err());
    assert!(alias_parent.open_read(&alias, ReaderShare::Pinned).is_err());
    fs::remove_file(alias_path).unwrap();
    assert_eq!(dir.probe(&renamed).unwrap().unwrap().links, 1);
    assert!(dir.open_read(&renamed, ReaderShare::Pinned).is_ok());
}

fn assert_sealed(path: &Path) {
    for access in [FILE_WRITE_DATA, FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES] {
        let error = OpenOptions::new()
            .access_mode(access)
            .open(path)
            .unwrap_err();
        println!("sealed ACL access {access:#x}: expected permission denied, observed {error}");
        assert_eq!(error.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
    }
}

#[allow(unsafe_code)]
fn sparse(file: &File) {
    // WinIoCtl.h FSCTL_SET_SPARSE. A null input sets the sparse attribute.
    const FSCTL_SET_SPARSE: u32 = 0x0009_00c4;
    let mut returned = 0;
    // SAFETY: This synchronous file and the writable byte count outlive the call.
    let result = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            null(),
            0,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    assert_ne!(result, 0, "{}", io::Error::last_os_error());
}

#[test]
fn win_positioned_io_at_eof_and_32_bit_boundary() {
    let (fixture, dir) = Fixture::new();
    let target = name("sparse");
    let created = dir.create_file(&target).unwrap();
    drop(created);
    let raw = OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(fixture.0.join("sparse"))
        .unwrap();
    sparse(&raw);
    drop(raw);
    let writer = dir.open_mutable(&target).unwrap();
    let contender = dir.open_mutable(&target).err().unwrap();
    assert_eq!(contender.raw_os_error(), Some(32));
    let boundary = 1_u64 << 32;
    let end = boundary + 2;
    thread::scope(|scope| {
        for (index, offset) in [boundary - 1, boundary, boundary + 1]
            .into_iter()
            .enumerate()
        {
            let writer = &writer;
            scope.spawn(move || {
                let pattern = [b'a' + index as u8];
                for _ in 0..16 {
                    writer.io().write_all_at(offset, &pattern).unwrap();
                    let mut got = [0; 1];
                    writer.io().read_exact_at(offset, &mut got).unwrap();
                    assert_eq!(got, pattern);
                }
                println!("{offset} byte offset: expected and observed {pattern:?}");
            });
        }
    });
    let signed = i64::MAX as u64;
    assert!(checked_end(signed - 1, 1).is_ok());
    let bad = writer.io().write_all_at(signed, b"x").unwrap_err();
    assert_eq!(
        (bad.transferred, bad.error.kind()),
        (0, io::ErrorKind::InvalidInput)
    );
    assert_eq!(writer.stamp().unwrap().length, end);
    assert!(writer.stamp().unwrap().allocated < boundary);
    drop(writer);
    dir.open_mutable(&target)
        .unwrap()
        .io()
        .write_all_at(boundary, b"b")
        .unwrap();
    thread::scope(|scope| {
        for (delta, ok) in [(-1_i64, true), (0, false), (1, false)] {
            let reader = dir.open_read(&target, ReaderShare::Pinned).unwrap();
            scope.spawn(move || {
                let offset = end.checked_add_signed(delta).unwrap();
                let mut got = [0; 1];
                let observed = reader.io().read_exact_at(offset, &mut got);
                println!(
                    "EOF offset {offset} of {end} bytes: expected read={ok}, observed {observed:?}"
                );
                if ok {
                    assert!(observed.is_ok());
                    assert_eq!(got, [b'c']);
                } else {
                    let err = observed.unwrap_err();
                    assert_eq!(
                        (err.transferred, err.error.kind()),
                        (0, io::ErrorKind::UnexpectedEof)
                    );
                }
                reader.io().read_exact_at(offset, &mut []).unwrap();
            });
        }
    });
    let scratch = dir.create_scratch().unwrap();
    let id = scratch.identity();
    scratch.io().write_all_at(0, b"x").unwrap();
    drop(scratch);
    dir.entries(|entry| {
        assert_ne!(entry.identity, id);
        Ok(())
    })
    .unwrap();
}

#[test]
fn win_inherited_acl_null_dacl_and_parent_delete_child() {
    use windows_sys::Win32::{
        Security::{
            Authorization::{SE_FILE_OBJECT, SetSecurityInfo},
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{READ_CONTROL, WRITE_DAC},
    };

    let (fixture, dir) = Fixture::new();
    let ordinary = fixture.0.join("library-created");
    fs::write(&ordinary, b"synthetic").unwrap();
    let inherited = dir
        .open_read(&name("library-created"), ReaderShare::Pinned)
        .unwrap();
    assert_eq!(inherited.stamp().unwrap().length, 9);
    let incompatible = OpenOptions::new().write(true).open(&ordinary).unwrap_err();
    assert_eq!(incompatible.raw_os_error(), Some(32));
    drop(inherited);
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .open(&ordinary)
        .unwrap();
    // SAFETY: Applies a null DACL to this disposable, synthetic test file.
    #[allow(unsafe_code)]
    let status = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    assert_eq!(status, 0);
    drop(file);
    let denied = dir
        .open_read(&name("library-created"), ReaderShare::Pinned)
        .err()
        .unwrap();
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    println!("null DACL: expected and observed {denied}");

    run(
        "icacls.exe",
        &[
            fixture.0.as_os_str(),
            OsStr::new("/grant"),
            OsStr::new("*S-1-1-0:(DC)"),
        ],
    );
    let denied = Directory::open(&fixture.0).err().unwrap();
    assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(denied.to_string(), "untrusted directory mutation rights");
    println!("parent DELETE_CHILD: expected and observed {denied}");
    run(
        "icacls.exe",
        &[
            fixture.0.as_os_str(),
            OsStr::new("/remove:g"),
            OsStr::new("*S-1-1-0"),
        ],
    );
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: This allocation was transferred by the Win32 API.
        unsafe { LocalFree(self.0) };
    }
}

#[allow(unsafe_code)]
fn process_token(rights: u32) -> OwnedHandle {
    let mut raw = null_mut();
    // SAFETY: The pseudo handle identifies this process and raw is writable.
    unsafe {
        assert_ne!(OpenProcessToken(GetCurrentProcess(), rights, &mut raw), 0);
        OwnedHandle::from_raw_handle(raw)
    }
}

#[allow(unsafe_code)]
fn disable_backup_and_restore() {
    let token = process_token(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES);
    for (name, wide) in [
        ("SeBackupPrivilege", SE_BACKUP_NAME),
        ("SeRestorePrivilege", SE_RESTORE_NAME),
    ] {
        let mut luid = LUID::default();
        // SAFETY: Each name is a terminated Win32 constant and luid is writable.
        assert_ne!(unsafe { LookupPrivilegeValueW(null(), wide, &mut luid) }, 0);
        let is_enabled = || {
            let data = token_information(&token, TokenPrivileges);
            // SAFETY: The token query returned an aligned header and PrivilegeCount entries.
            unsafe {
                let count = *data.as_ptr().cast::<u32>() as usize;
                let entries = data
                    .as_ptr()
                    .cast::<u8>()
                    .add(offset_of!(TOKEN_PRIVILEGES, Privileges));
                std::slice::from_raw_parts(entries.cast::<LUID_AND_ATTRIBUTES>(), count)
                    .iter()
                    .any(|entry| {
                        entry.Luid.LowPart == luid.LowPart
                            && entry.Luid.HighPart == luid.HighPart
                            && entry.Attributes & SE_PRIVILEGE_ENABLED != 0
                    })
            }
        };
        let before = is_enabled();
        if before {
            let disable = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: 0,
                }],
            };
            // SAFETY: This test child owns the token handle and supplies one valid entry.
            assert_ne!(
                unsafe {
                    AdjustTokenPrivileges(
                        token.as_raw_handle(),
                        0,
                        &disable,
                        0,
                        null_mut(),
                        null_mut(),
                    )
                },
                0
            );
        }
        let enabled = is_enabled();
        println!(
            "{name} in link test child: initially enabled={before}, enabled during test={enabled}"
        );
        assert!(!enabled, "{name} must be disabled");
    }
}

#[allow(unsafe_code)]
fn token_information(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Vec<usize> {
    let mut bytes = 0;
    // SAFETY: The first call measures the buffer and the second fills aligned storage.
    unsafe {
        assert_eq!(
            GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut bytes),
            0
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(ERROR_INSUFFICIENT_BUFFER as i32)
        );
        let mut data = vec![0_usize; (bytes as usize).div_ceil(size_of::<usize>())];
        assert_ne!(
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                data.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            ),
            0,
            "{}",
            io::Error::last_os_error()
        );
        data
    }
}

#[allow(unsafe_code)]
unsafe fn sid_string(sid: PSID) -> String {
    let mut text = null_mut();
    // SAFETY: The caller holds a valid SID. The API returns a terminated string.
    unsafe {
        assert_ne!(ConvertSidToStringSidW(sid, &mut text), 0);
        let allocation = LocalAllocation(text.cast());
        let start = allocation.0.cast::<u16>();
        let mut length = 0;
        while *start.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(start, length)).unwrap()
    }
}

#[allow(unsafe_code)]
fn file_owner_sid(path: &Path) -> String {
    let file = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let (mut owner, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: The out pointers are writable and the returned owner lives in the descriptor.
    unsafe {
        assert_eq!(
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            ),
            0
        );
        let _descriptor = LocalAllocation(descriptor);
        sid_string(owner)
    }
}

#[test]
#[allow(unsafe_code)]
fn win_elevated_token_creates_user_owned_objects() {
    if !in_fresh_process("win_elevated_token_creates_user_owned_objects") {
        return;
    }
    let token = process_token(TOKEN_QUERY);
    let user = token_information(&token, TokenUser);
    // SAFETY: TokenUser returned the structure and backing SID in user.
    let user_sid = unsafe { sid_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) };
    let default_owner = || {
        let owner = token_information(&token, TokenOwner);
        // SAFETY: TokenOwner returned the structure and backing SID in owner.
        unsafe { sid_string((*owner.as_ptr().cast::<TOKEN_OWNER>()).Owner) }
    };
    let before = default_owner();
    let changed = own_new_objects().unwrap();
    let after = default_owner();
    assert_eq!(after, user_sid);
    assert!(!changed || before != user_sid);
    assert!(
        !own_new_objects().unwrap(),
        "second call must skip the token write"
    );
    assert_eq!(default_owner(), user_sid);

    let (fixture, _directory) = Fixture::new();
    let ordinary_dir = fixture.0.join("ordinary-directory");
    fs::create_dir(&ordinary_dir).unwrap();
    let ordinary_file = ordinary_dir.join("ordinary-file");
    fs::write(&ordinary_file, b"synthetic").unwrap();
    let directory_owner = file_owner_sid(&ordinary_dir);
    let file_owner = file_owner_sid(&ordinary_file);
    assert_eq!(directory_owner, user_sid);
    assert_eq!(file_owner, user_sid);
    println!(
        "TokenUser {user_sid}, TokenOwner before {before}, after {after}, changed {changed}, \
         second call changed false, directory owner {directory_owner}, file owner {file_owner}"
    );
}

#[test]
#[allow(unsafe_code)]
fn win_host_initializes_owner_in_fresh_process() {
    if !in_fresh_process("win_host_initializes_owner_in_fresh_process") {
        return;
    }
    let token = process_token(TOKEN_QUERY);
    let user = token_information(&token, TokenUser);
    // SAFETY: TokenUser returned the structure and backing SID in user.
    let user_sid = unsafe { sid_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) };
    let default_owner = || {
        let owner = token_information(&token, TokenOwner);
        // SAFETY: TokenOwner returned the structure and backing SID in owner.
        unsafe { sid_string((*owner.as_ptr().cast::<TOKEN_OWNER>()).Owner) }
    };
    let before = default_owner();
    let (fixture, directory) = Fixture::new();
    let after = default_owner();
    let file = fixture.0.join("ordinary-file");
    fs::write(&file, b"synthetic").unwrap();
    let ordinary_directory = fixture.0.join("ordinary-directory");
    fs::create_dir(&ordinary_directory).unwrap();
    let file_owner = file_owner_sid(&file);
    let directory_owner = file_owner_sid(&ordinary_directory);
    println!(
        "TokenUser {user_sid}, TokenOwner before {before}, after {after}, directory owner {directory_owner}, file owner {file_owner}"
    );
    assert_eq!(after, user_sid);
    assert_eq!(directory_owner, user_sid);
    assert_eq!(file_owner, user_sid);
    directory
        .open_read(&name("ordinary-file"), ReaderShare::Pinned)
        .unwrap();
}

#[test]
#[allow(unsafe_code)]
fn win_child_inherits_initialized_default_owner() {
    const CHILD_PATH: &str = "NACRE_TEST_OWNER_CHILD_PATH";
    let token = process_token(TOKEN_QUERY);
    let user = token_information(&token, TokenUser);
    // SAFETY: TokenUser returned the structure and backing SID in user.
    let user_sid = unsafe { sid_string((*user.as_ptr().cast::<TOKEN_USER>()).User.Sid) };
    let default_owner = || {
        let owner = token_information(&token, TokenOwner);
        // SAFETY: TokenOwner returned the structure and backing SID in owner.
        unsafe { sid_string((*owner.as_ptr().cast::<TOKEN_OWNER>()).Owner) }
    };

    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let path = PathBuf::from(path);
        let initial_owner = default_owner();
        fs::write(&path, b"created before any host call").unwrap();
        let file_owner = file_owner_sid(&path);
        println!(
            "child TokenUser {user_sid}, initial TokenOwner {initial_owner}, file owner {file_owner}"
        );
        assert_eq!(initial_owner, user_sid);
        assert_eq!(file_owner, user_sid);
        return;
    }

    own_new_objects().unwrap();
    assert_eq!(default_owner(), user_sid);
    let (fixture, _directory) = Fixture::new();
    let path = fixture.0.join("child-owned");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "win_child_inherits_initialized_default_owner",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "owner inheritance child exited with {status}"
    );
    assert_eq!(file_owner_sid(&path), user_sid);
}

#[test]
#[allow(unsafe_code)]
fn win_private_file_with_other_owner_is_refused() {
    const SE_GROUP_OWNER: u32 = 0x08;
    const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

    let (fixture, directory) = Fixture::new();
    let token = process_token(TOKEN_QUERY);
    let user = token_information(&token, TokenUser);
    let groups = token_information(&token, TokenGroups);
    // SAFETY: The query returned TOKEN_GROUPS with GroupCount entries in the aligned buffer.
    let (user_sid, eligible) = unsafe {
        let user = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let count = *groups.as_ptr().cast::<u32>() as usize;
        let entries = groups
            .as_ptr()
            .cast::<u8>()
            .add(offset_of!(TOKEN_GROUPS, Groups))
            .cast::<SID_AND_ATTRIBUTES>();
        let group = std::slice::from_raw_parts(entries, count)
            .iter()
            .find(|group| {
                group.Attributes & (SE_GROUP_OWNER | SE_GROUP_USE_FOR_DENY_ONLY) == SE_GROUP_OWNER
                    && EqualSid(group.Sid, user) == 0
            });
        (sid_string(user), group)
    };
    let Some(group) = eligible else {
        println!("skipped owner mismatch: the process token has no other owner-capable group");
        return;
    };
    // SAFETY: The group SID is backed by the live token buffer.
    let group_sid = unsafe { sid_string(group.Sid) };

    let leaf = name("other-owner.bin");
    let path = fixture.0.join("other-owner.bin");
    fs::write(&path, b"synthetic").unwrap();
    assert_eq!(file_owner_sid(&path), user_sid);
    let grant = format!("*{user_sid}:(WO)");
    run(
        "icacls.exe",
        &[path.as_os_str(), OsStr::new("/grant"), OsStr::new(&grant)],
    );
    let owner_writer = OpenOptions::new()
        .access_mode(WRITE_OWNER)
        .open(&path)
        .unwrap();
    // Restore the original inherited DACL while the test handle still holds WRITE_OWNER.
    run("icacls.exe", &[path.as_os_str(), OsStr::new("/reset")]);
    drop(directory.open_read(&leaf, ReaderShare::Pinned).unwrap());
    // SAFETY: The handle has WRITE_OWNER and the group SID is valid for this token.
    let status = unsafe {
        SetSecurityInfo(
            owner_writer.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            group.Sid,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    };
    assert_eq!(status, 0, "{}", io::Error::from_raw_os_error(status as i32));
    drop(owner_writer);

    assert_eq!(file_owner_sid(&path), group_sid);
    let error = directory
        .open_read(&leaf, ReaderShare::Pinned)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    let mismatch = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<UnexpectedOwner>())
        .expect("typed owner mismatch");
    assert_eq!(mismatch.actual_sid.as_ref().unwrap(), &group_sid);
    let expected_path = directory
        .with_native_path(|parent| Ok(parent.join("other-owner.bin")))
        .unwrap();
    assert_eq!(mismatch.path.as_ref().unwrap(), &expected_path);
    let message = error.to_string();
    assert!(message.contains(&expected_path.display().to_string()));
    assert!(message.contains(&group_sid));
    assert!(message.contains("Re-create") && message.contains("re-own"));
    assert_eq!(file_owner_sid(&path), group_sid);
    println!("{message}");
}

#[test]
fn win_cross_volume_and_unsupported_paths() {
    let (fixture, directory) = Fixture::new();
    let other_path = PathBuf::from(
        std::env::var_os("NACRE_TEST_FILE_OTHER_ROOT").expect("second fixed NTFS volume"),
    );
    let other_root = Directory::open(&other_path).unwrap();
    let scope = fixture.0.file_name().unwrap();
    let (_other_fixture, other) = {
        let other = other_root
            .create_private_child(&Name::native(scope).unwrap())
            .unwrap();
        (Fixture(other_path.join(scope)), other)
    };
    assert!(!directory.same_volume(&other), "use a second NTFS volume");
    let source = name("source");
    let target = name("cross-volume-target");
    let mut stage = Stage::create(&directory).unwrap();
    stage.write_at(0, b"synthetic").unwrap();
    stage.seal().unwrap();
    let refused = stage
        .publish_new(&other, &target, &mut |_| Ok(()))
        .unwrap_err();
    assert_eq!(refused.error.kind(), io::ErrorKind::CrossesDevices);
    stage
        .publish_new(&directory, &source, &mut |_| Ok(()))
        .unwrap();
    let refused = link_sealed(
        &directory,
        &source,
        &other,
        &target,
        |_| Ok(()),
        &mut |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(refused.error.kind(), io::ErrorKind::CrossesDevices);
    assert!(other.probe(&target).unwrap().is_none());

    let unsupported = PathBuf::from(
        std::env::var_os("NACRE_TEST_FILE_UNSUPPORTED_ROOT")
            .expect("disposable FAT/exFAT or removable volume"),
    );
    let result = Directory::open(&unsupported)
        .err()
        .expect("unsupported filesystem must be refused");
    assert_eq!(result.kind(), io::ErrorKind::Unsupported);
    println!("unsupported local volume: expected Unsupported, observed {result}");
}
