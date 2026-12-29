use std::{
    env, fs,
    io::{self, Read, Write},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
};

use nacre_host::windows::{files::Name, pipe::RENDEZVOUS_FILE, security};

use super::{FileAccess, PRIVATE, Root, windows_child_units};

pub(crate) struct TestTree(pub(crate) PathBuf);

impl TestTree {
    pub(crate) fn new() -> Self {
        let path = env::var_os("NACRE_TEST_ACCOUNT_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| security::profile_dir().expect("query Windows profile"));
        let parent = Root::open_native(&path).expect("open fixture parent");
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name = format!("w17-{:032x}", u128::from_le_bytes(random));
        parent
            .directory()
            .create_private_child(&Name::text(&name).unwrap())
            .expect("create disposable private NTFS fixture");
        Self(path.join(name))
    }

    pub(crate) fn root(&self) -> Root {
        Root::open_native(&self.0).unwrap()
    }
}

impl Drop for TestTree {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(extended(&self.0)) {
            if std::thread::panicking() {
                let _ = writeln!(
                    io::stderr().lock(),
                    "remove disposable Windows fixture {}: {error}",
                    self.0.display()
                );
            } else {
                panic!(
                    "remove disposable Windows fixture {}: {error}",
                    self.0.display()
                );
            }
        }
    }
}

fn extended(path: &Path) -> PathBuf {
    let mut extended = std::ffi::OsString::from(r"\\?\");
    extended.push(path);
    PathBuf::from(extended)
}

fn read(root: &Root, name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    root.open_read(name)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

#[test]
fn win_approved_roots() {
    let tree = TestTree::new();
    let parent = tree.root();
    let conf = parent.private_child("configuration", true).unwrap();
    let input = parent.private_child("import", true).unwrap();
    let input_child = input.private_child("data", true).unwrap();
    parent.private_child("export", true).unwrap();
    parent.private_child("backup", true).unwrap();
    let data_path = tree.0.join("import").join("data");
    let import_path = tree.0.join("import");
    let export_path = tree.0.join("export");
    let backup_path = tree.0.join("backup");
    let paths = [&data_path, &import_path, &export_path, &backup_path].map(|p| p.to_str());
    let [data, import, export, backup] = Root::bind_approvals(&conf, paths)
        .unwrap()
        .map(Option::unwrap);
    for (root, path) in [
        (&data, &data_path),
        (&import, &import_path),
        (&export, &export_path),
        (&backup, &backup_path),
    ] {
        root.check_writer_path(path).unwrap();
    }

    // Ordinary imported inputs need no launcher-private file ACL.
    let plain = import_path.join("plain.txt");
    fs::write(&plain, b"import").unwrap();
    let grant = Command::new("icacls.exe")
        .arg(&plain)
        .args(["/grant", "*S-1-1-0:(R)"])
        .output()
        .unwrap();
    assert!(
        grant.status.success(),
        "{}",
        String::from_utf8_lossy(&grant.stdout)
    );
    assert_eq!(read(&import, "plain.txt"), b"import");
    for (root, contents) in [
        (&data, b"data".as_slice()),
        (&export, b"export"),
        (&backup, b"backup"),
    ] {
        root.create_private("out/nested")
            .unwrap()
            .write_all(contents)
            .unwrap();
        assert_eq!(read(root, "out/nested"), contents);
        let mut files = Vec::new();
        root.open_dir("out")
            .unwrap()
            .visit_regular_files(1, |name| {
                files.push(name.to_owned());
                Ok(())
            })
            .unwrap();
        assert_eq!(files, ["nested"]);
        assert_eq!(
            root.open_dir("out")
                .unwrap()
                .visit_regular_files(0, |_| Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            root.create_private("out/nested").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            root.open_read("out/nested:stream").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    for name in
        PRIVATE
            .iter()
            .copied()
            .chain([RENDEZVOUS_FILE, ".publish-lease", ".nacre-live-status-0"])
    {
        let alias = name.to_ascii_uppercase();
        assert_eq!(
            data.create_private(&alias).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "{alias}"
        );
        assert_eq!(
            import
                .create_private(&format!("data/{name}/new"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied,
            "{name}"
        );
        assert_eq!(
            Root::approve(data_path.join(name).to_str().unwrap(), Some(&data))
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!data_path.join(name).exists());
    }

    // Check an ID alias in a different approved directory and past a walk step.
    data.open_named_file(&Name::text("api.token").unwrap(), FileAccess::Create)
        .unwrap()
        .write_all(b"private")
        .unwrap();
    fs::hard_link(
        data_path.join("api.token"),
        import_path.join("linked-secret"),
    )
    .unwrap();
    assert_eq!(
        import.open_read("linked-secret").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    fs::remove_file(import_path.join("linked-secret")).unwrap();
    assert_eq!(
        data.open_read("API.TOKEN").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    Root::check_scratch_parent(
        &tree.0.join("configuration"),
        &[&data, &import, &export, &backup],
    )
    .unwrap();
    // The snapshot and inspection scratch parent is `temp_dir()`, which ends
    // in one separator. One is the same directory; two are an empty name.
    let temp = env::temp_dir();
    assert!(
        temp.as_os_str().encode_wide().last() == Some(92),
        "{temp:?}"
    );
    Root::check_scratch_parent(&temp, &[&data, &import, &export, &backup]).unwrap();
    let mut trailing = tree.0.join("configuration").into_os_string();
    trailing.push("\\");
    Root::check_scratch_parent(Path::new(&trailing), &[&data]).unwrap();
    let mut inside = data_path.clone().into_os_string();
    inside.push("\\");
    assert_eq!(
        Root::check_scratch_parent(Path::new(&inside), &[&data])
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    trailing.push("\\");
    assert_eq!(
        Root::check_scratch_parent(Path::new(&trailing), &[&data])
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let mut approval = data_path.clone().into_os_string();
    approval.push("\\");
    assert_eq!(
        Root::approve(approval.to_str().unwrap(), None)
            .err()
            .unwrap()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    for root in [&data, &import, &export, &backup] {
        let inside = root.private_child("scratch-room", true).unwrap();
        assert_eq!(
            inside
                .check_outside(&[&data, &import, &export, &backup])
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    for role in 0..4 {
        let mut overlapping = paths;
        overlapping[role] = tree.0.to_str();
        assert_eq!(
            Root::bind_approvals(&conf, overlapping)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
    assert_eq!(
        data.check_writer_path(&export_path).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    assert_eq!(
        input_child.directory().identity(),
        data.directory().identity()
    );
}

#[test]
fn win_approved_roots_pins_path_writer() {
    let tree = TestTree::new();
    let outside = TestTree::new();
    let approved = tree
        .root()
        .private_child("parent", true)
        .unwrap()
        .private_child("approved", true)
        .unwrap();
    let parent = tree.0.join("parent");
    let path = parent.join("approved");
    let moved_parent = tree.0.join("moved-parent");
    let moved_leaf = parent.join("moved-leaf");
    approved
        .with_writer_path(&path, |pinned| {
            for (from, to) in [(&parent, &moved_parent), (&path, &moved_leaf)] {
                let error = fs::rename(from, to).unwrap_err();
                assert!(
                    error.kind() == io::ErrorKind::PermissionDenied
                        || nacre_host::windows::files::is_sharing_violation(&error),
                    "{error:?}"
                );
            }
            fs::write(pinned.join("writer"), b"stayed in approved root")?;
            Ok(())
        })
        .unwrap();
    assert_eq!(read(&approved, "writer"), b"stayed in approved root");
    assert!(!outside.0.join("writer").exists());
    drop(approved);
    fs::rename(parent, &moved_parent).expect("the released ancestor can be renamed");
    assert_eq!(
        fs::read(moved_parent.join("approved").join("writer")).unwrap(),
        b"stayed in approved root"
    );
}

#[test]
fn win_approved_roots_refuse_device_and_reparse_paths() {
    let tree = TestTree::new();
    let root = tree.root();
    let outside = TestTree::new();
    let target = outside.0.join("ordinary");
    fs::write(&target, b"outside").unwrap();
    let junction = tree.0.join("junction");
    let output = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&junction)
        .arg(&outside.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "create junction without a symlink privilege: {output:?}"
    );

    for path in [
        "",
        "/x",
        "C:x",
        "C:/file",
        r"\x",
        r"escape\target",
        "..",
        "a/../x",
        "a/./x",
        "a//x",
        "folder/",
        "%2Ex",
        "a%2fx",
        "%252e",
        "a%5Cx",
        "nul\0name",
        "CON",
        "NUL.txt",
        "LPT¹.log",
        "space ",
        "dot.",
        "x:name",
    ] {
        assert_eq!(
            root.create_private(path).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{path:?}"
        );
    }
    for path in [
        r"\\server\share\folder",
        r"\\.\C:\Windows",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1",
        r"\\?\C:\Windows",
        r"C:relative",
        r"C:\a\..",
        r"C:\a\\b",
    ] {
        assert_eq!(
            Root::approve(path, None).err().unwrap().kind(),
            io::ErrorKind::InvalidInput,
            "{path:?}"
        );
    }
    assert!(root.open_read("junction/ordinary").is_err());
    assert!(root.open_read("junction").is_err());
    assert!(root.create_private("junction/new").is_err());
    assert!(Root::open_native(&junction).is_err());
    assert!(!outside.0.join("new").exists());
    assert_eq!(fs::read(&target).unwrap(), b"outside");
    fs::remove_dir(&junction).unwrap();
}

/// The legacy and current private directory ACLs pass MUTABLE without
/// FILE_EXECUTE to their files.
/// They still open, and so do the files that inherit that entry.
#[test]
#[allow(unsafe_code)]
fn win_private_directory_accepts_the_earlier_inherited_file_entry() {
    use std::{ffi::c_void, ptr::null_mut};

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            descriptor: *mut *mut c_void,
            length: *mut u32,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(path: *const u16, security: *const SecurityAttributes) -> i32;
        fn LocalFree(allocation: *mut c_void) -> *mut c_void;
    }

    let tree = TestTree::new();
    let owner = security::current_owner_sid().unwrap();
    // The SDDL of New-PrivateWalletParent in tools/windows/fixtures/provision.ps1.
    let sddl: Vec<u16> =
        format!("O:{owner}D:P(A;CI;0x1701ff;;;{owner})(A;OICIIO;0x17019f;;;{owner})")
            .encode_utf16()
            .chain([0])
            .collect();
    let mut descriptor = null_mut();
    // SAFETY: The SDDL is NUL-terminated and the output pointer is writable.
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    };
    assert_ne!(converted, 0, "{}", io::Error::last_os_error());
    let path = tree.0.join("legacy");
    let wide: Vec<u16> = extended(&path)
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    let attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor,
        inherit: 0,
    };
    // SAFETY: The path is NUL-terminated and the descriptor stays live until
    // LocalFree below.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    let error = io::Error::last_os_error();
    // SAFETY: The conversion allocated the descriptor with LocalAlloc.
    unsafe { LocalFree(descriptor) };
    assert_ne!(created, 0, "{error}");

    let legacy = tree.root().private_child("legacy", false).unwrap();
    fs::write(path.join("inherited"), b"earlier").unwrap();
    let file = legacy
        .directory()
        .open_read(
            &Name::text("inherited").unwrap(),
            nacre_host::windows::files::ReaderShare::Pinned,
        )
        .unwrap();
    assert_eq!(file.stamp().unwrap().length, 7);
}

#[test]
fn win_approved_roots_utf8_and_ntfs_lengths() {
    let tree = TestTree::new();
    let root = tree.root();
    for bytes in [4095, 4096, 4097] {
        let leading = format!("bytes-{bytes}");
        let mut path = leading.clone();
        let component = "😀".repeat(40);
        while path.len() + 1 + component.len() < bytes {
            path.push('/');
            path.push_str(&component);
        }
        let remaining = bytes - path.len() - 1;
        path.push('/');
        path.push_str(&"😀".repeat(remaining / 4));
        path.push_str(&"x".repeat(remaining % 4));
        assert_eq!(path.len(), bytes);
        let result = root.create_private(&path);
        if bytes <= 4096 {
            drop(result.unwrap());
            assert!(root.open_read(&path).is_ok());
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            assert!(!tree.0.join(leading).exists());
        }
    }

    let component_limit = root.directory().max_component_units();
    for units in [component_limit - 1, component_limit, component_limit + 1] {
        let name = format!(
            "c{}{}",
            "😀".repeat((units - 1) / 2),
            "x".repeat((units - 1) % 2)
        );
        assert_eq!(name.encode_utf16().count(), units);
        let result = root.create_private(&name);
        if units <= component_limit {
            drop(result.unwrap());
        } else {
            assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    let base_units = tree.0.as_os_str().encode_wide().count();
    let unicode = "space e\u{301} 😀";
    for units in [259, 260, 261] {
        let filler = units - base_units - unicode.encode_utf16().count() - 2;
        let name = format!("{unicode}{}", "x".repeat(filler));
        let path = tree.0.join(&name);
        assert_eq!(path.as_os_str().encode_wide().count() + 1, units);
        root.create_dir(&name).unwrap();
        Root::approve(path.to_str().unwrap(), None).unwrap();
    }
    for units in [32766, 32767, 32768] {
        assert_eq!(
            windows_child_units(units - 2, 1, component_limit).is_ok(),
            units <= 32767
        );
    }
}

#[test]
fn win_approved_roots_disposable_accounts() {
    let mutating = PathBuf::from(
        env::var_os("NACRE_TEST_ACCOUNT_MUTATING")
            .expect("fixture with a second SID granted DELETE_CHILD"),
    );
    let foreign = PathBuf::from(
        env::var_os("NACRE_TEST_ACCOUNT_FOREIGN").expect("fixture owned by the second SID"),
    );
    for (path, reason) in [
        (&mutating, "untrusted directory mutation rights"),
        (&foreign, "untrusted directory owner"),
    ] {
        let child = path.join("child");
        fs::read_dir(&child).expect("the fixture must permit ordinary enumeration");
        let error = Root::open_native(&child)
            .err()
            .expect("refuse the unsafe ancestor");
        assert_eq!(
            error.kind(),
            io::ErrorKind::PermissionDenied,
            "{path:?}: {error}"
        );
        assert_eq!(error.to_string(), reason, "{path:?}");
    }

    // A real short name is required on the dedicated 8.3-enabled volume.
    let tree = TestTree::new();
    let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
    data.private_child("registrations-v1", true).unwrap();
    let short = short_name(&tree.0.join("registrations-v1"));
    assert!(!short.eq_ignore_ascii_case("registrations-v1"));
    assert_eq!(
        data.open_dir(&short).err().unwrap().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        data.create_private(&format!("{short}/new"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[allow(unsafe_code)]
fn short_name(path: &Path) -> String {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetShortPathNameW(path: *const u16, short_path: *mut u16, size: u32) -> u32;
    }
    let long: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: The input is NUL terminated. This call measures the allocation.
    let units = unsafe { GetShortPathNameW(long.as_ptr(), std::ptr::null_mut(), 0) };
    assert!(units > 0, "{}", io::Error::last_os_error());
    let mut short = vec![0; units as usize];
    // SAFETY: Both buffers have the stated sizes and are live.
    let written = unsafe { GetShortPathNameW(long.as_ptr(), short.as_mut_ptr(), units) };
    assert!(written > 0 && written < units);
    let path = String::from_utf16(&short[..written as usize]).unwrap();
    path.rsplit('\\').next().unwrap().to_owned()
}

#[test]
fn export_target_and_parent_are_checked_by_directory_identity() {
    let tree = TestTree::new();
    let root = Root::approve(tree.0.to_str().unwrap(), None).unwrap();
    root.create_dir("a/b").unwrap();
    let (parent, leaf) = root.file_target("a/b/shard.bin").unwrap();
    assert_eq!(leaf, "shard.bin");
    parent
        .check_export_parent(&tree.0.join("a").join("b"))
        .unwrap();
    // Another directory, a missing parent and an escaping path are refused.
    assert_eq!(
        parent
            .check_export_parent(&tree.0.join("a"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        root.file_target("missing/shard.bin")
            .map(drop)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    assert!(root.file_target("../shard.bin").is_err());
    assert!(root.file_target("").is_err());
}
