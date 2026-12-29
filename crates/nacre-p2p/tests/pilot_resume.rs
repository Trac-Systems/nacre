mod recovery {
    #[cfg(unix)]
    use std::fs::DirBuilder;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, ErrorKind, Read};
    #[cfg(unix)]
    use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt};
    use std::path::{Path, PathBuf};
    use std::process::{self, Command};
    use std::sync::Arc;

    use nacre_codec::{Hash, HashContext, List, h, h_reader};
    use nacre_p2p::{
        Data, Get, Hello, Net, Part, Point, Route, SidecarMessage, StagedDownload, StagingQuota,
        recovery::Download, transfer::PART_BYTES,
    };
    use sha2::{Digest, Sha256};

    const P: u64 = PART_BYTES as u64;
    const TOTAL: u64 = 2 * P + 17;
    const KIND: u8 = 6;
    const FIRST: Hash = [3; 32];
    const SECOND: Hash = [4; 32];
    const GENERATION: u64 = 1;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            #[cfg(unix)]
            let root = std::env::temp_dir();
            #[cfg(windows)]
            let root = PathBuf::from(
                std::env::var_os("NACRE_TEST_FILE_ROOT").expect("NACRE_TEST_FILE_ROOT"),
            );
            let path = root.join(format!(
                "nacre-b27a-{}-{}",
                process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            create_directory(&path);
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[cfg(unix)]
    fn create_directory(path: &Path) {
        DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    #[cfg(windows)]
    fn create_directory(path: &Path) {
        use nacre_host::windows::files::{Directory, Name};
        Directory::open(path.parent().unwrap())
            .unwrap()
            .create_private_child(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
    }

    #[cfg(unix)]
    fn write_new(path: &Path, bytes: &[u8], sync: bool) {
        use std::io::Write;
        let mut file = File::create(path).unwrap();
        file.write_all(bytes).unwrap();
        if sync {
            file.sync_all().unwrap();
        }
    }

    #[cfg(windows)]
    fn write_new(path: &Path, bytes: &[u8], sync: bool) {
        use nacre_host::windows::files::{Directory, Name};
        let file = Directory::open_private(path.parent().unwrap())
            .unwrap()
            .create_file(&Name::native(path.file_name().unwrap()).unwrap())
            .unwrap();
        file.io().write_all_at(0, bytes).unwrap();
        if sync {
            file.io().flush().unwrap();
        }
    }

    #[cfg(unix)]
    fn published_identity(path: &Path) -> impl Eq + std::fmt::Debug + use<> {
        fs::metadata(path).unwrap().ino()
    }

    #[cfg(windows)]
    fn published_identity(path: &Path) -> impl Eq + std::fmt::Debug + use<> {
        use nacre_host::windows::capacity::file_identity;
        use std::os::windows::io::AsHandle;
        file_identity(File::open(path).unwrap().as_handle()).unwrap()
    }

    #[derive(Clone, Copy)]
    struct Limits {
        disk: u64,
        records: u64,
        ranges: u64,
        outstanding: u64,
        pending: u64,
    }

    impl Limits {
        fn quota(self, dir: &Path) -> Arc<StagingQuota> {
            Arc::new(
                StagingQuota::new_recovery(
                    dir.to_owned(),
                    self.disk,
                    self.records,
                    self.ranges,
                    self.outstanding,
                    self.pending,
                )
                .unwrap(),
            )
        }
    }

    const ROOM: Limits = Limits {
        disk: 8 * TOTAL,
        records: 10_000,
        ranges: 40,
        outstanding: 16,
        pending: 16 * P,
    };

    struct Object {
        bytes: Vec<u8>,
        id: Hash,
        hello: Hello,
        anchor: Point,
    }

    impl Object {
        fn new(length: u64, seed: u8) -> Self {
            let bytes: Vec<_> = (0..length)
                .map(|offset| ((offset % 199) as u8).wrapping_add(seed))
                .collect();
            let id = h(HashContext::BlockBody, &bytes);
            Self {
                bytes,
                id,
                hello: Hello {
                    protocol: nacre_p2p::DataProtocol::Origin,
                    route: Route {
                        net: Net {
                            network: 4,
                            fork: 0,
                        },
                        genesis: [9; 32],
                    },
                    split: None,
                    kinds: List::new(vec![KIND]).unwrap(),
                },
                anchor: Point {
                    index: 51,
                    id: [7; 32],
                },
            }
        }

        fn length(&self) -> u64 {
            self.bytes.len() as u64
        }

        fn payload(&self, offset: u64) -> &[u8] {
            let offset = offset as usize;
            &self.bytes[offset..(offset + PART_BYTES).min(self.bytes.len())]
        }

        fn commitment(&self, get: Get, total: u64) -> Option<Hash> {
            if total != self.length() || get.kind != KIND || get.id != self.id {
                return None;
            }
            let start = usize::try_from(get.offset).ok()?;
            let end = start.checked_add(get.length as usize)?;
            self.bytes
                .get(start..end)
                .map(|range| Sha256::digest(range).into())
        }

        fn open(
            &self,
            quota: &Arc<StagingQuota>,
            peer: Hash,
            length: Option<u64>,
            work: &mut u64,
        ) -> io::Result<StagedDownload> {
            self.open_with(quota, peer, length, work, |get, total| {
                Ok(self.commitment(get, total))
            })
        }

        fn open_with(
            &self,
            quota: &Arc<StagingQuota>,
            peer: Hash,
            length: Option<u64>,
            work: &mut u64,
            trusted: impl FnMut(Get, u64) -> io::Result<Option<Hash>>,
        ) -> io::Result<StagedDownload> {
            StagedDownload::open_recovery(
                Arc::clone(quota),
                &self.hello,
                self.anchor,
                Download::new(
                    self.hello.route,
                    peer,
                    KIND,
                    self.id,
                    length,
                    length.unwrap_or(TOTAL + 1),
                )
                .unwrap(),
                GENERATION,
                work,
                trusted,
            )
        }

        fn reply(&self, peer: Hash, get: Get, content: &[u8], total: u64) -> SidecarMessage {
            SidecarMessage::FetchResult {
                route: self.hello.route,
                peer,
                data: Data {
                    get,
                    total,
                    content: Some(Part::new(content.to_vec()).unwrap()),
                },
            }
        }

        fn accept(
            &self,
            staged: &mut StagedDownload,
            peer: Hash,
            generation: u64,
            offset: u64,
            authenticated: bool,
            work: &mut u64,
        ) -> io::Result<()> {
            let get = staged.request_recovery(generation, offset)?;
            staged.accept_recovery(
                generation,
                get,
                self.reply(peer, get, self.payload(offset), self.length()),
                work,
                |get, total| Ok(authenticated.then(|| self.commitment(get, total).unwrap())),
            )
        }

        fn stage(&self, staged: &mut StagedDownload, offset: u64) {
            self.accept(staged, FIRST, GENERATION, offset, true, &mut self.length())
                .unwrap();
        }

        fn scope(&self, root: &Path) -> PathBuf {
            root.join(format!(".nacre-resume-{KIND:02x}-{}", hex::encode(self.id)))
        }
    }

    fn digest(input: &mut dyn Read) -> io::Result<Hash> {
        h_reader(HashContext::BlockBody, input).map(|(id, _)| id)
    }

    fn error<T>(result: io::Result<T>, kind: ErrorKind, message: &str) {
        let err = result.err().expect("expected an error");
        assert_eq!(err.kind(), kind, "{err}");
        assert_eq!(err.to_string(), message);
    }

    fn check_hole(staged: &StagedDownload, expected: Option<u64>) {
        assert_eq!(staged.missing(), expected);
    }

    fn check_published(path: &Path, object: &Object) {
        let file = File::open(path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), object.length());
        let (id, length) = h_reader(HashContext::BlockBody, file).unwrap();
        assert_eq!((id, length), (object.id, object.length()));
    }

    fn range_path(scope: &Path, index: u64) -> PathBuf {
        scope.join(format!("{index:016x}.part"))
    }

    fn write_at(path: &Path, bytes: &[u8], offset: u64, sync: bool) {
        let file = OpenOptions::new().write(true).open(path).unwrap();
        #[cfg(unix)]
        file.write_all_at(bytes, offset).unwrap();
        #[cfg(windows)]
        {
            use std::io::{Seek, SeekFrom, Write};
            (&file).seek(SeekFrom::Start(offset)).unwrap();
            (&file).write_all(bytes).unwrap();
        }
        if sync {
            file.sync_all().unwrap();
        }
    }

    // The test executable runs as its own child. Exit bypasses every Drop.
    // Where a cut is inside a syscall sequence, write the possible crash
    // image explicitly, including both outcomes of unsynced operations.
    fn process_cut(root: &Path, cut: &str) -> ! {
        let object = Object::new(TOTAL, 17);
        let scope = object.scope(root);
        let target = root.join("installed");
        if cut == "before-directory" {
            process::exit(73);
        }
        if matches!(cut, "directory-only" | "empty-data") {
            create_directory(&scope);
            if cut == "empty-data" {
                write_new(&scope.join("data"), &[], true);
            }
            process::exit(73);
        }

        let quota = ROOM.quota(root);
        let mut staged = object
            .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
            .unwrap();
        match cut {
            "torn-scope" => {
                OpenOptions::new()
                    .write(true)
                    .open(scope.join("scope"))
                    .unwrap()
                    .set_len(11)
                    .unwrap();
            }
            "scope-only" => {}
            "before-data-sync"
            | "after-data-sync"
            | "torn-range"
            | "record-before-file-sync"
            | "record-before-directory-sync" => {
                // Close the Windows writer before constructing the
                // interrupted write's on-disk image.
                #[cfg(windows)]
                drop(staged);
                write_crash_data(&object, &scope, cut);
            }
            "committed" => {
                object.stage(&mut staged, 0);
                object.stage(&mut staged, 2 * P);
            }
            "before-link" | "file-synced" | "after-link" | "link-synced" | "published"
            | "cleanup" => {
                for offset in [2 * P, 0, P] {
                    object.stage(&mut staged, offset);
                }
                match cut {
                    "before-link" => {
                        staged.install(&target, |_| process::exit(73)).unwrap();
                        unreachable!();
                    }
                    "file-synced" => {
                        #[cfg(unix)]
                        File::open(scope.join("data")).unwrap().sync_all().unwrap();
                        #[cfg(windows)]
                        {
                            drop(staged);
                            OpenOptions::new()
                                .write(true)
                                .open(scope.join("data"))
                                .unwrap()
                                .sync_all()
                                .unwrap();
                        }
                    }
                    #[cfg(unix)]
                    "after-link" | "link-synced" => {
                        fs::hard_link(scope.join("data"), target).unwrap();
                        if cut == "link-synced" {
                            File::open(root).unwrap().sync_all().unwrap();
                        }
                    }
                    #[cfg(windows)]
                    "after-link" | "link-synced" => windows_publication_cut(root, &object, cut),
                    "published" => staged.install(&target, digest).unwrap(),
                    "cleanup" => {
                        fs::remove_file(scope.join("scope")).unwrap();
                        #[cfg(unix)]
                        File::open(&scope).unwrap().sync_all().unwrap();
                    }
                    _ => unreachable!(),
                }
            }
            _ => panic!("unknown crash cut {cut}"),
        }
        process::exit(73)
    }

    fn write_crash_data(object: &Object, scope: &Path, cut: &str) {
        let data = scope.join("data");
        if cut == "before-data-sync" {
            write_at(&data, &object.bytes[..123], 0, false);
            return;
        }
        write_at(&data, object.payload(0), 0, true);
        if cut != "after-data-sync" {
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&0u64.to_le_bytes());
            bytes.extend_from_slice(&TOTAL.to_le_bytes());
            bytes.extend_from_slice(&(PART_BYTES as u32).to_le_bytes());
            bytes.extend_from_slice(&Sha256::digest(object.payload(0)));
            if cut == "torn-range" {
                bytes.pop();
            }
            write_new(
                &range_path(scope, 0),
                &bytes,
                cut == "record-before-directory-sync",
            );
        }
    }

    #[cfg(windows)]
    fn windows_publication_cut(root: &Path, object: &Object, cut: &str) -> ! {
        use nacre_host::windows::{
            commit::{Barrier, Journal, Operation},
            files::{Directory, Name},
        };

        // Use the installer journal's name and a real rename or completion
        // barrier. Its publication copy has a different ID from the ranges.
        let leaf = "installed";
        let name_bytes: Vec<_> = leaf.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let workspace = format!(
            ".nacre-peer-redo-{}",
            hex::encode(Sha256::digest(name_bytes))
        );
        let parent = Directory::open_private(root).unwrap();
        let mut journal = Journal::open(
            &parent,
            &Name::text(&workspace).unwrap(),
            &Name::text(leaf).unwrap(),
            &mut |_| Ok(()),
        )
        .unwrap();
        let operation = if cut == "after-link" {
            Operation::Rename
        } else {
            Operation::FlushCompletion
        };
        journal
            .commit(
                object.bytes.as_slice(),
                object.length(),
                true,
                |file| {
                    let mut bytes = vec![0; object.bytes.len()];
                    file.read_exact_at(0, &mut bytes)?;
                    assert_eq!(bytes, object.bytes);
                    Ok(())
                },
                &mut |at| {
                    if at == Barrier::After(operation) {
                        process::exit(73);
                    }
                    Ok(())
                },
            )
            .unwrap();
        panic!("requested publication cut was never reached");
    }

    fn crash_replay() {
        let object = Object::new(TOTAL, 17);
        for (cut, hole, installed) in [
            ("before-directory", Some(0), false),
            ("directory-only", Some(0), false),
            ("empty-data", Some(0), false),
            ("torn-scope", Some(0), false),
            ("scope-only", Some(0), false),
            ("before-data-sync", Some(0), false),
            ("after-data-sync", Some(0), false),
            ("torn-range", Some(0), false),
            ("record-before-file-sync", Some(P), false),
            ("record-before-directory-sync", Some(P), false),
            ("committed", Some(P), false),
            ("before-link", None, false),
            ("file-synced", None, false),
            ("after-link", Some(0), true),
            ("link-synced", Some(0), true),
            ("published", Some(0), true),
            ("cleanup", Some(0), false),
        ] {
            let dir = Directory::new();
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "pilot_resume_authenticated_holes",
                    "--exact",
                    "--test-threads=1",
                ])
                .env("NACRE_B27A_CUT", cut)
                .env("NACRE_B27A_ROOT", &dir.0)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(73), "{cut}: {output:?}");
            let target = dir.0.join("installed");
            let previous = target.exists().then(|| published_identity(&target));
            assert_eq!(previous.is_some(), installed, "{cut}");
            #[cfg(windows)]
            let hole = if matches!(cut, "after-link" | "link-synced") {
                None
            } else {
                hole
            };
            let quota = ROOM.quota(&dir.0);
            let mut work = TOTAL;
            let mut staged = object.open(&quota, FIRST, Some(TOTAL), &mut work).unwrap();
            println!(
                "{cut}: next range expected {hole:?}, observed {:?}",
                staged.missing()
            );
            check_hole(&staged, hole);
            if !installed {
                while let Some(offset) = staged.missing() {
                    object.stage(&mut staged, offset);
                }
            }
            staged.install(&target, digest).unwrap();
            check_published(&target, &object);
            if let Some(previous) = previous {
                assert_eq!(published_identity(&target), previous);
            }
            assert_eq!(quota.reserved(), 0, "{cut}");
        }
    }

    fn generations_and_sources() {
        let dir = Directory::new();
        let quota = ROOM.quota(&dir.0);
        let mut object = Object::new(TOTAL, 17);
        let mut work = TOTAL;
        let mut staged = object.open(&quota, FIRST, Some(TOTAL), &mut work).unwrap();
        object.stage(&mut staged, 2 * P);
        object
            .accept(&mut staged, FIRST, GENERATION, 0, false, &mut work)
            .unwrap();
        let old = staged.request_recovery(GENERATION, P).unwrap();
        staged.reconnect_recovery(2).unwrap();
        error(
            staged.reconnect_recovery(2),
            ErrorKind::InvalidData,
            "stale recovery generation",
        );
        let retired = object.reply(FIRST, old, object.payload(P), TOTAL);
        error(
            staged.accept_recovery(GENERATION, old, retired, &mut work, |_, _| unreachable!()),
            ErrorKind::InvalidData,
            "stale recovery generation",
        );
        let get = staged.request_recovery(2, 0).unwrap();
        let conflicting = vec![255; PART_BYTES];
        error(
            staged.accept_recovery(
                2,
                get,
                object.reply(FIRST, get, &conflicting, TOTAL),
                &mut work,
                |_, _| unreachable!(),
            ),
            ErrorKind::InvalidData,
            "conflicting staged range",
        );
        let get = staged.request_recovery(2, 0).unwrap();
        staged
            .accept_recovery(
                2,
                get,
                object.reply(FIRST, get, object.payload(0), TOTAL),
                &mut work,
                |_, _| Ok(None),
            )
            .unwrap();
        check_hole(&staged, Some(P));
        let old = staged.request_recovery(2, P).unwrap();
        assert!(quota.discard_recovery(KIND, object.id).is_err());
        drop(staged);

        let mut staged = object.open(&quota, SECOND, Some(TOTAL), &mut work).unwrap();
        check_hole(&staged, Some(0));
        assert_eq!(
            fs::metadata(object.scope(&dir.0).join("data"))
                .unwrap()
                .len(),
            0
        );
        staged.reconnect_recovery(2).unwrap();
        let first = staged.request_recovery(2, 0).unwrap();
        assert_ne!(first.request, old.request);
        error(
            staged.accept_recovery(
                2,
                old,
                object.reply(FIRST, old, object.payload(P), TOTAL),
                &mut work,
                |_, _| unreachable!(),
            ),
            ErrorKind::InvalidData,
            "stale recovery callback",
        );
        error(
            staged.accept_recovery(
                2,
                first,
                object.reply(FIRST, first, object.payload(0), TOTAL),
                &mut work,
                |_, _| unreachable!(),
            ),
            ErrorKind::InvalidData,
            "invalid value for download scope",
        );

        for offset in [0, P, 2 * P] {
            object
                .accept(&mut staged, SECOND, 2, offset, true, &mut work)
                .unwrap();
        }
        let installed = dir.0.join("finished");
        staged.install(&installed, digest).unwrap();

        // Changing each scope field independently invalidates saved ranges.
        for change in 0..4 {
            let mut staged = object.open(&quota, FIRST, Some(TOTAL), &mut work).unwrap();
            object.stage(&mut staged, 0);
            drop(staged);
            match change {
                0 => object.anchor.id = [8; 32],
                1 => object.hello.route.genesis = [10; 32],
                2 => {
                    object.hello.route.net.fork = 1;
                    let mut split = [1; 32];
                    split[..4].copy_from_slice(&1u32.to_le_bytes());
                    object.hello.split = Some(split);
                }
                3 => object.hello.split.as_mut().unwrap()[31] = 2,
                _ => unreachable!(),
            }
            let staged = object.open(&quota, FIRST, Some(TOTAL), &mut work).unwrap();
            check_hole(&staged, Some(0));
            staged.discard().unwrap();
        }
        let staged = object.open(&quota, FIRST, Some(TOTAL), &mut work).unwrap();
        staged.install(&installed, digest).unwrap();
        check_published(&installed, &object);
        assert_eq!(quota.reserved(), 0);
    }

    fn damaged_records() {
        let object = Object::new(TOTAL, 17);
        for (damage, missing) in [
            ("corrupt-range", Some(0)),
            ("false-local-digest", Some(0)),
            ("false-total", Some(0)),
            ("missing-file", Some(0)),
            ("commitment-unavailable", Some(0)),
            ("wrong-index", Some(P)),
            ("detached-offset", Some(P)),
            ("overflow-index", Some(P)),
            ("overflow-end", Some(P)),
        ] {
            let dir = Directory::new();
            let quota = ROOM.quota(&dir.0);
            let mut staged = object
                .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
                .unwrap();
            object.stage(&mut staged, 0);
            object.stage(&mut staged, 2 * P);
            drop((staged, quota));
            let scope = object.scope(&dir.0);
            let first = range_path(&scope, 0);
            let tail = range_path(&scope, 2);
            match damage {
                "corrupt-range" => write_at(&scope.join("data"), &[255], 0, true),
                "false-local-digest" => {
                    let bytes = vec![255; PART_BYTES];
                    write_at(&scope.join("data"), &bytes, 0, true);
                    write_at(&first, &Sha256::digest(bytes), 20, true);
                }
                "false-total" => write_at(&first, &(TOTAL + 1).to_le_bytes(), 8, true),
                "missing-file" => fs::remove_file(scope.join("data")).unwrap(),
                "commitment-unavailable" => {}
                "wrong-index" => fs::rename(&tail, range_path(&scope, 1)).unwrap(),
                "detached-offset" => {
                    let middle = range_path(&scope, 1);
                    #[cfg(unix)]
                    fs::copy(&first, &middle).unwrap();
                    #[cfg(windows)]
                    write_new(&middle, &fs::read(&first).unwrap(), true);
                    write_at(&middle, &P.to_le_bytes(), 0, true);
                    write_at(&scope.join("data"), object.payload(0), P, true);
                }
                "overflow-index" => fs::rename(&tail, range_path(&scope, u64::MAX)).unwrap(),
                "overflow-end" => {
                    let offset = u64::MAX - (P - 1);
                    write_at(&tail, &offset.to_le_bytes(), 0, true);
                    write_at(&tail, &(P as u32).to_le_bytes(), 16, true);
                    fs::rename(&tail, range_path(&scope, offset / P)).unwrap();
                }
                _ => unreachable!(),
            }
            let quota = ROOM.quota(&dir.0);
            let mut staged = object
                .open_with(&quota, FIRST, Some(TOTAL), &mut { TOTAL }, |get, total| {
                    Ok((damage != "commitment-unavailable" || get.offset != 0)
                        .then(|| object.commitment(get, total))
                        .flatten())
                })
                .unwrap();
            check_hole(&staged, missing);
            error(
                staged.request_recovery(GENERATION, TOTAL),
                ErrorKind::InvalidData,
                "invalid value for part offset",
            );
            while let Some(offset) = staged.missing() {
                object.stage(&mut staged, offset);
            }
            let target = dir.0.join("finished");
            staged.install(&target, digest).unwrap();
            check_published(&target, &object);
            assert_eq!(quota.reserved(), 0);
        }

        let dir = Directory::new();
        let quota = ROOM.quota(&dir.0);
        let mut staged = object
            .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
            .unwrap();
        object.stage(&mut staged, 0);
        drop(staged);
        let retained = quota.reserved();
        let result = object.open_with(&quota, FIRST, Some(TOTAL), &mut { TOTAL }, |_, _| {
            Err(io::Error::new(
                ErrorKind::WouldBlock,
                "detached commitment pending",
            ))
        });
        error(result, ErrorKind::WouldBlock, "detached commitment pending");
        assert_eq!(quota.reserved(), retained);
        let staged = object
            .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
            .unwrap();
        check_hole(&staged, Some(P));
        staged.discard().unwrap();
    }

    fn alignment_and_eof() {
        let object = Object::new(TOTAL, 17);
        let dir = Directory::new();
        let quota = ROOM.quota(&dir.0);
        let mut staged = object
            .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
            .unwrap();
        for start in [0, P, 2 * P, TOTAL] {
            for offset in [start.checked_sub(1), Some(start), Some(start + 1)]
                .into_iter()
                .flatten()
            {
                let allowed = offset < TOTAL && offset.is_multiple_of(P);
                let observed = staged.request_recovery(GENERATION, offset);
                assert_eq!(observed.is_ok(), allowed, "offset {offset}");
                if let Ok(get) = observed {
                    staged.cancel_recovery(GENERATION, get).unwrap();
                }
            }
        }
        for (offset, sizes) in [(0, [P - 1, P, P + 1]), (2 * P, [16, 17, 18])] {
            for size in sizes {
                let get = staged.request_recovery(GENERATION, offset).unwrap();
                let mut bytes = object.payload(offset).to_vec();
                bytes.resize(size as usize, 0);
                let observed = Part::new(bytes).map(|part| SidecarMessage::FetchResult {
                    route: object.hello.route,
                    peer: FIRST,
                    data: Data {
                        get,
                        total: TOTAL,
                        content: Some(part),
                    },
                });
                match observed {
                    Ok(reply) => {
                        let received = staged.accept_recovery(
                            GENERATION,
                            get,
                            reply,
                            &mut { TOTAL },
                            |get, total| Ok(object.commitment(get, total)),
                        );
                        assert_eq!(
                            received.is_ok(),
                            size == u64::from(get.length),
                            "{offset}/{size}"
                        );
                        if let Err(err) = received {
                            assert_eq!(err.kind(), ErrorKind::InvalidData);
                        }
                    }
                    Err(_) => {
                        assert_eq!(size, P + 1);
                        staged.cancel_recovery(GENERATION, get).unwrap();
                    }
                }
            }
        }
        check_hole(&staged, Some(P));
        let target = dir.0.join("pending");
        error(
            staged.install(&target, |_| unreachable!()),
            ErrorKind::WouldBlock,
            "incomplete download",
        );
        assert!(!target.exists());
        drop(quota);

        let scope = object.scope(&dir.0);
        let tail = range_path(&scope, 2);
        let correct = fs::read(&tail).unwrap();
        for size in [correct.len() - 1, correct.len(), correct.len() + 1] {
            let mut modified = correct.clone();
            modified.resize(size, 0);
            fs::write(&tail, modified).unwrap();
            let quota = ROOM.quota(&dir.0);
            let mut staged = object
                .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
                .unwrap();
            check_hole(&staged, Some(P));
            object.stage(&mut staged, P);
            check_hole(&staged, (size != correct.len()).then_some(2 * P));
            if size != correct.len() {
                object.stage(&mut staged, 2 * P);
            }
            drop((staged, quota));
            fs::remove_file(range_path(&scope, 1)).unwrap();
        }

        for length in [TOTAL - 1, TOTAL, TOTAL + 1] {
            let quota = ROOM.quota(&dir.0);
            let mut staged = object
                .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
                .unwrap();
            for offset in [0, 2 * P, P] {
                object.stage(&mut staged, offset);
            }
            let path = scope.join("data");
            let target = dir.0.join(format!("eof-{length}"));
            #[cfg(windows)]
            {
                use nacre_host::windows::files::is_sharing_violation;

                let blocked = OpenOptions::new().write(true).open(&path).unwrap_err();
                assert!(is_sharing_violation(&blocked), "{blocked}");
                drop(staged);
            }
            OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(length)
                .unwrap();
            #[cfg(windows)]
            {
                let mut reopened = object
                    .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
                    .unwrap();
                check_hole(&reopened, (length < TOTAL).then_some(2 * P));
                if length < TOTAL {
                    object.stage(&mut reopened, 2 * P);
                }
                assert_eq!(fs::metadata(&path).unwrap().len(), TOTAL);
                reopened.install(&target, digest).unwrap();
                check_published(&target, &object);
                assert_eq!(quota.reserved(), 0);
            }
            #[cfg(unix)]
            {
                let observed = staged.install(&target, digest);
                assert_eq!(
                    observed.is_ok(),
                    length == TOTAL,
                    "EOF {length}: {observed:?}"
                );
                if length == TOTAL {
                    check_published(&target, &object);
                } else {
                    error(observed, ErrorKind::InvalidData, "staged length");
                    assert!(!target.exists());
                    quota.discard_recovery(KIND, object.id).unwrap();
                }
                assert_eq!(quota.reserved(), 0);
            }
        }

        for total in [P - 1, P, P + 1] {
            let object = Object::new(total, 31);
            let mut work = total;
            let quota = ROOM.quota(&dir.0);
            let mut staged = object.open(&quota, FIRST, None, &mut work).unwrap();
            assert!(staged.request_recovery(GENERATION, P).is_err());
            let get = staged.request_recovery(GENERATION, 0).unwrap();
            assert_eq!(u64::from(get.length), P);
            let absent = SidecarMessage::FetchResult {
                route: object.hello.route,
                peer: FIRST,
                data: Data {
                    get,
                    total: 0,
                    content: None,
                },
            };
            staged
                .accept_recovery(GENERATION, get, absent, &mut work, |_, _| unreachable!())
                .unwrap();
            check_hole(&staged, Some(0));
            let get = staged.request_recovery(GENERATION, 0).unwrap();
            staged
                .accept_recovery(
                    GENERATION,
                    get,
                    object.reply(FIRST, get, object.payload(0), total),
                    &mut work,
                    |canonical, len| {
                        assert_eq!(u64::from(canonical.length), total.min(P));
                        Ok(object.commitment(canonical, len))
                    },
                )
                .unwrap();
            assert_eq!(work, total - total.min(P));
            drop((staged, quota));

            let quota = ROOM.quota(&dir.0);
            let mut work = total;
            let mut staged = object.open(&quota, FIRST, None, &mut work).unwrap();
            assert_eq!(work, total - total.min(P));
            check_hole(&staged, (total > P).then_some(P));
            if total > P {
                let get = staged.request_recovery(GENERATION, P).unwrap();
                error(
                    staged.accept_recovery(
                        GENERATION,
                        get,
                        object.reply(FIRST, get, &[0], total + 1),
                        &mut work,
                        |_, _| unreachable!(),
                    ),
                    ErrorKind::InvalidData,
                    "invalid value for data range",
                );
                object.stage(&mut staged, P);
            }
            staged.discard().unwrap();
            assert_eq!(quota.reserved(), 0);
        }
    }

    fn budget_triples() {
        let dir = Directory::new();
        let object = Object::new(TOTAL, 17);
        let scope = object.scope(&dir.0);
        let quota = ROOM.quota(&dir.0);
        let mut staged = object
            .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
            .unwrap();
        let header = fs::metadata(scope.join("scope")).unwrap().len();
        object.stage(&mut staged, 0);
        object.stage(&mut staged, 2 * P);
        let record = fs::metadata(range_path(&scope, 0)).unwrap().len();
        let demand = quota.reserved();
        assert_eq!(demand, TOTAL + header + 2 * record);
        println!("retained disk {demand}, scope {header}, one range record {record}");
        drop((staged, quota));

        for allowance in [demand - 1, demand, demand + 1] {
            let quota = Limits {
                disk: allowance,
                ..ROOM
            }
            .quota(&dir.0);
            assert_eq!(quota.reserved(), demand);
            let result = object.open(&quota, FIRST, Some(TOTAL), &mut { TOTAL });
            if allowance < demand {
                error(result, ErrorKind::WouldBlock, "staging disk quota");
            } else {
                check_hole(&result.unwrap(), Some(P));
            }
            assert_eq!(quota.reserved(), demand);
        }
        let work = P + 17;
        println!("first range and tail verification demand {work}");
        for allowance in [work - 1, work, work + 1] {
            let quota = ROOM.quota(&dir.0);
            let mut remaining = allowance;
            let result = object.open(&quota, FIRST, Some(TOTAL), &mut remaining);
            if allowance < work {
                error(result, ErrorKind::WouldBlock, "recovery verification bytes");
                assert!(remaining < allowance, "reached work must remain charged");
            } else {
                check_hole(&result.unwrap(), Some(P));
                assert_eq!(remaining, allowance - work);
            }
        }
        for demand in [1, 2] {
            for allowance in [demand - 1, demand, demand + 1] {
                let dir = Directory::new();
                let quota = Limits {
                    ranges: allowance,
                    ..ROOM
                }
                .quota(&dir.0);
                let mut staged = object
                    .open(&quota, FIRST, Some(TOTAL), &mut { TOTAL })
                    .unwrap();
                for offset in [0, 2 * P].into_iter().take(demand as usize - 1) {
                    object.stage(&mut staged, offset);
                }
                let offset = if demand == 1 { 0 } else { 2 * P };
                let result =
                    object.accept(&mut staged, FIRST, GENERATION, offset, true, &mut { TOTAL });
                if allowance < demand {
                    error(result, ErrorKind::WouldBlock, "recovery range count");
                } else {
                    result.unwrap();
                }
                staged.discard().unwrap();
            }
        }
        let records = header + 2 * record;
        for allowance in [records - 1, records, records + 1] {
            let quota = Limits {
                records: allowance,
                ..ROOM
            }
            .quota(&dir.0);
            let result = object.open(&quota, FIRST, Some(TOTAL), &mut { TOTAL });
            if allowance < records {
                error(result, ErrorKind::WouldBlock, "recovery record bytes");
            } else {
                check_hole(&result.unwrap(), Some(P));
            }
        }
        let quota = ROOM.quota(&dir.0);
        quota.discard_recovery(KIND, object.id).unwrap();
        assert_eq!(quota.reserved(), 0);
        drop(quota);

        let other = Object::new(19, 19);
        let small = Object::new(17, 17);
        for (outstanding, pending, message) in [
            (0, 36, Some("recovery outstanding requests")),
            (1, 36, Some("recovery outstanding requests")),
            (2, 36, None),
            (3, 36, None),
            (2, 35, Some("recovery pending bytes")),
            (2, 37, None),
        ] {
            let quota = Limits {
                outstanding,
                pending,
                ..ROOM
            }
            .quota(&dir.0);
            let mut a = small.open(&quota, FIRST, Some(17), &mut 17).unwrap();
            let mut b = other.open(&quota, SECOND, Some(19), &mut 19).unwrap();
            let first = a.request_recovery(GENERATION, 0);
            if outstanding == 0 {
                error(first, ErrorKind::WouldBlock, message.unwrap());
            } else {
                let first = first.unwrap();
                let result = b.request_recovery(GENERATION, 0);
                if let Some(message) = message {
                    error(result, ErrorKind::WouldBlock, message);
                } else {
                    b.cancel_recovery(GENERATION, result.unwrap()).unwrap();
                }
                a.cancel_recovery(GENERATION, first).unwrap();
                other.stage_with_peer(&mut b, SECOND);
            }
            a.discard().unwrap();
            b.discard().unwrap();
            assert_eq!(quota.reserved(), 0);
        }

        for (demand, reason) in [
            (2 * (header + record), "recovery record bytes"),
            (2, "recovery range count"),
            (17 + 19 + 2 * (header + record), "staging disk quota"),
        ] {
            for allowance in [demand - 1, demand, demand + 1] {
                let quota = match reason {
                    "recovery record bytes" => Limits {
                        records: allowance,
                        ..ROOM
                    },
                    "recovery range count" => Limits {
                        ranges: allowance,
                        ..ROOM
                    },
                    _ => Limits {
                        disk: allowance,
                        ..ROOM
                    },
                }
                .quota(&dir.0);
                let mut a = small.open(&quota, FIRST, Some(17), &mut 17).unwrap();
                let mut b = other.open(&quota, FIRST, Some(19), &mut 19).unwrap();
                small.stage(&mut a, 0);
                let accepted = other.accept(&mut b, FIRST, GENERATION, 0, true, &mut 19);
                if allowance < demand {
                    error(accepted, ErrorKind::WouldBlock, reason);
                } else {
                    accepted.unwrap();
                }
                b.discard().unwrap();
                a.discard().unwrap();
            }
        }
        for allowance in [35, 36, 37] {
            let quota = ROOM.quota(&dir.0);
            let mut work = allowance;
            let mut a = small.open(&quota, FIRST, Some(17), &mut work).unwrap();
            let mut b = other.open(&quota, FIRST, Some(19), &mut work).unwrap();
            small
                .accept(&mut a, FIRST, GENERATION, 0, true, &mut work)
                .unwrap();
            let result = other.accept(&mut b, FIRST, GENERATION, 0, true, &mut work);
            if allowance < 36 {
                error(result, ErrorKind::WouldBlock, "recovery verification bytes");
                check_hole(&b, Some(0));
                assert_eq!(work, allowance - 17);
                work += 1;
                other
                    .accept(&mut b, FIRST, GENERATION, 0, true, &mut work)
                    .unwrap();
            } else {
                result.unwrap();
                assert_eq!(work, allowance - 36);
            }
            check_hole(&b, None);
            a.discard().unwrap();
            b.discard().unwrap();
        }
    }

    fn unverified_length_and_record_retry() {
        let dir = Directory::new();
        let object = Object::new(TOTAL, 17);
        let quota = ROOM.quota(&dir.0);
        let mut staged = object.open(&quota, FIRST, None, &mut 0).unwrap();
        let get = staged.request_recovery(GENERATION, 0).unwrap();
        let claimed = object.reply(FIRST, get, object.payload(0), TOTAL + 1);
        staged
            .accept_recovery(GENERATION, get, claimed, &mut 0, |get, total| {
                Ok(object.commitment(get, total))
            })
            .unwrap();
        check_hole(&staged, Some(P));
        drop((staged, quota));

        let quota = ROOM.quota(&dir.0);
        let mut staged = object.open(&quota, FIRST, None, &mut 0).unwrap();
        check_hole(&staged, Some(0));
        assert!(staged.request_recovery(GENERATION, P).is_err());
        assert_eq!(
            fs::metadata(object.scope(&dir.0).join("data"))
                .unwrap()
                .len(),
            0
        );
        staged.discard().unwrap();

        let mut staged = object.open(&quota, FIRST, Some(TOTAL), &mut 0).unwrap();
        let blocked_record = range_path(&object.scope(&dir.0), 0);
        fs::create_dir(&blocked_record).unwrap();
        let result = object.accept(&mut staged, FIRST, GENERATION, 0, true, &mut { P });
        error(
            result,
            ErrorKind::InvalidData,
            "recovery path is not a regular file",
        );
        check_hole(&staged, Some(0));
        let charged = quota.reserved();
        fs::remove_dir(blocked_record).unwrap();
        object.stage(&mut staged, 0);
        assert_eq!(quota.reserved(), charged);
        staged.discard().unwrap();
        assert_eq!(quota.reserved(), 0);
        drop(quota);

        let larger = Object::new(5 * P + 17, 91);
        let limits = Limits { ranges: 5, ..ROOM };
        #[cfg(unix)]
        let quota = limits.quota(&dir.0.join("."));
        #[cfg(windows)]
        let quota = limits.quota(&dir.0);
        let mut staged = larger
            .open(&quota, FIRST, Some(larger.length()), &mut 0)
            .unwrap();
        for offset in (0..5).map(|index| index * P) {
            larger.stage(&mut staged, offset);
        }
        error(
            larger.accept(&mut staged, FIRST, GENERATION, 5 * P, true, &mut 17),
            ErrorKind::WouldBlock,
            "recovery range count",
        );
        drop((staged, quota));
        let quota = Limits { ranges: 6, ..ROOM }.quota(&dir.0);
        let mut staged = larger
            .open(&quota, FIRST, Some(larger.length()), &mut { 5 * P })
            .unwrap();
        check_hole(&staged, Some(5 * P));
        larger.stage(&mut staged, 5 * P);
        let target = dir.0.join("larger");
        staged.install(&target, digest).unwrap();
        check_published(&target, &larger);
        assert_eq!(quota.reserved(), 0);
    }

    impl Object {
        fn stage_with_peer(&self, staged: &mut StagedDownload, peer: Hash) {
            self.accept(staged, peer, GENERATION, 0, true, &mut self.length())
                .unwrap();
        }
    }

    fn overflow_and_cleanup() {
        let dir = Directory::new();
        let quota = Limits {
            disk: u64::MAX,
            ..ROOM
        }
        .quota(&dir.0);
        let object = Object::new(17, 17);
        let synthetic = |length| object.open(&quota, FIRST, Some(length), &mut 0);
        let max_file = i64::MAX as u64;
        for length in [max_file - 1, max_file, max_file + 1] {
            let result = synthetic(length);
            if length <= max_file {
                #[cfg(windows)]
                assert_eq!(result.err().unwrap().kind(), ErrorKind::StorageFull);
                #[cfg(unix)]
                {
                    let staged = result.unwrap();
                    assert!(quota.reserved() >= length);
                    assert_eq!(
                        fs::metadata(object.scope(&dir.0).join("data"))
                            .unwrap()
                            .len(),
                        0
                    );
                    staged.discard().unwrap();
                }
            } else {
                error(result, ErrorKind::InvalidData, "recovery file offset");
            }
        }
        #[cfg(unix)]
        {
            let legacy = StagedDownload::new(
                Arc::clone(&quota),
                object.hello.route,
                FIRST,
                KIND,
                [8; 32],
                Some(u64::MAX),
                u64::MAX,
            )
            .unwrap();
            error(
                synthetic(17),
                ErrorKind::WouldBlock,
                "recovery accounting overflow",
            );
            assert_eq!(quota.reserved(), u64::MAX);
            drop(legacy);
        }

        let scope = object.scope(&dir.0);
        let unrelated = dir.0.join(".nacre-stage-not-ours");
        fs::write(&unrelated, b"preserve").unwrap();
        let mut staged = synthetic(17).unwrap();
        object.stage(&mut staged, 0);
        let installed = dir.0.join("existing");
        write_new(&installed, &[0; 17], true);
        error(
            staged.install(&installed, digest),
            ErrorKind::InvalidData,
            "staged owner check",
        );
        assert_eq!(fs::read(&installed).unwrap(), [0; 17]);
        drop(quota);

        let quota = ROOM.quota(&dir.0);
        let sentinel = scope.join("unrelated");
        fs::write(&sentinel, b"preserve").unwrap();
        error(
            quota.discard_recovery(KIND, object.id),
            ErrorKind::DirectoryNotEmpty,
            &fs::remove_dir(&scope).unwrap_err().to_string(),
        );
        assert_eq!(fs::read(&sentinel).unwrap(), b"preserve");
        assert_eq!(fs::read(&unrelated).unwrap(), b"preserve");
        assert_eq!(quota.reserved(), 0);
        fs::remove_file(sentinel).unwrap();
        quota.discard_recovery(KIND, object.id).unwrap();
        assert!(!scope.exists());
    }

    #[cfg(windows)]
    fn windows_capacity_refusal_preserves_unknown_length() {
        let dir = Directory::new();
        let quota = Limits {
            disk: u64::MAX,
            ..ROOM
        }
        .quota(&dir.0);
        let object = Object::new(17, 17);
        let maximum = i64::MAX as u64;
        let download =
            Download::new(object.hello.route, FIRST, KIND, object.id, None, maximum).unwrap();
        let mut staged = StagedDownload::open_recovery(
            Arc::clone(&quota),
            &object.hello,
            object.anchor,
            download,
            GENERATION,
            &mut 0,
            |_, _| unreachable!(),
        )
        .unwrap();
        let retained = quota.reserved();
        let get = staged.request_recovery(GENERATION, 0).unwrap();
        let reply = object.reply(FIRST, get, &vec![7; PART_BYTES], maximum);
        let refused = staged.accept_recovery(GENERATION, get, reply, &mut 0, |_, _| Ok(None));
        assert_eq!(refused.unwrap_err().kind(), ErrorKind::StorageFull);
        assert_eq!(quota.reserved(), retained);
        check_hole(&staged, Some(0));

        object.stage(&mut staged, 0);
        let target = dir.0.join("after-capacity-refusal");
        staged.install(&target, digest).unwrap();
        check_published(&target, &object);
        assert_eq!(quota.reserved(), 0);
    }

    pub(super) fn run() {
        if let Some(cut) = std::env::var_os("NACRE_B27A_CUT") {
            let root = PathBuf::from(std::env::var_os("NACRE_B27A_ROOT").unwrap());
            process_cut(&root, cut.to_str().unwrap());
        }
        crash_replay();
        println!("checking child generations and source changes");
        generations_and_sources();
        println!("checking record and data corruption");
        damaged_records();
        println!("checking range alignment and exact EOF");
        alignment_and_eof();
        println!("checking claims that lack a commitment and failed record writes");
        unverified_length_and_record_retry();
        println!("checking shared reservations and verification work");
        budget_triples();
        println!("checking arithmetic and abandoned staging");
        overflow_and_cleanup();
        #[cfg(windows)]
        windows_capacity_refusal_preserves_unknown_length();
    }
}

#[test]
fn pilot_resume_authenticated_holes() {
    recovery::run();
}
