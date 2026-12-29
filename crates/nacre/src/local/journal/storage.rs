//! Storage operations shared by the local journal and job stores.

use std::io;

#[cfg(unix)]
pub(in crate::local) use unix::*;
#[cfg(windows)]
pub(in crate::local) use windows::*;

#[cfg(unix)]
mod unix {
    use std::{fs::File, io};

    use rustix::fs::{self, AtFlags, Mode, OFlags};

    use crate::local::{private, roots::FILE_FLAGS};

    pub(in crate::local) type Directory = File;
    pub(in crate::local) type PrivateFile = File;

    pub(in crate::local) fn sync_dir(dir: &Directory) -> io::Result<()> {
        dir.sync_all()
    }

    pub(in crate::local) fn open_dir(
        parent: &Directory,
        name: &str,
        create: bool,
    ) -> io::Result<Option<Directory>> {
        if create {
            match fs::mkdirat(parent, name, Mode::RWXU) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let file = match fs::openat(
            parent,
            name,
            FILE_FLAGS | OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        private::check_directory(&file)?;
        Ok(Some(file))
    }

    pub(in crate::local) fn remove(dir: &Directory, name: &str) -> io::Result<()> {
        fs::unlinkat(dir, name, AtFlags::empty()).map_err(Into::into)
    }

    pub(in crate::local) fn visit_names<E: From<io::Error>>(
        dir: &Directory,
        mut visit: impl FnMut(Option<&str>) -> Result<(), E>,
    ) -> Result<(), E> {
        for entry in fs::Dir::read_from(dir).map_err(io::Error::from)? {
            let entry = entry.map_err(io::Error::from)?;
            let name = entry.file_name();
            if !matches!(name.to_bytes(), b"." | b"..") {
                visit(name.to_str().ok())?;
            }
        }
        Ok(())
    }

    pub(in crate::local) fn file_len(file: &PrivateFile) -> io::Result<u64> {
        Ok(file.metadata()?.len())
    }

    pub(in crate::local) use nacre_store::filesystem_space as disk_space;
}

pub(in crate::local) fn remove_if_present(dir: &Directory, name: &str) -> io::Result<()> {
    match remove(dir, name) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        fs::{File, OpenOptions},
        io::{self, Read, Seek, SeekFrom, Write},
        os::windows::{fs::OpenOptionsExt, io::AsHandle},
    };

    use nacre_host::{
        publish::sync_directory,
        windows::{
            capacity::DiskBudget,
            commit::{Barrier, Stage},
            files::{Name, PinnedFile, ReaderShare, Stamp, sharing_as_would_block, stamp},
            lease::{Lease, Mode},
            offset::checked_end,
        },
    };

    pub(in crate::local) use nacre_host::windows::files::Directory;

    #[allow(unsafe_code)]
    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub(in crate::local) fn GetSecurityInfo(
            handle: *mut c_void,
            object: i32,
            requested: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            descriptor: *mut *mut c_void,
        ) -> u32;
        pub(in crate::local) fn GetAce(
            acl: *const c_void,
            index: u32,
            ace: *mut *mut c_void,
        ) -> i32;
    }

    pub(in crate::local) fn writer(dir: &Directory, name: &str) -> io::Result<Lease> {
        Lease::try_acquire(dir, &Name::text(name)?, Mode::Exclusive)
            .map_err(sharing_as_would_block)?
            .ok_or(io::ErrorKind::WouldBlock.into())
    }

    pub(in crate::local) fn publication_lease(dir: &Directory) -> io::Result<Lease> {
        Lease::try_acquire_writer(dir)
            .map_err(sharing_as_would_block)?
            .ok_or(io::ErrorKind::WouldBlock.into())
    }

    pub(in crate::local) fn sync_dir(dir: &Directory) -> io::Result<()> {
        sync_directory(dir).map(drop).map_err(|error| {
            if matches!(error.raw_os_error(), Some(1 | 6 | 50 | 87 | 120)) {
                io::Error::new(io::ErrorKind::Unsupported, error)
            } else {
                error
            }
        })
    }

    pub(in crate::local) fn open_dir(
        dir: &Directory,
        name: &str,
        create: bool,
    ) -> io::Result<Option<Directory>> {
        let name = Name::text(name)?;
        match dir.open_private_child(&name) {
            Ok(dir) => Ok(Some(dir)),
            Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
                match dir.create_private_child(&name) {
                    Ok(dir) => Ok(Some(dir)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        dir.open_private_child(&name).map(Some)
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(in crate::local) fn remove(dir: &Directory, name: &str) -> io::Result<()> {
        let name = Name::text(name)?;
        let checked = dir
            .open_read(&name, ReaderShare::Replaceable)
            .map_err(sharing_as_would_block)?;
        let evidence = checked.stamp()?.require_single_link()?;
        drop(checked);
        dir.remove_matching_entry(&name, evidence)
            .map_err(sharing_as_would_block)
    }

    pub(in crate::local) fn visit_names<E: From<io::Error>>(
        dir: &Directory,
        mut visit: impl FnMut(Option<&str>) -> Result<(), E>,
    ) -> Result<(), E> {
        let mut failure = None;
        let result = dir.entries(|entry| {
            visit(entry.name.to_str()).map_err(|error| {
                failure = Some(error);
                io::ErrorKind::Interrupted.into()
            })
        });
        failure.map_or_else(|| result.map_err(E::from), Err)
    }

    pub(in crate::local) fn is_stage(name: &str) -> bool {
        name.strip_prefix("stage-").is_some_and(|suffix| {
            suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
    }

    pub(in crate::local) fn clear_stages(dir: &Directory) -> io::Result<()> {
        // Delete after enumeration so removals never shift its cursor.
        let mut names = Vec::new();
        visit_names(dir, |name| -> io::Result<()> {
            if let Some(name) = name.filter(|name| is_stage(name)) {
                names
                    .try_reserve(1)
                    .map_err(|_| io::ErrorKind::OutOfMemory)?;
                names.push(name.to_owned());
            }
            Ok(())
        })?;
        for name in names {
            super::remove_if_present(dir, &name)?;
        }
        Ok(())
    }

    pub(in crate::local) struct DiskSpace {
        pub allocation_block: u128,
        pub available_bytes: u128,
        pub free_inodes: Option<u64>,
    }

    pub(in crate::local) fn disk_space(dir: &Directory) -> io::Result<DiskSpace> {
        let disk = DiskBudget::new(dir.handle().try_clone_to_owned()?)?.measure()?;
        Ok(DiskSpace {
            allocation_block: u128::from(disk.allocation_unit.get()),
            available_bytes: u128::from(disk.available_bytes.min(disk.volume_free_bytes)),
            free_inodes: None,
        })
    }

    pub(in crate::local) struct PrivateFile {
        file: PinnedFile,
        cursor: u64,
    }

    impl std::fmt::Debug for PrivateFile {
        fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            out.debug_struct("PrivateFile")
                .field("identity", &self.file.identity())
                .finish_non_exhaustive()
        }
    }

    impl PrivateFile {
        pub(in crate::local) fn open(
            dir: &Directory,
            name: &str,
            share: ReaderShare,
        ) -> io::Result<Self> {
            dir.open_read(&Name::text(name)?, share)
                .map(Self::from_handle)
                .map_err(sharing_as_would_block)
        }

        pub(in crate::local) fn mutable(dir: &Directory, name: &str) -> io::Result<Self> {
            dir.open_mutable(&Name::text(name)?)
                .map(Self::from_handle)
                .map_err(sharing_as_would_block)
        }

        pub(in crate::local) fn from_handle(file: PinnedFile) -> Self {
            Self { file, cursor: 0 }
        }

        pub(in crate::local) fn stamp(&self) -> io::Result<Stamp> {
            self.file.stamp()
        }

        pub(in crate::local) fn snapshot(&self) -> SelfRead<'_> {
            SelfRead {
                file: self,
                cursor: 0,
            }
        }

        pub(in crate::local) fn read_exact_at(&self, bytes: &mut [u8], at: u64) -> io::Result<()> {
            self.file.io().read_exact_at(at, bytes).map_err(Into::into)
        }

        pub(in crate::local) fn sync_all(&self) -> io::Result<()> {
            self.file.io().flush()
        }

        pub(in crate::local) fn set_len(&self, len: u64) -> io::Result<()> {
            self.file.io().set_len(len)
        }

        // The host file layer checks the owner and validates the DACL as
        // mutable or sealed. Confirm that the checked ACL grants no data
        // writes. Opening for READ_CONTROL does not conflict with the
        // already-pinned readers.
        pub(in crate::local) fn require_sealed(
            &self,
            dir: &Directory,
            name: &str,
        ) -> io::Result<()> {
            let evidence = self.stamp()?.require_single_link()?;
            let name = Name::text(name)?;
            dir.with_native_path(|path| {
                let file = open_attributes(
                    path.join(name.to_os_string()),
                    READ_CONTROL | READ_ATTRIBUTES,
                )?;
                if file_stamp(&file)? != evidence {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                check_no_write_ace(&file)
            })?;
            if dir.verify_name(&name, evidence.identity)? != evidence || self.stamp()? != evidence {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(())
        }
    }

    pub(in crate::local) fn file_len(file: &PrivateFile) -> io::Result<u64> {
        Ok(file.stamp()?.length)
    }

    fn read_at(file: &PrivateFile, cursor: &mut u64, buf: &mut [u8]) -> io::Result<usize> {
        let len = (file_len(file)?.saturating_sub(*cursor)).min(buf.len() as u64) as usize;
        file.read_exact_at(&mut buf[..len], *cursor)?;
        *cursor += len as u64;
        Ok(len)
    }

    impl Read for PrivateFile {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut cursor = self.cursor;
            let len = read_at(self, &mut cursor, buf)?;
            self.cursor = cursor;
            Ok(len)
        }
    }

    impl Seek for PrivateFile {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.cursor = seek(self.cursor, || file_len(self), pos)?;
            Ok(self.cursor)
        }
    }

    impl Write for PrivateFile {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.file.io().write_all_at(self.cursor, buf)?;
            self.cursor += buf.len() as u64;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    pub(in crate::local) struct SelfRead<'a> {
        file: &'a PrivateFile,
        cursor: u64,
    }

    impl Read for SelfRead<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            read_at(self.file, &mut self.cursor, buf)
        }
    }

    impl Seek for SelfRead<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.cursor = seek(self.cursor, || file_len(self.file), pos)?;
            Ok(self.cursor)
        }
    }

    fn seek(cursor: u64, len: impl FnOnce() -> io::Result<u64>, pos: SeekFrom) -> io::Result<u64> {
        let at = match pos {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::Current(delta) => cursor.checked_add_signed(delta),
            SeekFrom::End(delta) => len()?.checked_add_signed(delta),
        };
        checked_end(at.ok_or(io::ErrorKind::InvalidInput)?, 0)
    }

    pub(in crate::local) struct StageWriter<'a, 'dir> {
        stage: &'a Stage<'dir>,
        cursor: u64,
    }

    impl<'a, 'dir> StageWriter<'a, 'dir> {
        pub(in crate::local) fn new(stage: &'a Stage<'dir>) -> Self {
            Self { stage, cursor: 0 }
        }
    }

    impl Write for StageWriter<'_, '_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stage.write_at(self.cursor, buf)?;
            self.cursor += buf.len() as u64;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for StageWriter<'_, '_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.cursor = seek(self.cursor, || self.stage.file()?.length(), pos)?;
            Ok(self.cursor)
        }
    }

    pub(in crate::local) fn replace(
        dir: &Directory,
        name: &str,
        input: &[u8],
        hook: &mut impl FnMut(Barrier) -> io::Result<()>,
    ) -> io::Result<()> {
        let lease = publication_lease(dir)?;
        let name = Name::text(name)?;
        let previous = dir.probe(&name)?;
        let mut stage = Stage::create(dir)?;
        stage.write_at(0, input)?;
        match previous {
            Some(previous) => stage.replace(dir, &name, previous.identity, &lease, hook),
            None => stage.publish_new(dir, &name, hook),
        }
        .map_err(io::Error::from)?;
        sync_dir(dir)
    }

    pub(in crate::local) fn file_stamp(file: &File) -> io::Result<Stamp> {
        stamp(file.as_handle())
    }

    const READ_CONTROL: u32 = 0x0002_0000;
    const DELETE: u32 = 0x0001_0000;
    const READ_ATTRIBUTES: u32 = 0x0080;

    fn open_attributes(path: std::path::PathBuf, access: u32) -> io::Result<File> {
        const SHARE_ALL: u32 = 0x0007;
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        OpenOptions::new()
            .access_mode(access)
            .share_mode(SHARE_ALL)
            .custom_flags(OPEN_REPARSE_POINT)
            .open(path)
            .map_err(sharing_as_would_block)
    }

    #[allow(unsafe_code)]
    fn check_no_write_ace(file: &File) -> io::Result<()> {
        use std::{os::windows::io::AsRawHandle, ptr::null_mut};

        #[repr(C)]
        struct Acl {
            revision: u8,
            reserved: u8,
            size: u16,
            count: u16,
            reserved2: u16,
        }

        #[repr(C)]
        struct Ace {
            kind: u8,
            flags: u8,
            size: u16,
            mask: u32,
        }

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LocalFree(handle: *mut c_void) -> *mut c_void;
        }

        struct Descriptor(*mut c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                // SAFETY: GetSecurityInfo allocated the live descriptor.
                unsafe { LocalFree(self.0) };
            }
        }

        let mut descriptor = null_mut();
        let mut acl = null_mut();
        // SAFETY: The file handle and output pointers are live.
        let result = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                1,
                4,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let _descriptor = Descriptor(descriptor);
        // SAFETY: On success, the optional ACL is part of the descriptor.
        let header =
            unsafe { acl.cast::<Acl>().as_ref() }.ok_or(io::ErrorKind::PermissionDenied)?;
        for index in 0..u32::from(header.count) {
            let mut raw = null_mut();
            // SAFETY: The ACL and writable out pointer are live.
            if unsafe { GetAce(acl, index, &mut raw) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let ace = raw.cast::<Ace>();
            // SAFETY: Every ACE has the common four-byte header. Check its
            // size and kind before loading the four-byte allow mask.
            let (kind, size) = unsafe {
                (
                    (*ace.cast::<u8>()),
                    ace.cast::<u8>().add(2).cast::<u16>().read_unaligned(),
                )
            };
            const DATA_WRITE: u32 = 0x0002 | 0x0004 | 0x4000_0000 | 0x1000_0000;
            if kind != 0
                || usize::from(size) < size_of::<Ace>()
                || unsafe { std::ptr::addr_of!((*ace).mask).read_unaligned() } & DATA_WRITE != 0
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        if header.count == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(in crate::local) fn move_file(
        source: &Directory,
        destination: &Directory,
        name: &str,
        new_name: &str,
    ) -> io::Result<()> {
        use std::{
            ffi::c_void,
            os::windows::{ffi::OsStrExt, io::AsRawHandle},
        };

        #[repr(C)]
        struct Rename {
            replace: u8,
            root: *mut c_void,
            name_bytes: u32,
            name: [u16; 1],
        }

        #[repr(C)]
        struct IoStatus {
            status: usize,
            information: usize,
        }

        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtSetInformationFile(
                handle: *mut c_void,
                status: *mut IoStatus,
                info: *const c_void,
                length: u32,
                class: u32,
            ) -> i32;
            fn RtlNtStatusToDosError(status: i32) -> u32;
        }

        if !source.same_volume(destination) {
            return Err(io::ErrorKind::CrossesDevices.into());
        }
        let name = Name::text(name)?;
        let new_name = Name::text(new_name)?;
        let evidence = source
            .probe(&name)?
            .ok_or(io::ErrorKind::NotFound)?
            .require_single_link()?;
        if evidence.directory {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Validate the source policy with a read-only pin before opening its
        // DELETE handle. The source and target names are checked components.
        let read = source.open_read(&name, ReaderShare::Replaceable)?;
        if read.stamp()? != evidence {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let file = source.with_native_path(|path| {
            open_attributes(path.join(name.to_os_string()), DELETE | READ_ATTRIBUTES)
        })?;
        if file_stamp(&file)? != evidence
            || source.verify_name(&name, evidence.identity)? != evidence
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        destination.revalidate()?;
        let native = new_name.to_os_string();
        let units: Vec<_> = native.encode_wide().collect();
        if units.len() > destination.max_component_units() {
            return Err(io::ErrorKind::InvalidFilename.into());
        }
        let bytes = size_of_val(units.as_slice());
        let length = size_of::<Rename>() + bytes;
        let mut buffer = vec![0_usize; length.div_ceil(size_of::<usize>())];
        let rename = buffer.as_mut_ptr().cast::<Rename>();
        let mut status = IoStatus {
            status: 0,
            information: 0,
        };
        // SAFETY: The record is allocated with pointer alignment and space
        // for its counted UTF-16 name. Both verified handles remain open.
        let result = unsafe {
            (*rename).root = destination.handle().as_raw_handle();
            (*rename).name_bytes = bytes as u32;
            let name = buffer
                .as_mut_ptr()
                .cast::<u8>()
                .add(std::mem::offset_of!(Rename, name));
            std::ptr::copy_nonoverlapping(units.as_ptr(), name.cast(), units.len());
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status,
                rename.cast(),
                length as u32,
                10,
            )
        };
        if result < 0 {
            // SAFETY: Convert the status returned by the native call.
            let source =
                io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(result) } as i32);
            return Err(match result as u32 {
                0xc000_0002 | 0xc000_0010 | 0xc000_00bb => {
                    io::Error::new(io::ErrorKind::Unsupported, source)
                }
                _ => sharing_as_would_block(source),
            });
        }
        destination
            .verify_name(&new_name, evidence.identity)?
            .require_single_link()?;
        Ok(())
    }
}

#[cfg(all(test, windows))]
pub(in crate::local) struct TestTree(pub std::path::PathBuf);

#[cfg(all(test, windows))]
impl TestTree {
    pub(in crate::local) fn new() -> Self {
        use nacre_host::windows::{files::Name, security::profile_dir};

        let parent = std::env::var_os("NACRE_TEST_STATE_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| profile_dir().expect("query Windows profile"));
        let directory = Directory::open(&parent).expect("open fixture parent");
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let name = format!("w18-{:032x}", u128::from_le_bytes(random));
        directory
            .create_private_child(&Name::text(&name).unwrap())
            .unwrap();
        Self(parent.join(name))
    }

    pub(in crate::local) fn root(&self) -> crate::local::roots::Root {
        crate::local::roots::Root::approve_data(self.0.to_str().unwrap()).unwrap()
    }
}

#[cfg(all(test, windows))]
impl Drop for TestTree {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0)
            && !std::thread::panicking()
        {
            panic!("remove Windows fixture: {error}");
        }
    }
}

#[cfg(all(test, windows))]
pub(in crate::local) fn kill_at_marker(command: &mut std::process::Command, expected: &str) {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
        sync::mpsc,
        time::Duration,
    };

    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let pipe = child.stdout.take().unwrap();
    let expected = expected.to_owned();
    let (found, marker) = mpsc::sync_channel(1);
    let output = std::thread::spawn(move || {
        for line in BufReader::new(pipe).lines() {
            let Ok(line) = line else { break };
            if line == expected {
                let _ = found.send(());
                break;
            }
        }
    });
    let observed = marker.recv_timeout(Duration::from_secs(30));
    let killed = child.kill();
    let status = child.wait().unwrap();
    output.join().unwrap();
    assert!(
        observed.is_ok(),
        "child did not reach its barrier: {status}"
    );
    assert!(
        killed.is_ok() && !status.success(),
        "child exited before it was killed: {status}"
    );
}

#[cfg(all(test, windows))]
pub(in crate::local) fn pause_for_kill(marker: &str) {
    use std::{io::Write, time::Duration};

    println!("{marker}");
    io::stdout().flush().unwrap();
    std::thread::sleep(Duration::from_secs(60));
    panic!("parent did not kill a child paused at {marker}");
}
