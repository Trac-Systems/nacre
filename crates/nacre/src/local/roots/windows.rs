//! Approved directory capabilities on a fixed local NTFS volume.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    iter::successors,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::AsHandle,
    },
    path::{Path, PathBuf},
    sync::Arc,
};

use nacre_host::windows::{
    files::{Directory, Name, Stamp, relative_names, sharing_as_would_block, stamp},
    pipe::RENDEZVOUS_FILE,
};

use super::{
    EXAM_DRAFTS_DIR, FOLLOW_DIR, JOURNAL_DIR, MINER_DIR, MODEL_PUBLICATIONS_DIR, OBJECTS_DIR,
    OBLIGATIONS_DIR, PRIVATE, SESSIONS_DIR, SIDECAR_DIR, WALLET_PENDING, denied, invalid_path,
    windows_child_units, windows_protocol_path,
};
use native::open_file;

#[derive(Clone)]
pub(crate) struct Root {
    node: Arc<Node>,
    data: Option<Directory>,
}

struct Node {
    directory: Directory,
    parent: Option<Arc<Self>>,
    // The volume prefix already contains the separator at the first step.
    child_prefix_units: usize,
    component: OsString,
}

impl Node {
    fn volume(drive: &Path) -> io::Result<Arc<Self>> {
        let directory = Directory::open(drive)?;
        let child_prefix_units = directory.with_native_path(|path| {
            let units = path.as_os_str().encode_wide().count();
            Ok(units + usize::from(path.as_os_str().encode_wide().last() != Some(92)))
        })?;
        Ok(Arc::new(Self {
            directory,
            parent: None,
            child_prefix_units,
            component: drive.as_os_str().to_os_string(),
        }))
    }

    fn child(self: &Arc<Self>, name: &Name, access: Child) -> io::Result<Arc<Self>> {
        let units = self.check_units(name)?;
        let parent = &self.directory;
        let directory = match access {
            Child::Open | Child::OpenPrivate => access.open(parent, name),
            Child::Create | Child::CreatePrivate => match access.open(parent, name) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    match parent.create_private_child(name) {
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                            access.open(parent, name)
                        }
                        result => result,
                    }
                }
                result => result,
            },
        }?;
        Ok(Arc::new(Self {
            directory,
            parent: Some(Arc::clone(self)),
            child_prefix_units: units + 1,
            component: name.to_os_string(),
        }))
    }

    fn drive_path(&self) -> PathBuf {
        let names: Vec<_> = successors(Some(self), |node| node.parent.as_deref())
            .map(|node| &node.component)
            .collect();
        names.into_iter().rev().collect()
    }

    fn check_units(&self, name: &Name) -> io::Result<usize> {
        windows_child_units(
            self.child_prefix_units,
            name.to_os_string().encode_wide().count(),
            self.directory.max_component_units(),
        )
    }
}

#[derive(Clone, Copy)]
enum Child {
    Open,
    Create,
    OpenPrivate,
    CreatePrivate,
}

impl Child {
    fn open(self, parent: &Directory, name: &Name) -> io::Result<Directory> {
        match self {
            Self::Open | Self::Create => parent.open_child(name),
            Self::OpenPrivate | Self::CreatePrivate => parent.open_private_child(name),
        }
    }
}

fn reserved(name: &OsStr) -> io::Result<bool> {
    let candidate: Vec<_> = name.encode_wide().collect();
    if let Some(prefix) = candidate.get(..GENERATION_LEASE_PREFIX.len())
        && native::equal_ordinal(prefix, GENERATION_LEASE_PREFIX)?
    {
        return Ok(true);
    }
    for entry in PRIVATE
        .iter()
        .copied()
        .chain([RENDEZVOUS_FILE, ".publish-lease"])
    {
        if native::equal_ordinal(&candidate, entry)? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Root {
    fn absolute(path: &Path, data: Option<Directory>) -> io::Result<Self> {
        // Inspect the input spelling before Path components can normalize it.
        let units: Vec<_> = path.as_os_str().encode_wide().collect();
        let [letter, 58, 92, rest @ ..] = &units[..] else {
            return Err(invalid_path());
        };
        if !matches!(*letter, 65..=90 | 97..=122) {
            return Err(invalid_path());
        }
        let names = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split(|&word| word == 92)
                .map(|part| Name::native(&OsString::from_wide(part)))
                .collect::<io::Result<Vec<_>>>()?
        };
        let drive = OsString::from_wide(&units[..3]);
        let mut root = Self {
            node: Node::volume(Path::new(&drive))?,
            data,
        };
        root.validate_units(&names)?;
        for name in &names {
            root = root.child(name, Child::Open)?;
        }
        root.directory().revalidate()?;
        Ok(root)
    }

    pub(in crate::local) fn open_native(path: &Path) -> io::Result<Self> {
        Self::absolute(path, None)
    }

    #[cfg(test)]
    pub(crate) fn test_approved(path: &Path) -> Self {
        Self::approve(path.to_str().unwrap(), None).unwrap()
    }

    pub(in crate::local) fn approve_data(path: &str) -> io::Result<Self> {
        let mut root = Self::open_native(Path::new(windows_protocol_path(path)?))?;
        root.data = Some(root.directory().clone());
        Ok(root)
    }

    pub(in crate::local) fn approve(path: &str, data: Option<&Self>) -> io::Result<Self> {
        Self::absolute(
            Path::new(windows_protocol_path(path)?),
            data.map(|root| root.directory().clone()),
        )
    }

    /// Bind data, import, export and backup approvals as one checked set.
    pub(in crate::local) fn bind_approvals(
        config: &Self,
        [data, import, export, backup]: [Option<&str>; 4],
    ) -> io::Result<[Option<Self>; 4]> {
        config.private_directory()?;
        let data = data.map(Self::approve_data).transpose()?;
        let open = |path: Option<&str>| {
            path.map(|path| Self::approve(path, data.as_ref()))
                .transpose()
        };
        let import = open(import)?;
        let export = open(export)?;
        let backup = open(backup)?;
        let roots = [data, import, export, backup];
        let approved: Vec<_> = roots.iter().flatten().collect();
        config.check_outside(&approved)?;
        Ok(roots)
    }

    pub(in crate::local) fn directory(&self) -> &Directory {
        &self.node.directory
    }

    /// The volume serial and 128-bit file ID of the opened directory, the
    /// counterpart of the Unix device and inode.
    pub(crate) fn identity(&self) -> io::Result<nacre_host::publish::EntryIdentity> {
        Ok(self.directory().identity())
    }

    pub(in crate::local) fn private_directory(&self) -> io::Result<Directory> {
        let private = Directory::open_private(&self.node.drive_path())?;
        if !same_directory(&private, self.directory()) {
            return Err(denied());
        }
        self.directory().revalidate()?;
        Ok(private)
    }

    pub(in crate::local) fn check_writer_path(&self, path: &Path) -> io::Result<()> {
        self.with_writer_path(path, |_| Ok(()))
    }

    /// Keep the approved chain live through path-only store operations.
    pub(in crate::local) fn with_writer_path<T>(
        &self,
        path: &Path,
        writer: impl FnOnce(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        let opened = Self::open_native(path)?;
        if !same_directory(opened.directory(), self.directory()) {
            return Err(denied());
        }
        // A path API can resolve the leaf again. Keep it owner-private as
        // well as pinned so nonowners cannot change its attributes in place.
        self.private_directory()?.with_native_path(writer)
    }

    pub(in crate::local) fn check_current_directory(&self) -> io::Result<()> {
        let cwd = Self::open_native(&std::env::current_dir()?)?;
        self.directory().revalidate()?;
        if !same_directory(cwd.directory(), self.directory()) {
            return Err(denied());
        }
        Ok(())
    }

    /// The scratch parent is the system temporary directory, which Windows
    /// spells with one trailing separator (`GetTempPath2W`). That one
    /// separator names the same directory; approval spellings still refuse it.
    pub(in crate::local) fn check_scratch_parent(path: &Path, roots: &[&Self]) -> io::Result<()> {
        let units: Vec<_> = path.as_os_str().encode_wide().collect();
        let path = match units.split_last() {
            // `X:\` keeps the separator that makes it a volume root.
            Some((92, directory)) if directory.len() > 2 => {
                PathBuf::from(OsString::from_wide(directory))
            }
            _ => path.to_path_buf(),
        };
        Self::open_native(&path)?.check_outside(roots)
    }

    pub(in crate::local) fn check_outside(&self, roots: &[&Self]) -> io::Result<()> {
        self.directory().revalidate()?;
        let mut ancestor = Some(self.node.as_ref());
        while let Some(node) = ancestor {
            if roots
                .iter()
                .any(|root| same_directory(&node.directory, root.directory()))
            {
                return Err(denied());
            }
            ancestor = node.parent.as_deref();
        }
        Ok(())
    }

    pub(in crate::local) fn journal_dir(&self) -> io::Result<Directory> {
        Ok(self.storage_root(JOURNAL_DIR, true)?.directory().clone())
    }

    pub(in crate::local) fn objects_dir(&self) -> io::Result<Directory> {
        Ok(self.storage_root(OBJECTS_DIR, true)?.directory().clone())
    }

    pub(in crate::local) fn open_objects_dir(&self) -> io::Result<Directory> {
        Ok(self.storage_root(OBJECTS_DIR, false)?.directory().clone())
    }

    pub(in crate::local) fn launch_jobs(&self) -> io::Result<Self> {
        self.storage_root("launch-jobs", true)
    }

    pub(in crate::local) fn open_launch_jobs(&self) -> io::Result<Self> {
        self.storage_root("launch-jobs", false)
    }

    pub(in crate::local) fn obligations(&self) -> io::Result<Self> {
        self.storage_root(OBLIGATIONS_DIR, true)
    }

    /// The obligations a stopped node left, without creating them (the light
    /// follower's read).
    pub(in crate::local) fn open_obligations(&self) -> io::Result<Self> {
        self.storage_root(OBLIGATIONS_DIR, false)
    }

    pub(in crate::local) fn sidecar(&self) -> io::Result<Self> {
        self.storage_root(SIDECAR_DIR, true)
    }

    pub(in crate::local) fn mining_host(&self, create: bool) -> io::Result<Self> {
        self.storage_root(MINER_DIR, create)
    }

    /// The private follow and transport state, created on first use as on Unix.
    pub(in crate::local) fn follow(&self) -> io::Result<Self> {
        self.storage_root(FOLLOW_DIR, true)
    }

    /// The exam posting drafts, created on first use as on Unix.
    pub(in crate::local) fn exam_drafts(&self) -> io::Result<Self> {
        self.storage_root(EXAM_DRAFTS_DIR, true)
    }

    pub(in crate::local) fn model_publications(&self) -> io::Result<Self> {
        self.storage_root(MODEL_PUBLICATIONS_DIR, true)
    }

    /// The approved session policy and node-held session seeds. The operator
    /// installs it; a missing directory is `NotFound`, as on Unix.
    pub(in crate::local) fn wallet_sessions(&self) -> io::Result<Self> {
        self.storage_root(SESSIONS_DIR, false)
    }

    /// The sessions directory, created private if absent, for a new key seed.
    pub(in crate::local) fn create_wallet_sessions(&self) -> io::Result<Self> {
        self.storage_root(SESSIONS_DIR, true)
    }

    /// The reviewed transaction queue of the foreground producer.
    pub(in crate::local) fn wallet_pending(&self, create: bool) -> io::Result<Self> {
        self.storage_root(WALLET_PENDING, create)
    }

    pub(in crate::local) fn storage_root(&self, name: &str, create: bool) -> io::Result<Self> {
        if !self.is_data()
            || !matches!(
                name,
                JOURNAL_DIR
                    | OBJECTS_DIR
                    | MINER_DIR
                    | OBLIGATIONS_DIR
                    | SIDECAR_DIR
                    | FOLLOW_DIR
                    | EXAM_DRAFTS_DIR
                    | MODEL_PUBLICATIONS_DIR
                    | SESSIONS_DIR
                    | WALLET_PENDING
                    | "grants"
                    | "keys"
                    | "launch-jobs"
            )
        {
            return Err(denied());
        }
        self.private_child(name, create)
    }

    pub(in crate::local) fn private_child(&self, name: &str, create: bool) -> io::Result<Self> {
        self.directory().revalidate()?;
        Ok(Self {
            node: self.node.child(
                &Name::text(name)?,
                if create {
                    Child::CreatePrivate
                } else {
                    Child::OpenPrivate
                },
            )?,
            data: self.data.clone(),
        })
    }

    fn is_data(&self) -> bool {
        self.data
            .as_ref()
            .is_some_and(|data| same_directory(data, self.directory()))
    }

    fn check_public_name(&self, name: &OsStr) -> io::Result<()> {
        if self.is_data() && reserved(name)? {
            return Err(denied());
        }
        Ok(())
    }

    fn check_public_identity(&self, evidence: Stamp) -> io::Result<()> {
        // Directory aliases are rejected by the host component walker. A hard
        // link may live at any depth, so compare its ID to the data entries.
        if evidence.links > 1
            && let Some(data) = &self.data
            && self.directory().same_volume(data)
        {
            data.entries(|entry| {
                if entry.identity == evidence.identity && reserved(&entry.name)? {
                    return Err(denied());
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn child(&self, name: &Name, access: Child) -> io::Result<Self> {
        self.check_public_name(&name.to_os_string())?;
        Ok(Self {
            node: self.node.child(name, access)?,
            data: self.data.clone(),
        })
    }

    fn walk(&self, names: &[Name], access: Child) -> io::Result<Self> {
        self.directory().revalidate()?;
        let root = names
            .iter()
            .try_fold(self.clone(), |root, name| root.child(name, access))?;
        root.directory().revalidate()?;
        Ok(root)
    }

    pub(crate) fn open_dir(&self, path: &str) -> io::Result<Self> {
        self.walk(&relative_names(windows_protocol_path(path)?)?, Child::Open)
    }

    pub(in crate::local) fn create_dir(&self, path: &str) -> io::Result<Self> {
        let names = relative_names(windows_protocol_path(path)?)?;
        self.validate_units(&names)?;
        self.walk(&names, Child::Create)
    }

    fn validate_units(&self, names: &[Name]) -> io::Result<()> {
        let mut prefix = self.node.child_prefix_units;
        let max_component = self.directory().max_component_units();
        for name in names {
            let component = name.to_os_string().encode_wide().count();
            prefix = windows_child_units(prefix, component, max_component)? + 1;
        }
        Ok(())
    }

    pub(crate) fn open_read(&self, path: &str) -> io::Result<File> {
        self.operation_file(path, FileAccess::Read)
    }

    /// The existing parent of a relative file path and the leaf name, after
    /// every component has been checked. The leaf need not exist.
    pub(in crate::local) fn file_target<'a>(&self, path: &'a str) -> io::Result<(Self, &'a str)> {
        let names = relative_names(windows_protocol_path(path)?)?;
        self.validate_units(&names)?;
        let (name, parents) = names.split_last().ok_or_else(invalid_path)?;
        let parent = self.walk(parents, Child::Open)?;
        parent.check_public_name(&name.to_os_string())?;
        let leaf = path.rsplit('/').next().ok_or_else(invalid_path)?;
        Ok((parent, leaf))
    }

    /// The native spelling of an export parent opens this same directory.
    /// Every component of an opened root already passed the ancestor DACL
    /// check (a trusted owner and no untrusted write or delete), the Windows
    /// counterpart of the Unix group and other write refusal.
    pub(in crate::local) fn check_export_parent(&self, path: &Path) -> io::Result<()> {
        let opened = Self::open_native(path)?;
        if !same_directory(opened.directory(), self.directory()) {
            return Err(denied());
        }
        self.directory().revalidate()
    }

    pub(crate) fn create_private(&self, path: &str) -> io::Result<File> {
        self.operation_file(path, FileAccess::Create)
    }

    fn operation_file(&self, path: &str, access: FileAccess) -> io::Result<File> {
        let names = relative_names(windows_protocol_path(path)?)?;
        self.validate_units(&names)?;
        let (name, parents) = names.split_last().ok_or_else(invalid_path)?;
        let parent = self.walk(
            parents,
            if access == FileAccess::Create {
                Child::Create
            } else {
                Child::Open
            },
        )?;
        parent.check_public_name(&name.to_os_string())?;
        let file = parent.open_named_file(name, access)?;
        let evidence = stamp(file.as_handle())?;
        let current = parent.directory().verify_name(name, evidence.identity)?;
        if access == FileAccess::Create {
            current.require_single_link()?;
        }
        parent.check_public_identity(current)?;
        Ok(file)
    }

    pub(in crate::local) fn open_named_file(
        &self,
        name: &Name,
        access: FileAccess,
    ) -> io::Result<File> {
        self.node.check_units(name)?;
        let directory = self.directory();
        directory.revalidate()?;
        let file = open_file(directory, name, access).map_err(sharing_as_would_block)?;
        directory.revalidate()?;
        Ok(file)
    }

    pub(crate) fn visit_regular_files(
        &self,
        limit: usize,
        mut visit: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut count = 0;
        self.directory().entries(|entry| {
            if matches!(entry.name.to_str(), Some("." | "..")) {
                return Ok(());
            }
            if count == limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "too many entries",
                ));
            }
            count += 1;
            self.check_public_name(&entry.name)?;
            if entry.reparse {
                return Err(denied());
            }
            let name = Name::native(&entry.name)?;
            let Some(evidence) = self.directory().probe(&name)? else {
                return Ok(());
            };
            if evidence.directory || evidence.identity != entry.identity {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected the enumerated regular file",
                ));
            }
            self.check_public_identity(evidence)?;
            if let Some(name) = entry.name.to_str() {
                visit(name)?;
            }
            Ok(())
        })
    }
}

fn same_directory(left: &Directory, right: &Directory) -> bool {
    left.identity() == right.identity() && left.same_volume(right)
}

pub(in crate::local) use native::FileAccess;

pub(in crate::local) const GENERATION_LEASE_PREFIX: &str = ".nacre-live-";

// The host file layer owns directory walking and private publication. Its
// PinnedFile deliberately hides the synchronous cursor. This adapter opens a
// new File for stream-based callers and general approved reads on the same
// capability.
#[allow(unsafe_code)]
mod native {
    use std::{
        ffi::c_void,
        fs::File,
        io,
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, RawHandle},
        },
        ptr::{null, null_mut},
    };

    use nacre_host::windows::{
        files::{Directory, Name},
        security::with_owner_security,
    };

    const READ: u32 = 0x0012_0089; // FILE_GENERIC_READ, including SYNCHRONIZE
    const WRITE: u32 = 0x0012_0116; // FILE_GENERIC_WRITE
    const DELETE: u32 = 0x0001_0000;
    const WRITE_DAC: u32 = 0x0004_0000;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::local) enum FileAccess {
        Read,
        Replaceable,
        Create,
        Scratch,
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root: RawHandle,
        name: *const UnicodeString,
        attributes: u32,
        security: *const c_void,
        quality_of_service: *const c_void,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status_or_pointer: usize,
        information: usize,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(
            handle: *mut RawHandle,
            access: u32,
            attributes: *const ObjectAttributes,
            status: *mut IoStatusBlock,
            allocation: *const i64,
            file_attributes: u32,
            share: u32,
            disposition: u32,
            options: u32,
            extended_attributes: *const c_void,
            extended_attributes_length: u32,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CompareStringOrdinal(
            first: *const u16,
            first_units: i32,
            second: *const u16,
            second_units: i32,
            ignore_case: i32,
        ) -> i32;
    }

    pub(super) fn equal_ordinal(candidate: &[u16], reserved: &str) -> io::Result<bool> {
        // The fixed reserved entries are ASCII. Case folding is one-to-one
        // in UTF-16 for this comparison.
        if candidate.len() != reserved.len() {
            return Ok(false);
        }
        let reserved: Vec<_> = reserved.encode_utf16().collect();
        let units = i32::try_from(candidate.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: Both slices have the specified initialized units.
        match unsafe {
            CompareStringOrdinal(candidate.as_ptr(), units, reserved.as_ptr(), units, 1)
        } {
            0 => Err(io::Error::last_os_error()),
            2 => Ok(true), // CSTR_EQUAL
            _ => Ok(false),
        }
    }

    pub(super) fn open_file(
        directory: &Directory,
        name: &Name,
        mode: FileAccess,
    ) -> io::Result<File> {
        let name: Vec<_> = name.to_os_string().encode_wide().collect();
        let bytes =
            u16::try_from(size_of_val(name.as_slice())).map_err(|_| io::ErrorKind::InvalidInput)?;
        let name = UnicodeString {
            length: bytes,
            maximum_length: bytes,
            buffer: name.as_ptr(),
        };

        const OPEN: u32 = 1;
        const CREATE: u32 = 2;
        const SHARE_READ: u32 = 1;
        const SHARE_DELETE: u32 = 4;
        const DELETE_ON_CLOSE: u32 = 0x1000;
        let (access, share, disposition, extra_options) = match mode {
            FileAccess::Read => (READ, SHARE_READ, OPEN, 0),
            FileAccess::Replaceable => (READ, SHARE_READ | SHARE_DELETE, OPEN, 0),
            FileAccess::Create => (READ | WRITE, SHARE_READ, CREATE, 0),
            FileAccess::Scratch => (READ | WRITE | DELETE, 0, CREATE, DELETE_ON_CLOSE),
        };
        let open = |security| {
            const OBJ_CASE_INSENSITIVE: u32 = 0x40;
            const OBJ_DONT_REPARSE: u32 = 0x1000;
            const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            const SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
            const NON_DIRECTORY_FILE: u32 = 0x40;
            const ATTRIBUTE_NORMAL: u32 = 0x80;

            let attributes = ObjectAttributes {
                length: size_of::<ObjectAttributes>() as u32,
                root: directory.handle().as_raw_handle(),
                name: &name,
                attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
                security,
                quality_of_service: null(),
            };
            let mut handle = null_mut();
            let mut status = IoStatusBlock {
                status_or_pointer: 0,
                information: 0,
            };
            // SAFETY: The checked parent, one counted component, optional
            // security descriptor and writable out parameters are live.
            let result = unsafe {
                NtCreateFile(
                    &mut handle,
                    access,
                    &attributes,
                    &mut status,
                    null(),
                    ATTRIBUTE_NORMAL,
                    share,
                    disposition,
                    OPEN_REPARSE_POINT
                        | SYNCHRONOUS_IO_NONALERT
                        | NON_DIRECTORY_FILE
                        | extra_options,
                    null(),
                    0,
                )
            };
            if result < 0 {
                // SAFETY: Translate the NTSTATUS returned above.
                let source =
                    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(result) } as i32);
                return Err(match result as u32 {
                    0xc000_0002 | 0xc000_0010 | 0xc000_00bb => {
                        io::Error::new(io::ErrorKind::Unsupported, source)
                    }
                    0xc000_0056 => io::Error::new(io::ErrorKind::WouldBlock, source), // STATUS_DELETE_PENDING
                    0xc000_00ba => io::Error::new(io::ErrorKind::InvalidData, source), // STATUS_FILE_IS_A_DIRECTORY
                    _ => source,
                });
            }
            // SAFETY: A successful create or open transferred this handle.
            Ok(unsafe { File::from_raw_handle(handle) })
        };
        if disposition == CREATE {
            with_owner_security(READ | WRITE | DELETE | WRITE_DAC, |sd| {
                open(sd.lpSecurityDescriptor.cast_const())
            })
        } else {
            open(null())
        }
    }
}
