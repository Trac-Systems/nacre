//! Pinned local NTFS directories and private file handles.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    sync::Arc,
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CASE_SENSITIVE_INFORMATION, FILE_CREATE, FILE_DELETE_ON_CLOSE,
            FILE_DIRECTORY_FILE, FILE_LINK_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
            FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT,
            FileCaseSensitiveInformation, FileLinkInformation, FileRenameInformationEx,
            NtCreateFile, NtQueryInformationFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_INSUFFICIENT_BUFFER, ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES,
            ERROR_SHARING_VIOLATION, ERROR_UNTRUSTED_MOUNT_POINT, MAX_PATH, OBJ_CASE_INSENSITIVE,
            OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO,
            FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            FILE_DISPOSITION_INFO_EX, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_ID_EXTD_DIR_INFO,
            FILE_INFO_BY_HANDLE_CLASS, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
            FILE_TRAVERSE, FILE_WRITE_ATTRIBUTES, FileBasicInfo, FileDispositionInfoEx,
            FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, FileStandardInfo,
            GetDriveTypeW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
            GetVolumeInformationByHandleW, GetVolumeNameForVolumeMountPointW, LockFile,
            QueryDosDeviceW, READ_CONTROL, SYNCHRONIZE, SetFileInformationByHandle,
            VOLUME_NAME_GUID, WRITE_DAC,
        },
        System::{
            IO::IO_STATUS_BLOCK,
            Threading::{
                GetCurrentProcess, GetProcessMitigationPolicy, ProcessRedirectionTrustPolicy,
            },
        },
    },
};

use super::{
    capacity::file_identity,
    check,
    offset::PositionedFile,
    security::{self, Owner, Policy, denied},
};

pub use super::capacity::FileIdentity;

const DIRECTORY_ACCESS: u32 =
    FILE_LIST_DIRECTORY | FILE_TRAVERSE | READ_CONTROL | FILE_READ_ATTRIBUTES;
const PROBE_ACCESS: u32 = FILE_READ_ATTRIBUTES | READ_CONTROL;
const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const DRIVE_FIXED: u32 = 3;
const FILE_PERSISTENT_ACLS: u32 = 8;
const EXTENDED_PATH_UNITS: usize = 32767;

fn invalid_name() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid Windows file name")
}

pub(super) fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "file identity or namespace changed",
    )
}

fn long_name() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "Windows name exceeds the filesystem or API limit",
    )
}

/// One canonical component. Native names retain their original UTF-16 spelling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Name(Vec<u16>);

impl Name {
    pub fn native(value: &OsStr) -> io::Result<Self> {
        Self::validate(value.encode_wide().collect())
    }

    pub fn text(value: &str) -> io::Result<Self> {
        Self::native(OsStr::new(value))
    }

    pub fn to_os_string(&self) -> OsString {
        OsString::from_wide(&self.0)
    }

    pub(super) fn units(&self) -> &[u16] {
        &self.0
    }

    pub(super) fn validate(units: Vec<u16>) -> io::Result<Self> {
        if units.is_empty()
            || matches!(units.last(), Some(32 | 46))
            || units
                .iter()
                .any(|&c| c < 32 || matches!(c, 34 | 42 | 47 | 58 | 60 | 62 | 63 | 92 | 124))
        {
            return Err(invalid_name());
        }
        let base = units.split(|&c| c == u16::from(b'.')).next().unwrap_or(&[]);
        let base = &base[..base
            .iter()
            .rposition(|&word| word != 32)
            .map_or(0, |last| last + 1)];
        let ascii = |c: u16| u8::try_from(c).unwrap_or(0).to_ascii_uppercase();
        let upper: Vec<u8> = base.iter().map(|&c| ascii(c)).collect();
        if matches!(
            upper.as_slice(),
            b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CONIN$" | b"CONOUT$"
        ) || (base.len() == 4
            && matches!(&upper[..3], b"COM" | b"LPT")
            && matches!(base[3], 49..=57 | 0x00b9 | 0x00b2 | 0x00b3))
        {
            return Err(invalid_name());
        }
        Ok(Self(units))
    }
}

/// Validate relative protocol names before any filesystem normalization.
pub fn relative_names(path: &str) -> io::Result<Vec<Name>> {
    if path.as_bytes().windows(3).any(|bytes| {
        bytes[0] == b'%'
            && matches!(
                (bytes[1].to_ascii_lowercase(), bytes[2].to_ascii_lowercase()),
                (b'0', b'0') | (b'2', b'5' | b'e' | b'f') | (b'5', b'c')
            )
    }) {
        return Err(invalid_name());
    }
    path.split('/').map(Name::text).collect()
}

fn absolute_names(path: &Path) -> io::Result<([u16; 4], Vec<Name>)> {
    let path: Vec<u16> = path.as_os_str().encode_wide().collect();
    let words = path.strip_prefix(&[92, 92, 63, 92]).unwrap_or(&path);
    let [drive, 58, 92, rest @ ..] = words else {
        return Err(invalid_name());
    };
    let drive = u8::try_from(*drive)
        .ok()
        .filter(u8::is_ascii_alphabetic)
        .ok_or_else(invalid_name)?;
    let root = [u16::from(drive.to_ascii_uppercase()), 58, 92, 0];
    if rest.is_empty() {
        return Ok((root, Vec::new()));
    }
    let rest = rest.strip_suffix(&[92]).unwrap_or(rest);
    let names = rest
        .split(|&c| c == 92)
        .map(|name| Name::validate(name.to_vec()))
        .collect::<io::Result<_>>()?;
    Ok((root, names))
}

/// Exact metadata of a live object. A stamp is not a content digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    pub identity: FileIdentity,
    pub length: u64,
    pub allocated: u64,
    pub last_write: i64,
    pub change: i64,
    pub links: u32,
    pub delete_pending: bool,
    pub directory: bool,
}

impl Stamp {
    pub fn require_single_link(self) -> io::Result<Self> {
        if self.links != 1 || self.delete_pending {
            return Err(changed());
        }
        Ok(self)
    }
}

#[allow(unsafe_code)]
fn query<T: Default>(file: BorrowedHandle<'_>, class: FILE_INFO_BY_HANDLE_CLASS) -> io::Result<T> {
    let mut result = T::default();
    // SAFETY: Each private caller pairs the class with its output type.
    check(unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            class,
            (&mut result as *mut T).cast(),
            size_of::<T>() as u32,
        )
    })?;
    Ok(result)
}

pub fn stamp(file: BorrowedHandle<'_>) -> io::Result<Stamp> {
    let standard: FILE_STANDARD_INFO = query(file, FileStandardInfo)?;
    let basic: FILE_BASIC_INFO = query(file, FileBasicInfo)?;
    if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(denied("reparse point"));
    }
    Ok(Stamp {
        identity: file_identity(file)?,
        length: u64::try_from(standard.EndOfFile).map_err(|_| changed())?,
        allocated: u64::try_from(standard.AllocationSize).map_err(|_| changed())?,
        last_write: basic.LastWriteTime,
        change: basic.ChangeTime,
        links: standard.NumberOfLinks,
        delete_pending: standard.DeletePending,
        directory: standard.Directory,
    })
}

/// A Windows sharing or byte-range lock refusal. Keep the original error
/// available to callers that need its raw code.
/// A refused reparse point: a leaf that opened as one, or a component the
/// native open did not follow (ERROR_REPARSE_POINT_ENCOUNTERED).
pub fn is_reparse_refusal(error: &io::Error) -> bool {
    const ERROR_REPARSE_POINT_ENCOUNTERED: i32 = 4395;
    error.raw_os_error() == Some(ERROR_REPARSE_POINT_ENCOUNTERED)
        || (error.kind() == io::ErrorKind::PermissionDenied
            && error
                .get_ref()
                .is_some_and(|inner| inner.to_string() == "reparse point"))
}

pub fn is_sharing_violation(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == ERROR_SHARING_VIOLATION as i32 || code == ERROR_LOCK_VIOLATION as i32
    )
}

/// Classify a retryable open or read while retaining the original OS error.
pub fn sharing_as_would_block(error: io::Error) -> io::Error {
    if is_sharing_violation(&error) {
        io::Error::new(io::ErrorKind::WouldBlock, error)
    } else {
        error
    }
}

/// Redirection Guard's refusal to traverse a junction or mount point that a
/// non-administrator created (`ERROR_UNTRUSTED_MOUNT_POINT`).
pub fn is_untrusted_mount_point(error: &io::Error) -> bool {
    error.raw_os_error() == Some(ERROR_UNTRUSTED_MOUNT_POINT as i32)
}

/// The message of [`untrusted_mount_point_as_denied`].
pub const UNTRUSTED_MOUNT_POINT: &str = "the path crosses a junction or mount point that Windows \
     does not trust in this session (Redirection Guard refuses one a non-administrator created); \
     name its target directory instead, or use a junction an administrator created";

#[derive(Debug)]
struct UntrustedMountPoint(io::Error);

impl std::fmt::Display for UntrustedMountPoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(UNTRUSTED_MOUNT_POINT)
    }
}

impl std::error::Error for UntrustedMountPoint {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// Report Redirection Guard's refusal as a permission refusal that says what
/// happened. The OS error stays available as the error's source.
pub fn untrusted_mount_point_as_denied(error: io::Error) -> io::Error {
    if is_untrusted_mount_point(&error) {
        io::Error::new(io::ErrorKind::PermissionDenied, UntrustedMountPoint(error))
    } else {
        error
    }
}

/// Whether this process enforces Redirection Guard. Its children inherit the
/// policy, and Windows OpenSSH sessions start with it enforced.
#[allow(unsafe_code)]
pub fn redirection_trust_enforced() -> io::Result<bool> {
    // PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY is one DWORD of flags.
    // Bit 0 is EnforceRedirectionTrust; bit 1 only audits.
    let mut flags = 0u32;
    // SAFETY: the pseudo-handle names this process, and the buffer is the
    // policy's exact size.
    let ok = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            ProcessRedirectionTrustPolicy,
            (&raw mut flags).cast(),
            size_of::<u32>(),
        )
    };
    check(ok)?;
    Ok(flags & 1 != 0)
}

#[allow(unsafe_code)]
fn nt_status(status: i32) -> io::Result<()> {
    if status < 0 {
        // SAFETY: This converts a synchronous NT status to a Win32 code.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Open {
    access: u32,
    share: u32,
    options: u32,
    disposition: u32,
}

impl Open {
    const DIRECTORY: Self = Self {
        access: DIRECTORY_ACCESS,
        share: FILE_SHARE_READ | FILE_SHARE_WRITE,
        options: FILE_DIRECTORY_FILE,
        disposition: FILE_OPEN,
    };
}

#[allow(unsafe_code)]
fn open_native(
    root: Option<BorrowedHandle<'_>>,
    name: &[u16],
    how: Open,
    security: Option<&SECURITY_ATTRIBUTES>,
) -> io::Result<File> {
    let bytes = name
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(long_name)?;
    let mut name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root.map_or(null_mut(), |root| root.as_raw_handle()),
        ObjectName: &mut name,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security.map_or(null(), |sd| sd.lpSecurityDescriptor.cast()),
        SecurityQualityOfService: null(),
    };
    let mut result = null_mut();
    let mut ios = IO_STATUS_BLOCK::default();
    // SAFETY: All inputs and outputs remain live. Relative calls supply
    // exactly one validated component. The handle is synchronous and private.
    nt_status(unsafe {
        NtCreateFile(
            &mut result,
            how.access | SYNCHRONIZE,
            &attrs,
            &mut ios,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            how.share,
            how.disposition,
            how.options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    })?;
    // SAFETY: Successful creation/open transferred a single handle.
    Ok(unsafe { File::from_raw_handle(result) })
}

#[allow(unsafe_code)]
fn volume_guid(root: &[u16; 4]) -> io::Result<Vec<u16>> {
    // Volume GUID syntax is fixed: \\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\ and a NUL.
    let mut guid = [0_u16; 50];
    // SAFETY: root is terminated and the output has its declared capacity.
    if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "expected a fixed local volume",
        ));
    }
    check(unsafe {
        GetVolumeNameForVolumeMountPointW(root.as_ptr(), guid.as_mut_ptr(), guid.len() as u32)
    })?;
    let len = guid.iter().position(|&c| c == 0).ok_or_else(changed)?;
    let expected: Vec<_> = "\\\\?\\Volume{".encode_utf16().collect();
    if len != 49 || !guid.starts_with(&expected) || guid[47..49] != [125, 92] {
        return Err(changed());
    }
    Ok(guid[..len].to_vec())
}

#[allow(unsafe_code)]
pub(super) fn dos_device(alias: &[u16]) -> io::Result<Vec<u16>> {
    let mut buffer = vec![0_u16; 256];
    loop {
        let size = u32::try_from(buffer.len()).map_err(|_| long_name())?;
        // SAFETY: alias is terminated and the output has its declared capacity.
        let result = unsafe { QueryDosDeviceW(alias.as_ptr(), buffer.as_mut_ptr(), size) };
        if result != 0 {
            let first = buffer[..result as usize]
                .iter()
                .position(|&word| word == 0)
                .ok_or_else(changed)?;
            buffer.truncate(first);
            return Ok(buffer);
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(error);
        }
        let additional = buffer.len();
        buffer
            .try_reserve_exact(additional)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        buffer.resize(additional * 2, 0);
    }
}

fn root_device(drive: &[u16; 4], guid: &[u16]) -> io::Result<Vec<u16>> {
    let drive_alias = [drive[0], drive[1], 0];
    let mut volume_alias = guid[4..guid.len() - 1].to_vec();
    volume_alias.push(0);
    let mut device = dos_device(&volume_alias)?;
    let prefix: Vec<_> = r"\Device\".encode_utf16().collect();
    if device != dos_device(&drive_alias)? || !device.starts_with(&prefix) {
        return Err(denied("drive is not a direct local volume mapping"));
    }
    device.push(92);
    Ok(device)
}

#[allow(unsafe_code)]
fn component_limit(root: BorrowedHandle<'_>) -> io::Result<usize> {
    let mut filesystem = [0_u16; 261];
    let (mut length, mut flags) = (0, 0);
    // SAFETY: The root is valid and output pointers have their stated sizes.
    check(unsafe {
        GetVolumeInformationByHandleW(
            root.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut length,
            &mut flags,
            filesystem.as_mut_ptr(),
            filesystem.len() as u32,
        )
    })?;
    if !filesystem.starts_with(&[78, 84, 70, 83, 0])
        || flags & FILE_PERSISTENT_ACLS == 0
        || length == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "expected NTFS with persistent ACLs",
        ));
    }
    Ok(length as usize)
}

#[allow(unsafe_code)]
fn verify_directory(file: BorrowedHandle<'_>) -> io::Result<FileIdentity> {
    let evidence = stamp(file)?.require_single_link()?;
    if !evidence.directory {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    let mut info = FILE_CASE_SENSITIVE_INFORMATION::default();
    let mut ios = IO_STATUS_BLOCK::default();
    // SAFETY: Synchronous handle and output sized for FileCaseSensitiveInformation.
    nt_status(unsafe {
        NtQueryInformationFile(
            file.as_raw_handle(),
            &mut ios,
            (&mut info as *mut FILE_CASE_SENSITIVE_INFORMATION).cast(),
            size_of::<FILE_CASE_SENSITIVE_INFORMATION>() as u32,
            FileCaseSensitiveInformation,
        )
    })?;
    if info.Flags != 0 {
        return Err(denied("case-sensitive directory"));
    }
    Ok(evidence.identity)
}

#[allow(unsafe_code)]
fn normalized_path(file: BorrowedHandle<'_>) -> io::Result<Vec<u16>> {
    path_snapshot(
        |path| {
            let size = path.len() as u32;
            let buffer = if size == 0 {
                null_mut()
            } else {
                path.as_mut_ptr()
            };
            // SAFETY: The probe uses null and the fill uses size initialized units.
            unsafe {
                GetFinalPathNameByHandleW(file.as_raw_handle(), buffer, size, VOLUME_NAME_GUID)
            }
        },
        |path, units| {
            path.try_reserve_exact(units)
                .map_err(|_| io::ErrorKind::OutOfMemory.into())
        },
    )
}

fn path_snapshot(
    mut query: impl FnMut(&mut [u16]) -> u32,
    reserve: impl FnOnce(&mut Vec<u16>, usize) -> io::Result<()>,
) -> io::Result<Vec<u16>> {
    let required = query(&mut []);
    if required == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut path = Vec::new();
    reserve(&mut path, required as usize)?;
    path.resize(required as usize, 0);
    let written = query(&mut path);
    match written.cmp(&required) {
        _ if written == 0 => return Err(io::Error::last_os_error()),
        std::cmp::Ordering::Greater => {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "normalized path measurement changed",
            ));
        }
        std::cmp::Ordering::Equal => return Err(changed()),
        std::cmp::Ordering::Less => path.truncate(written as usize),
    }
    Ok(path)
}

fn exact_name(file: BorrowedHandle<'_>, name: &Name) -> io::Result<()> {
    let final_path = normalized_path(file)?;
    if final_path.rsplit(|&word| word == 92).next() != Some(name.units()) {
        return Err(denied("case or short-name alias"));
    }
    Ok(())
}

struct Volume {
    drive: [u16; 4],
    guid: Vec<u16>,
    device: Vec<u16>,
    max_component: usize,
    owner: Owner,
}

struct Ancestor {
    parent: Option<Arc<Ancestor>>,
    file: File,
    id: FileIdentity,
    name: Option<Name>,
    private: bool,
}

/// A local NTFS directory with all components pinned against deletion.
#[derive(Clone)]
pub struct Directory {
    node: Arc<Ancestor>,
    volume: Arc<Volume>,
}

impl Directory {
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_absolute(path, false)
    }

    pub fn open_private(path: &Path) -> io::Result<Self> {
        Self::open_absolute(path, true)
    }

    fn open_absolute(path: &Path, private: bool) -> io::Result<Self> {
        let (drive, names) = absolute_names(path)?;
        let guid = volume_guid(&drive)?;
        let device = root_device(&drive, &guid)?;
        let file = open_native(None, &device, Open::DIRECTORY, None)?;
        let max_component = component_limit(file.as_handle())?;
        let owner = Owner::current()?;
        let root_id = verify_directory(file.as_handle())?;
        let private_root = private && names.is_empty();
        if private_root {
            security::verify_private(file.as_handle(), &owner, Policy::Directory)?;
        } else {
            security::verify_ancestor(file.as_handle(), &owner)?;
        }
        let mut dir = Self {
            volume: Arc::new(Volume {
                drive,
                guid,
                device,
                max_component,
                owner,
            }),
            node: Arc::new(Ancestor {
                parent: None,
                file,
                id: root_id,
                name: None,
                private: private_root,
            }),
        };
        let mut names = names.into_iter().peekable();
        while let Some(name) = names.next() {
            dir = dir.child(
                &name,
                private && names.peek().is_none(),
                None::<fn() -> io::Result<()>>,
            )?;
        }
        dir.revalidate()?;
        Ok(dir)
    }

    pub fn open_child(&self, name: &Name) -> io::Result<Self> {
        self.child(name, false, None::<fn() -> io::Result<()>>)
    }

    pub fn open_private_child(&self, name: &Name) -> io::Result<Self> {
        self.child(name, true, None::<fn() -> io::Result<()>>)
    }

    /// Create a new private child with a protected DACL before it is visible.
    pub fn create_private_child(&self, name: &Name) -> io::Result<Self> {
        self.create_private_child_tracked(name, || Ok(()))
    }

    pub(super) fn create_private_child_tracked(
        &self,
        name: &Name,
        created: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<Self> {
        self.child(name, true, Some(created))
    }

    fn child(
        &self,
        name: &Name,
        private: bool,
        created: Option<impl FnOnce() -> io::Result<()>>,
    ) -> io::Result<Self> {
        self.check_name(name)?;
        let file = if let Some(created) = created {
            self.revalidate()?;
            let file =
                security::with_private_security(&self.volume.owner, Policy::Directory, |sd| {
                    open_native(
                        Some(self.handle()),
                        name.units(),
                        Open {
                            disposition: FILE_CREATE,
                            ..Open::DIRECTORY
                        },
                        Some(sd),
                    )
                })?;
            created()?;
            file
        } else {
            open_native(Some(self.handle()), name.units(), Open::DIRECTORY, None)?
        };
        let id = verify_directory(file.as_handle())?;
        exact_name(file.as_handle(), name)?;
        if id.volume_serial != self.node.id.volume_serial {
            return Err(changed());
        }
        if private {
            security::verify_private(file.as_handle(), &self.volume.owner, Policy::Directory)?;
        } else {
            security::verify_ancestor(file.as_handle(), &self.volume.owner)?;
        }
        Ok(Self {
            node: Arc::new(Ancestor {
                parent: Some(Arc::clone(&self.node)),
                file,
                id,
                name: Some(name.clone()),
                private,
            }),
            volume: Arc::clone(&self.volume),
        })
    }

    pub fn identity(&self) -> FileIdentity {
        self.node.id
    }

    pub fn same_volume(&self, other: &Self) -> bool {
        self.volume.guid == other.volume.guid && self.volume.device == other.volume.device
    }

    pub fn max_component_units(&self) -> usize {
        self.volume.max_component
    }

    pub fn handle(&self) -> BorrowedHandle<'_> {
        self.node.file.as_handle()
    }

    pub(super) fn check_name(&self, name: &Name) -> io::Result<()> {
        if name.0.len() > self.volume.max_component {
            return Err(long_name());
        }
        Ok(())
    }

    pub fn revalidate(&self) -> io::Result<()> {
        let volume = &self.volume;
        if volume_guid(&volume.drive)? != volume.guid
            || root_device(&volume.drive, &volume.guid)? != volume.device
        {
            return Err(changed());
        }
        if !volume.owner.is_current()? {
            return Err(denied("effective token changed"));
        }
        let mut node = Some(self.node.as_ref());
        while let Some(current) = node {
            let file = current.file.as_handle();
            if verify_directory(file)? != current.id {
                return Err(changed());
            }
            if current.private {
                security::verify_private(file, &self.volume.owner, Policy::Directory)?;
            } else {
                security::verify_ancestor(file, &self.volume.owner)?;
            }
            if let Some((parent, name)) = current.parent.as_ref().zip(current.name.as_ref()) {
                let found = open_native(
                    Some(parent.file.as_handle()),
                    name.units(),
                    Open::DIRECTORY,
                    None,
                )?;
                if file_identity(found.as_handle())? != current.id {
                    return Err(changed());
                }
            }
            node = current.parent.as_deref();
        }
        Ok(())
    }

    /// Extended, volume-anchored path for APIs that require a name. Keep the
    /// directory alive through the callback and check again before returning.
    pub fn with_native_path<T>(
        &self,
        use_path: impl FnOnce(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        self.revalidate()?;
        let words = normalized_path(self.handle())?;
        extended_units(words.len())?;
        let result = use_path(Path::new(&OsString::from_wide(&words)));
        self.revalidate()?;
        result
    }

    /// Drive-letter path for APIs that refuse a volume-GUID name, such as the
    /// CreateProcessW application name. It is built from the checked drive
    /// mapping and the stored names of the pinned components. Validated names
    /// survive Win32 normalization, so the path names this same directory.
    /// Keep the directory alive through the callback and check again before
    /// returning.
    pub fn with_drive_path<T>(
        &self,
        use_path: impl FnOnce(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        self.revalidate()?;
        let mut names = Vec::new();
        let mut node = Some(self.node.as_ref());
        while let Some(current) = node {
            names.extend(current.name.as_ref().map(Name::units));
            node = current.parent.as_deref();
        }
        // The pinned drive is `X:\` followed by a NUL.
        let mut words = self.volume.drive[..3].to_vec();
        for (index, name) in names.iter().rev().enumerate() {
            if index > 0 {
                words.push(92);
            }
            words.extend_from_slice(name);
        }
        // Without the extended prefix, Win32 limits a path to MAX_PATH units.
        if words.len() >= MAX_PATH as usize {
            return Err(long_name());
        }
        let result = use_path(Path::new(&OsString::from_wide(&words)));
        self.revalidate()?;
        result
    }

    pub(super) fn require_private(&self) -> io::Result<()> {
        if !self.node.private {
            return Err(denied("private directory required"));
        }
        self.revalidate()
    }

    pub(super) fn policy(&self, handle: BorrowedHandle<'_>, policy: Policy) -> io::Result<()> {
        security::verify_private(handle, &self.volume.owner, policy)
    }

    /// Check an opened object's full identity against its canonical name.
    pub fn verify_name(&self, name: &Name, evidence: FileIdentity) -> io::Result<Stamp> {
        let found = self.probe(name)?.ok_or(io::ErrorKind::NotFound)?;
        if found.identity != evidence {
            return Err(changed());
        }
        Ok(found)
    }

    /// Check the exact native name without taking a data access share.
    pub fn probe(&self, name: &Name) -> io::Result<Option<Stamp>> {
        self.check_name(name)?;
        let how = Open {
            access: PROBE_ACCESS,
            share: SHARE_ALL,
            options: 0,
            disposition: FILE_OPEN,
        };
        let found = match open_native(Some(self.handle()), name.units(), how, None) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let evidence = stamp(found.as_handle())?;
        exact_name(found.as_handle(), name)?;
        if evidence.identity.volume_serial != self.node.id.volume_serial {
            return Err(changed());
        }
        Ok(Some(evidence))
    }

    /// Directory records include the complete object identity. Consumers can
    /// compare reserved entries by ID even when several names share that ID.
    pub fn entries(&self, mut visit: impl FnMut(Entry) -> io::Result<()>) -> io::Result<()> {
        self.revalidate()?;
        let node = self.node.as_ref();
        // Open a separate enumeration cursor even for the volume root.
        let file = if let Some((parent, name)) = node.parent.as_ref().zip(node.name.as_ref()) {
            open_native(
                Some(parent.file.as_handle()),
                name.units(),
                Open::DIRECTORY,
                None,
            )?
        } else {
            open_native(None, &self.volume.device, Open::DIRECTORY, None)?
        };
        if file_identity(file.as_handle())? != node.id {
            return Err(changed());
        }
        entries(
            file.as_handle(),
            self.max_component_units(),
            node.id.volume_serial,
            &mut visit,
        )?;
        self.revalidate()
    }

    pub fn open_read(&self, name: &Name, share: ReaderShare) -> io::Result<PinnedFile> {
        let file = self.file(name, how_read(share), None)?;
        let evidence = stamp(file.as_handle())?.require_single_link()?;
        if self.policy(file.as_handle(), Policy::Mutable).is_err() {
            self.policy(file.as_handle(), Policy::Sealed)?;
        }
        self.verify_name(name, evidence.identity)?
            .require_single_link()?;
        Ok(PinnedFile::new(file, evidence.identity))
    }

    pub(super) fn read_with_policy(
        &self,
        name: &Name,
        share: ReaderShare,
        policy: Policy,
    ) -> io::Result<PinnedFile> {
        let file = self.file(name, how_read(share), None)?;
        let evidence = self.check_file(&file, name, policy)?;
        Ok(PinnedFile::new(file, evidence.identity))
    }

    pub(super) fn open_sealed_for_link(&self, name: &Name) -> io::Result<PinnedFile> {
        let mut how = how_read(ReaderShare::Pinned);
        how.access |= WRITE_DAC;
        let file = self.file(name, how, None)?;
        let evidence = self.check_file(&file, name, Policy::Sealed)?;
        Ok(PinnedFile::new(file, evidence.identity))
    }

    #[allow(unsafe_code)]
    pub(super) fn with_link_handle<T>(
        &self,
        name: &Name,
        file: &PinnedFile,
        link: impl FnOnce(BorrowedHandle<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let evidence = self
            .verify_name(name, file.identity())?
            .require_single_link()?;
        // Lock the first byte past EOF to serialize publishers without locking
        // any file data. The pinned handle denies writers and deletion and
        // releases the range lock on close.
        // SAFETY: The synchronous handle remains live through the call.
        check(unsafe {
            LockFile(
                file.handle().as_raw_handle(),
                evidence.length as u32,
                (evidence.length >> 32) as u32,
                1,
                0,
            )
        })?;
        self.verify_name(name, file.identity())?
            .require_single_link()?;
        security::with_sealed_link_access(file.handle(), &self.volume.owner, || {
            let attributes = open_native(
                Some(self.handle()),
                name.units(),
                Open {
                    access: PROBE_ACCESS | FILE_WRITE_ATTRIBUTES,
                    share: FILE_SHARE_READ,
                    options: FILE_NON_DIRECTORY_FILE,
                    disposition: FILE_OPEN,
                },
                None,
            )?;
            if stamp(attributes.as_handle())?
                .require_single_link()?
                .identity
                != file.identity()
            {
                return Err(changed());
            }
            link(attributes.as_handle())
        })
    }

    /// Open a writable private file with no write or delete sharing.
    pub fn open_mutable(&self, name: &Name) -> io::Result<PinnedFile> {
        self.open_rw(name, false, false, || Ok(()))
    }

    /// Exclusively create a writable private file.
    pub fn create_file(&self, name: &Name) -> io::Result<PinnedFile> {
        self.create_file_tracked(name, || Ok(()))
    }

    pub(super) fn create_file_tracked(
        &self,
        name: &Name,
        created: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PinnedFile> {
        self.open_rw(name, true, false, created)
    }

    /// Scratch is never published and is removed when its sole handle closes.
    pub fn create_scratch(&self) -> io::Result<PinnedFile> {
        let name = random_name("scratch-")?;
        self.open_rw(&name, true, true, || Ok(()))
    }

    fn open_rw(
        &self,
        name: &Name,
        create: bool,
        scratch: bool,
        created: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PinnedFile> {
        let mut how = Open {
            access: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            share: FILE_SHARE_READ,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: if create { FILE_CREATE } else { FILE_OPEN },
        };
        if scratch {
            how.access |= DELETE;
            how.options |= FILE_DELETE_ON_CLOSE;
        }
        let file = if create && !scratch {
            self.revalidate()?;
            self.check_name(name)?;
            security::with_private_security(&self.volume.owner, Policy::Mutable, |sd| {
                open_native(Some(self.handle()), name.units(), how, Some(sd))
            })?
        } else {
            self.file(name, how, create.then_some(Policy::Mutable))?
        };
        if create {
            created()?;
        }
        let evidence = if scratch {
            // A delete-on-close file can be delete-pending from its first open.
            self.policy(file.as_handle(), Policy::Mutable)?;
            let info = stamp(file.as_handle())?;
            if info.links != 1 {
                return Err(changed());
            }
            info
        } else {
            self.check_file(&file, name, Policy::Mutable)?
        };
        Ok(PinnedFile::new(file, evidence.identity))
    }

    pub(super) fn open_lease(&self, name: &Name, create: bool) -> io::Result<PinnedFile> {
        self.open_lease_tracked(name, create, || Ok(()))
    }

    pub(super) fn open_lease_tracked(
        &self,
        name: &Name,
        create: bool,
        created: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PinnedFile> {
        let how = Open {
            access: FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            share: FILE_SHARE_READ | FILE_SHARE_WRITE,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: if create { FILE_CREATE } else { FILE_OPEN },
        };
        let file = self.file(name, how, create.then_some(Policy::Mutable))?;
        if create {
            created()?;
        }
        let evidence = self.check_file(&file, name, Policy::Mutable)?;
        Ok(PinnedFile::new(file, evidence.identity))
    }

    pub(super) fn create_stage_file(
        &self,
        name: &Name,
        retained: &mut bool,
        created: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<PinnedFile> {
        let how = Open {
            access: FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | WRITE_DAC,
            share: FILE_SHARE_READ,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: FILE_CREATE,
        };
        let file = self.file(name, how, Some(Policy::Mutable))?;
        *retained = true;
        match created().and_then(|()| self.check_file(&file, name, Policy::Mutable)) {
            Ok(evidence) => Ok(PinnedFile::new(file, evidence.identity)),
            Err(error) => {
                // FILE_CREATE and the exclusive delete share identify this
                // entry even if the stamp or name verification failed.
                if unlink(file.as_handle()).is_ok() {
                    *retained = false;
                }
                Err(error)
            }
        }
    }

    pub(super) fn reopen_stage_for_cleanup(&self, name: &Name) -> io::Result<PinnedFile> {
        let how = Open {
            access: DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            share: FILE_SHARE_READ,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: FILE_OPEN,
        };
        let file = self.file(name, how, None)?;
        let evidence = stamp(file.as_handle())?.require_single_link()?;
        if self.policy(file.as_handle(), Policy::Mutable).is_err() {
            self.policy(file.as_handle(), Policy::Sealed)?;
        }
        self.verify_name(name, evidence.identity)?
            .require_single_link()?;
        Ok(PinnedFile::new(file, evidence.identity))
    }

    pub(super) fn seal(&self, file: &PinnedFile) -> io::Result<()> {
        security::seal(file.handle(), &self.volume.owner)
    }

    fn file(&self, name: &Name, how: Open, create: Option<Policy>) -> io::Result<File> {
        self.require_private()?;
        self.check_name(name)?;
        match create {
            Some(policy) => security::with_private_security(&self.volume.owner, policy, |sd| {
                open_native(Some(self.handle()), name.units(), how, Some(sd))
            }),
            None => open_native(Some(self.handle()), name.units(), how, None),
        }
    }

    fn check_file(&self, file: &File, name: &Name, policy: Policy) -> io::Result<Stamp> {
        let evidence = stamp(file.as_handle())?.require_single_link()?;
        self.policy(file.as_handle(), policy)?;
        self.verify_name(name, evidence.identity)?
            .require_single_link()?;
        Ok(evidence)
    }

    pub(super) fn pin_replacement(&self, name: &Name, previous: FileIdentity) -> io::Result<File> {
        let how = Open {
            access: DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            share: SHARE_ALL,
            options: FILE_NON_DIRECTORY_FILE,
            disposition: FILE_OPEN,
        };
        let file = self.file(name, how, None)?;
        if stamp(file.as_handle())?.require_single_link()?.identity != previous {
            return Err(changed());
        }
        self.verify_name(name, previous)?.require_single_link()?;
        Ok(file)
    }

    pub(super) fn rename(
        &self,
        source: &PinnedFile,
        target: &Name,
        replace: bool,
    ) -> io::Result<()> {
        self.check_name(target)?;
        let flags = if replace {
            FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS
        } else {
            0
        };
        set_name(
            source.handle(),
            self.handle(),
            target,
            flags,
            NameOperation::Rename,
        )
    }

    pub(super) fn link(&self, source: BorrowedHandle<'_>, target: &Name) -> io::Result<()> {
        set_name(source, self.handle(), target, 0, NameOperation::Link)
    }

    /// Remove the exact checked entry, without following a reparse point.
    pub fn remove_matching_entry(&self, name: &Name, expected: Stamp) -> io::Result<()> {
        let file = self.open_matching_for_delete(name, expected.identity)?;
        let current = stamp(file.as_handle())?;
        if current.directory != expected.directory
            || (!current.directory && current.length != expected.length)
        {
            return Err(changed());
        }
        unlink(file.as_handle())
    }

    /// Move the exact checked entry to a vacant name in the same directory.
    pub fn rename_matching_entry(
        &self,
        source: &Name,
        target: &Name,
        expected: FileIdentity,
    ) -> io::Result<()> {
        self.check_name(target)?;
        let file = self.open_matching_for_delete(source, expected)?;
        set_name(
            file.as_handle(),
            self.handle(),
            target,
            0,
            NameOperation::Rename,
        )
    }

    fn open_matching_for_delete(&self, name: &Name, expected: FileIdentity) -> io::Result<File> {
        self.revalidate()?;
        self.check_name(name)?;
        let file = open_native(
            Some(self.handle()),
            name.units(),
            Open {
                access: DELETE | PROBE_ACCESS,
                share: FILE_SHARE_READ,
                options: 0,
                disposition: FILE_OPEN,
            },
            None,
        )?;
        let evidence = stamp(file.as_handle())?;
        if evidence.identity != expected || evidence.delete_pending {
            return Err(changed());
        }
        if !evidence.directory {
            evidence.require_single_link()?;
        }
        exact_name(file.as_handle(), name)?;
        self.revalidate()?;
        Ok(file)
    }

    pub(super) fn remove_owned(&self, name: &Name, file: &PinnedFile) -> io::Result<()> {
        self.verify_name(name, file.identity())?
            .require_single_link()?;
        unlink(file.handle())
    }
}

/// A directory spelling and ID returned directly by NTFS enumeration.
pub struct Entry {
    pub name: OsString,
    pub identity: FileIdentity,
    pub reparse: bool,
}

#[allow(unsafe_code)]
fn entries(
    file: BorrowedHandle<'_>,
    max_component: usize,
    volume_serial: u64,
    visit: &mut impl FnMut(Entry) -> io::Result<()>,
) -> io::Result<()> {
    let header = offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
    // One maximally long name plus alignment is sufficient to make progress.
    let mut buffer = vec![0_u64; (header + 2 * max_component).div_ceil(8)];
    let bytes = u32::try_from(buffer.len() * 8).map_err(|_| long_name())?;
    let mut class = FileIdExtdDirectoryRestartInfo;
    loop {
        buffer.fill(0);
        // SAFETY: This is a private synchronous enumeration handle and an
        // aligned contiguous output buffer of the size passed to Windows.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                bytes,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                Ok(())
            } else {
                Err(err)
            };
        }
        class = FileIdExtdDirectoryInfo;
        let mut offset = 0;
        loop {
            let end = offset + header;
            if end > bytes as usize {
                return Err(changed());
            }
            // SAFETY: The fixed header is within the initialized buffer.
            // Read only fields within the fixed region, before the name.
            let (next, name_bytes, id, attributes) = unsafe {
                let entry = buffer
                    .as_ptr()
                    .cast::<u8>()
                    .add(offset)
                    .cast::<FILE_ID_EXTD_DIR_INFO>();
                (
                    (&raw const (*entry).NextEntryOffset).read_unaligned() as usize,
                    (&raw const (*entry).FileNameLength).read_unaligned() as usize,
                    (&raw const (*entry).FileId).read_unaligned().Identifier,
                    (&raw const (*entry).FileAttributes).read_unaligned(),
                )
            };
            if name_bytes == 0 || name_bytes % 2 != 0 || end + name_bytes > bytes as usize {
                return Err(changed());
            }
            // SAFETY: Bounds/alignment checked for this UTF-16 name.
            let name = unsafe {
                std::slice::from_raw_parts(
                    buffer.as_ptr().cast::<u8>().add(end).cast::<u16>(),
                    name_bytes / 2,
                )
            };
            if name != [46] && name != [46, 46] {
                visit(Entry {
                    name: OsString::from_wide(name),
                    identity: FileIdentity { volume_serial, id },
                    reparse: attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
                })?;
            }
            if next == 0 {
                break;
            }
            if next % 8 != 0 || next < header + name_bytes {
                return Err(changed());
            }
            offset += next;
        }
    }
}

#[derive(Clone, Copy)]
pub enum ReaderShare {
    /// Pin the namespace entry as well as the bytes.
    Pinned,
    /// Readers keep the old bytes during a lease-authorized exchange.
    Replaceable,
}

fn how_read(share: ReaderShare) -> Open {
    Open {
        access: FILE_GENERIC_READ,
        share: FILE_SHARE_READ
            | match share {
                ReaderShare::Pinned => 0,
                ReaderShare::Replaceable => FILE_SHARE_DELETE,
            },
        options: FILE_NON_DIRECTORY_FILE,
        disposition: FILE_OPEN,
    }
}

/// Open data and identity. The synchronous cursor stays internal.
pub struct PinnedFile {
    io: PositionedFile,
    identity: FileIdentity,
}

impl PinnedFile {
    fn new(file: File, identity: FileIdentity) -> Self {
        Self {
            io: PositionedFile::new(file),
            identity,
        }
    }

    pub fn identity(&self) -> FileIdentity {
        self.identity
    }

    pub fn stamp(&self) -> io::Result<Stamp> {
        stamp(self.handle())
    }

    pub fn io(&self) -> &PositionedFile {
        &self.io
    }

    pub(super) fn file(&self) -> &File {
        self.io.file()
    }

    pub(super) fn handle(&self) -> BorrowedHandle<'_> {
        self.file().as_handle()
    }
}

pub(super) fn random_name(prefix: &str) -> io::Result<Name> {
    use std::fmt::Write as _;
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(io::Error::other)?;
    let mut name = prefix.to_owned();
    for byte in bytes {
        write!(name, "{byte:02x}").expect("writing to a String");
    }
    Name::text(&name)
}

enum NameOperation {
    Rename,
    Link,
}

#[allow(unsafe_code)]
fn set_name(
    file: BorrowedHandle<'_>,
    dir: BorrowedHandle<'_>,
    name: &Name,
    flags: u32,
    operation: NameOperation,
) -> io::Result<()> {
    let start = offset_of!(FILE_RENAME_INFORMATION, FileName);
    // Both variable NT records have the same header layout on both targets.
    const {
        assert!(
            offset_of!(FILE_RENAME_INFORMATION, FileName)
                == offset_of!(FILE_LINK_INFORMATION, FileName)
        );
        assert!(
            offset_of!(FILE_RENAME_INFORMATION, RootDirectory)
                == offset_of!(FILE_LINK_INFORMATION, RootDirectory)
        );
        assert!(
            offset_of!(FILE_RENAME_INFORMATION, FileNameLength)
                == offset_of!(FILE_LINK_INFORMATION, FileNameLength)
        );
    }
    let length = size_of_val(name.units());
    let bytes = (start + length).max(size_of::<FILE_RENAME_INFORMATION>());
    let mut data = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
    let raw = data.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    let class = match operation {
        NameOperation::Rename => FileRenameInformationEx,
        NameOperation::Link => FileLinkInformation,
    };
    let mut ios = IO_STATUS_BLOCK::default();
    // SAFETY: The aligned allocation covers the header and the counted
    // UTF-16 name. No terminator goes in the record's FileNameLength.
    unsafe {
        (*raw).Anonymous.Flags = flags;
        (*raw).RootDirectory = dir.as_raw_handle();
        (*raw).FileNameLength = length as u32;
        std::ptr::copy_nonoverlapping(
            name.units().as_ptr(),
            data.as_mut_ptr().cast::<u8>().add(start).cast(),
            name.units().len(),
        );
        nt_status(NtSetInformationFile(
            file.as_raw_handle(),
            &mut ios,
            raw.cast(),
            bytes as u32,
            class,
        ))
    }
}

#[allow(unsafe_code)]
fn unlink(file: BorrowedHandle<'_>) -> io::Result<()> {
    let record = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: The caller verified the owned name and holds DELETE access.
    check(unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfoEx,
            (&record as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    })
}

fn extended_units(units: usize) -> io::Result<()> {
    if units
        .checked_add(1)
        .is_none_or(|terminated| terminated > EXTENDED_PATH_UNITS)
    {
        return Err(long_name());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reparse_refusal_is_classified_by_its_own_error_only() {
        assert!(is_reparse_refusal(&io::Error::new(
            io::ErrorKind::PermissionDenied,
            "reparse point"
        )));
        assert!(is_reparse_refusal(&io::Error::from_raw_os_error(4395)));
        for other in [
            io::Error::new(io::ErrorKind::PermissionDenied, "unprotected DACL"),
            io::Error::from(io::ErrorKind::PermissionDenied),
            io::Error::new(io::ErrorKind::InvalidData, "reparse point"),
            io::Error::from_raw_os_error(5),
        ] {
            assert!(!is_reparse_refusal(&other), "{other}");
        }
    }

    #[test]
    fn win_sealed_link_restores_dacl_on_unwind() {
        use super::super::commit::Stage;
        use std::path::PathBuf;

        let parent = PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("set NACRE_TEST_FILE_ROOT to the checked local NTFS fixture root"),
        );
        let tag = random_name("link-unwind-").unwrap();
        let directory = Directory::open(&parent)
            .unwrap()
            .create_private_child(&tag)
            .unwrap();
        let source = Name::text("source").unwrap();
        let mut stage = Stage::create(&directory).unwrap();
        stage.write_at(0, b"sealed").unwrap();
        stage.seal().unwrap();
        stage
            .publish_new(&directory, &source, &mut |_| Ok(()))
            .unwrap();
        drop(stage);

        let file = directory.open_sealed_for_link(&source).unwrap();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            directory.with_link_handle::<()>(&source, &file, |_| panic!("inside link"))
        }));
        directory.policy(file.handle(), Policy::Sealed).unwrap();
        drop((file, directory));
        std::fs::remove_dir_all(parent.join(tag.to_os_string())).unwrap();
        assert_eq!(
            panic.unwrap_err().downcast_ref::<&str>(),
            Some(&"inside link")
        );
    }

    #[test]
    fn win_sealed_link_process_exit_leaves_recovery_refusal() {
        use super::super::commit::{Journal, Progress};
        use std::{path::PathBuf, process};

        const CHILD_PATH: &str = "NACRE_TEST_LINK_EXIT_PATH";
        const CHILD_LINK: &str = "NACRE_TEST_LINK_EXIT_AFTER_LINK";
        const EXIT_AT_CUT: i32 = 73;
        let source = Name::text("source").unwrap();
        let alias = Name::text("alias").unwrap();
        let redo = Name::text("redo").unwrap();

        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let directory = Directory::open_private(&PathBuf::from(path)).unwrap();
            let file = directory.open_sealed_for_link(&source).unwrap();
            directory
                .with_link_handle::<()>(&source, &file, |attributes| {
                    if std::env::var_os(CHILD_LINK).is_some() {
                        directory.link(attributes, &alias)?;
                    }
                    // Exit with live Rust guards, as in process loss. The parent
                    // observes the actual descriptor left by the security calls.
                    process::exit(EXIT_AT_CUT)
                })
                .unwrap();
            panic!("link interruption did not reach the temporary DACL");
        }

        let parent = PathBuf::from(
            std::env::var_os("NACRE_TEST_FILE_ROOT")
                .expect("set NACRE_TEST_FILE_ROOT to the checked local NTFS fixture root"),
        );
        let root = Directory::open(&parent).unwrap();
        for linked in [false, true] {
            let tag = random_name("link-exit-").unwrap();
            let directory = root.create_private_child(&tag).unwrap();
            let mut journal = Journal::open(&directory, &redo, &source, &mut |_| Ok(())).unwrap();
            let original = journal
                .commit(b"sealed".as_slice(), 6, true, |_| Ok(()), &mut |_| Ok(()))
                .unwrap();
            drop(journal);
            let path = parent.join(tag.to_os_string());
            let mut child = process::Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "windows::files::tests::win_sealed_link_process_exit_leaves_recovery_refusal",
                    "--nocapture",
                ])
                .env(CHILD_PATH, &path)
                .env_remove(CHILD_LINK);
            if linked {
                child.env(CHILD_LINK, "1");
            }
            assert_eq!(child.status().unwrap().code(), Some(EXIT_AT_CUT));
            let stamp = directory.probe(&source).unwrap().unwrap();
            assert_eq!(stamp.identity, original.identity);
            assert_eq!(stamp.links, if linked { 2 } else { 1 });
            assert_eq!(
                directory.probe(&alias).unwrap().map(|stamp| stamp.identity),
                linked.then_some(original.identity),
            );

            let mut how = how_read(ReaderShare::Replaceable);
            how.access |= WRITE_DAC;
            let file = directory.file(&source, how, None).unwrap();
            let temporary =
                security::check_temporary_link_dacl(file.as_handle(), &directory.volume.owner)
                    .unwrap();
            let acl_error = directory
                .policy(file.as_handle(), Policy::Sealed)
                .unwrap_err();
            assert_eq!(acl_error.kind(), io::ErrorKind::PermissionDenied);
            let refusal = Journal::open_with_progress(&directory, &redo, &source, &mut |_| Ok(()))
                .err()
                .unwrap();
            assert_eq!(refusal.progress, Progress::Published);
            assert!(refusal.recovery_required);
            if !linked {
                assert_eq!(refusal.error.kind(), io::ErrorKind::PermissionDenied);
            }
            assert!(directory.policy(file.as_handle(), Policy::Sealed).is_err());
            assert_eq!(
                security::check_temporary_link_dacl(file.as_handle(), &directory.volume.owner)
                    .unwrap(),
                temporary
            );
            println!(
                "link installed={linked}: expected owner-only SEALED | FILE_WRITE_ATTRIBUTES before and after refused reopen, observed SID {} mask {:#x}",
                temporary.0, temporary.1
            );
            assert_eq!(
                directory.probe(&source).unwrap().unwrap().links,
                stamp.links
            );

            // Reset this disposable fixture through its known source handle.
            // Removing the extra name precedes restoring the exact seal.
            if linked {
                std::fs::remove_file(path.join(alias.to_os_string())).unwrap();
            }
            security::seal(file.as_handle(), &directory.volume.owner).unwrap();
            drop(file);
            let journal = Journal::open(&directory, &redo, &source, &mut |_| Ok(())).unwrap();
            assert_eq!(journal.generation(), Some(original.generation));
            let file = journal.read(ReaderShare::Pinned).unwrap();
            assert_eq!(file.identity(), original.identity);
            let mut contents = [0; 6];
            file.io().read_exact_at(0, &mut contents).unwrap();
            assert_eq!(&contents, b"sealed");
            drop((file, journal));
            drop(directory);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn win_extended_path_counter() {
        for (terminated, pass) in [(32766_usize, true), (32767, true), (32768, false)] {
            let observed = extended_units(terminated - 1).is_ok();
            println!(
                "{terminated} UTF-16 units including terminator: expected {pass}, observed {observed}"
            );
            assert_eq!(observed, pass);
        }
    }

    #[test]
    fn win_identity_preserves_all_bits() {
        let low = FileIdentity {
            volume_serial: 1,
            id: [0; 16],
        };
        let mut high = low;
        high.id[15] = 128;
        assert_ne!(low, high);
        let mut other_volume = low;
        other_volume.volume_serial = 1 | (1 << 32);
        assert_ne!(low, other_volume);
    }
}
