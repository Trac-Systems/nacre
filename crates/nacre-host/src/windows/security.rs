//! Effective Windows identity and owner-only security descriptors.

use std::{
    ffi::{OsString, c_void},
    fmt, io,
    mem::{offset_of, size_of},
    os::windows::{
        ffi::OsStringExt,
        io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    },
    path::PathBuf,
    ptr::{NonNull, null_mut},
    sync::Mutex,
};

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_TOKEN, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAceEx,
        Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
        CopySid, DACL_SECURITY_INFORMATION, EqualSid, GENERIC_MAPPING, GetAce, GetLengthSid,
        GetSecurityDescriptorControl, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, IsValidAcl, IsValidSid, IsWellKnownSid, MapGenericMask,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, SetTokenInformation,
        TOKEN_ADJUST_DEFAULT, TOKEN_IMPERSONATE, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY,
        TOKEN_USER, TokenOwner, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_EXECUTE, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_NAME_OPENED, FILE_TRAVERSE,
        FILE_WRITE_ATTRIBUTES, GetFinalPathNameByHandleW, VOLUME_NAME_GUID, VOLUME_NAME_NONE,
        WRITE_DAC, WRITE_OWNER,
    },
    System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken},
    UI::Shell::{FOLDERID_LocalAppData, FOLDERID_Profile, SHGetKnownFolderPath},
};

use super::check;

const SECURITY_DESCRIPTOR_REVISION: u32 = 1;
// WinNT.h ACE header flags and types.
const OBJECT_INHERIT: u8 = 0x01;
const CONTAINER_INHERIT: u8 = 0x02;
const INHERIT_ONLY: u8 = 0x08;
const INHERITED: u8 = 0x10;
const ALLOW: u8 = 0;
const DENY: u8 = 1;

// The owner can change a DACL. Sealing removes data/attribute writes from
// fresh opens, and grants DELETE so the owner's publisher can replace it.
pub(super) const MUTABLE: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE | WRITE_DAC;
const SEALED: u32 = FILE_GENERIC_READ | DELETE;
const DIRECTORY: u32 = MUTABLE | FILE_TRAVERSE | FILE_DELETE_CHILD;
// A file that another writer, such as an installer or the sidecar runtime,
// adds to a private directory inherits this owner-only entry. Windows maps a
// DLL image only through a handle with FILE_EXECUTE, so without it the owner
// could not load the native addons in its own private runtime tree.
const INHERITED_FILE: u32 = MUTABLE | FILE_EXECUTE;
// Private directories from earlier builds, and the provisioned SDDL in
// tools/windows/fixtures/provision.ps1, pass MUTABLE on to their files.
const LEGACY_INHERITED_FILE: u32 = MUTABLE;

// TrustedInstaller owns some Windows directories. Exact SID, not a name
// resolved through local/domain account search. SYSTEM and Administrators
// are the other Windows principals trusted for shared ancestors.
// S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464.
const TRUSTED_INSTALLER_SID: [u32; 8] = [
    0x0000_0601,
    0x0500_0000,
    80,
    956_008_885,
    3_418_522_649,
    1_831_038_044,
    1_853_292_631,
    2_271_478_464,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Policy {
    Directory,
    Mutable,
    Sealed,
}

pub(super) fn denied(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

fn status(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[allow(unsafe_code)]
fn process_token(rights: u32) -> io::Result<OwnedHandle> {
    let mut raw = null_mut();
    // SAFETY: The pseudo handle identifies this process and raw is writable.
    unsafe {
        check(OpenProcessToken(GetCurrentProcess(), rights, &mut raw))?;
        Ok(OwnedHandle::from_raw_handle(raw))
    }
}

#[allow(unsafe_code)]
fn effective_token(rights: u32) -> io::Result<(OwnedHandle, bool)> {
    let mut raw = null_mut();
    // SAFETY: The pseudo handles belong to this caller and raw is writable.
    let thread = unsafe { OpenThreadToken(GetCurrentThread(), rights, 1, &mut raw) } != 0;
    if !thread {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(ERROR_NO_TOKEN as i32) {
            return Err(err);
        }
        return Ok((process_token(TOKEN_QUERY)?, false));
    }
    // SAFETY: The successful open transferred exactly one handle.
    Ok((unsafe { OwnedHandle::from_raw_handle(raw) }, thread))
}

#[allow(unsafe_code)]
fn token_information(
    token: BorrowedHandle<'_>,
    class: TOKEN_INFORMATION_CLASS,
    minimum_size: usize,
) -> io::Result<Vec<usize>> {
    let mut bytes = 0;
    // SAFETY: Null buffer with zero size is a size probe for these token classes.
    let first =
        unsafe { GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &mut bytes) };
    if first != 0 {
        return Err(io::Error::other(
            "unexpected token information size probe result",
        ));
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
        return Err(err);
    }
    if (bytes as usize) < minimum_size {
        return Err(io::Error::other("invalid token information size"));
    }
    let mut data = vec![0_usize; (bytes as usize).div_ceil(size_of::<usize>())];
    // SAFETY: The aligned allocation covers bytes and holds the returned SID data.
    unsafe {
        check(GetTokenInformation(
            token.as_raw_handle(),
            class,
            data.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        ))?;
    }
    Ok(data)
}

/// Set the process token's default owner to its user SID for new objects.
/// Private object operations call this automatically. Returns whether this
/// call changed the default owner.
pub fn own_new_objects() -> io::Result<bool> {
    configure_default_owner(false)
}

pub(super) fn ensure_default_owner() -> io::Result<()> {
    configure_default_owner(true).map(|_| ())
}

fn configure_default_owner(once: bool) -> io::Result<bool> {
    static INITIALIZED: Mutex<bool> = Mutex::new(false);
    let mut initialized = INITIALIZED
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if once && *initialized {
        return Ok(false);
    }
    let changed = initialize_default_owner()?;
    *initialized = true;
    Ok(changed)
}

#[allow(unsafe_code)]
fn initialize_default_owner() -> io::Result<bool> {
    let token = process_token(TOKEN_QUERY)?;
    let owner = Owner::from_token(token.as_handle())?;
    let matches_user = || -> io::Result<bool> {
        let data = token_information(token.as_handle(), TokenOwner, size_of::<TOKEN_OWNER>())?;
        // SAFETY: The query returned a TOKEN_OWNER and its SID in the live buffer.
        let sid = unsafe { (*data.as_ptr().cast::<TOKEN_OWNER>()).Owner };
        // SAFETY: The token supplies the SID, which is validated before comparison.
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(denied("invalid TokenOwner SID"));
        }
        Ok(owner.matches(sid))
    };
    if matches_user()? {
        return Ok(false);
    }
    let adjust = process_token(TOKEN_ADJUST_DEFAULT)?;
    let new_owner = TOKEN_OWNER { Owner: owner.sid() };
    // SAFETY: The initialized structure and its SID remain live during the call.
    unsafe {
        check(SetTokenInformation(
            adjust.as_raw_handle(),
            TokenOwner,
            (&raw const new_owner).cast(),
            size_of::<TOKEN_OWNER>() as u32,
        ))?;
    }
    if !matches_user()? {
        return Err(denied(
            "process token default owner still differs from its user",
        ));
    }
    Ok(true)
}

/// The profile known folder for the effective token. Callers still open its
/// selected child with the checked directory walker.
pub fn profile_dir() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_Profile)
}

/// Local AppData for the effective token, including in an isolated launcher environment.
pub fn local_app_data_dir() -> io::Result<PathBuf> {
    known_folder(&FOLDERID_LocalAppData)
}

#[allow(unsafe_code)]
fn known_folder(folder: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoTaskMemFree(ptr: *mut c_void);
    }

    struct FolderPath(NonNull<u16>);
    impl FolderPath {
        fn words(&self) -> &[u16] {
            let path = self.0.as_ptr();
            let mut len = 0;
            // SAFETY: SHGetKnownFolderPath supplied a live terminated string.
            unsafe {
                while *path.add(len) != 0 {
                    len += 1;
                }
                std::slice::from_raw_parts(path, len)
            }
        }
    }
    impl Drop for FolderPath {
        fn drop(&mut self) {
            // SAFETY: SHGetKnownFolderPath transferred this allocation.
            unsafe { CoTaskMemFree(self.0.as_ptr().cast()) };
        }
    }

    let (token, impersonating) = effective_token(TOKEN_QUERY | TOKEN_IMPERSONATE)?;
    let raw_token = if impersonating {
        token.as_raw_handle()
    } else {
        null_mut()
    };
    let mut raw_path = null_mut();
    // SAFETY: Valid folder ID, token (or current process), and out pointer.
    let hr = unsafe { SHGetKnownFolderPath(folder, 0, raw_token, &mut raw_path) };
    let path = NonNull::new(raw_path).map(FolderPath);
    if hr < 0 {
        return Err(io::Error::other(format!(
            "SHGetKnownFolderPath HRESULT {hr:#010x}"
        )));
    }
    let path = path.ok_or_else(|| io::Error::other("missing known folder path"))?;
    // SAFETY: On success the API supplies a terminated UTF-16 string.
    let words = path.words();
    Ok(PathBuf::from(OsString::from_wide(words)))
}

/// Owned, aligned SID data. The descriptor copy never borrows a token buffer.
pub(super) struct Owner(Vec<u32>);

impl Owner {
    pub(super) fn current() -> io::Result<Self> {
        ensure_default_owner()?;
        let (token, _) = effective_token(TOKEN_QUERY)?;
        Self::from_token(token.as_handle())
    }

    #[allow(unsafe_code)]
    fn from_token(token: BorrowedHandle<'_>) -> io::Result<Self> {
        let data = token_information(token, TokenUser, size_of::<TOKEN_USER>())?;
        // SAFETY: The aligned buffer holds the TOKEN_USER and SID through CopySid.
        unsafe {
            let sid = (*data.as_ptr().cast::<TOKEN_USER>()).User.Sid;
            if sid.is_null() || IsValidSid(sid) == 0 {
                return Err(denied("invalid TokenUser SID"));
            }
            let length = GetLengthSid(sid);
            let mut owned = vec![0_u32; (length as usize).div_ceil(size_of::<u32>())];
            check(CopySid(length, owned.as_mut_ptr().cast(), sid))?;
            Ok(Self(owned))
        }
    }

    pub(super) fn is_current(&self) -> io::Result<bool> {
        Ok(self.0 == Self::current()?.0)
    }

    fn sid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    #[allow(unsafe_code)]
    fn matches(&self, sid: PSID) -> bool {
        // SAFETY: Callers pass a validated SID held by a security descriptor.
        unsafe { EqualSid(self.sid(), sid) != 0 }
    }

    #[allow(unsafe_code)]
    fn trusted_ancestor(&self, sid: PSID) -> bool {
        // SAFETY: sid is validated and the well-known SID array is aligned.
        self.matches(sid)
            || unsafe {
                IsWellKnownSid(sid, WinLocalSystemSid) != 0
                    || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
                    || EqualSid(sid, TRUSTED_INSTALLER_SID.as_ptr().cast_mut().cast()) != 0
            }
    }
}

struct Acl(Vec<u32>);

impl Acl {
    fn new(owner: &Owner, policy: Policy) -> io::Result<Self> {
        let aces: &[(u8, u32)] = match policy {
            Policy::Directory => &[
                (CONTAINER_INHERIT, DIRECTORY),
                (
                    OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY,
                    INHERITED_FILE,
                ),
            ],
            Policy::Mutable => &[(0, MUTABLE)],
            Policy::Sealed => &[(0, SEALED)],
        };
        Self::allow(owner, aces)
    }

    #[allow(unsafe_code)]
    fn allow(owner: &Owner, aces: &[(u8, u32)]) -> io::Result<Self> {
        let ace_size = offset_of!(ACCESS_ALLOWED_ACE, SidStart) + owner.0.len() * size_of::<u32>();
        let bytes = size_of::<ACL>() + aces.len() * ace_size;
        let mut acl = Self(vec![0_u32; bytes.div_ceil(size_of::<u32>())]);
        let raw = acl.0.as_mut_ptr().cast();
        // SAFETY: The ACL buffer is aligned and includes room for all ACEs.
        unsafe {
            check(InitializeAcl(raw, bytes as u32, ACL_REVISION))?;
            for &(flags, mask) in aces {
                check(AddAccessAllowedAceEx(
                    raw,
                    ACL_REVISION,
                    flags.into(),
                    mask,
                    owner.sid(),
                ))?;
            }
        }
        Ok(acl)
    }
}

/// Owner-only explicit security attributes for a synchronous create call.
/// The caller receives a borrowed descriptor valid only during the callback.
pub fn with_owner_security<T>(
    access_mask: u32,
    create: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let owner = Owner::current()?;
    descriptor(
        &owner,
        &mut Acl::allow(&owner, &[(0, access_mask)])?,
        create,
    )
}

pub(super) fn with_private_security<T>(
    owner: &Owner,
    policy: Policy,
    create: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    descriptor(owner, &mut Acl::new(owner, policy)?, create)
}

#[allow(unsafe_code)]
fn descriptor<T>(
    owner: &Owner,
    acl: &mut Acl,
    create: impl FnOnce(&SECURITY_ATTRIBUTES) -> io::Result<T>,
) -> io::Result<T> {
    let mut sd = SECURITY_DESCRIPTOR::default();
    let raw = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
    // SAFETY: The absolute descriptor and both backing allocations stay live
    // and unmoved throughout the synchronous create call.
    unsafe {
        check(InitializeSecurityDescriptor(
            raw,
            SECURITY_DESCRIPTOR_REVISION,
        ))?;
        check(SetSecurityDescriptorOwner(raw, owner.sid(), 0))?;
        check(SetSecurityDescriptorDacl(
            raw,
            1,
            acl.0.as_mut_ptr().cast(),
            0,
        ))?;
        check(SetSecurityDescriptorControl(
            raw,
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        ))?;
    }
    create(&SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: raw,
        bInheritHandle: 0,
    })
}

struct SecurityAllocation(NonNull<c_void>);

impl Drop for SecurityAllocation {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo transferred a LocalFree allocation.
        unsafe { LocalFree(self.0.as_ptr()) };
    }
}

/// String SID of the effective owner used by private pipe descriptors.
pub fn current_owner_sid() -> io::Result<String> {
    let owner = Owner::current()?;
    owner_sid_string(owner.sid())
}

/// A private object was opened with an owner other than the effective user.
#[derive(Debug)]
pub struct UnexpectedOwner {
    /// Path resolved from the checked handle, or the path query error.
    pub path: io::Result<PathBuf>,
    /// Actual owner in string SID format, or the SID conversion error.
    pub actual_sid: io::Result<String>,
}

impl fmt::Display for UnexpectedOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            Ok(path) => write!(f, "private object {}", path.display())?,
            Err(error) => write!(f, "private object (path unavailable: {error})")?,
        }
        match &self.actual_sid {
            Ok(sid) => write!(f, " is owned by SID {sid}")?,
            Err(error) => write!(f, " has an unexpected owner (SID unavailable: {error})")?,
        }
        write!(
            f,
            ". Re-create it as the current user or re-own it to that user."
        )
    }
}

impl std::error::Error for UnexpectedOwner {}

#[allow(unsafe_code)]
fn owner_sid_string(sid: PSID) -> io::Result<String> {
    let mut raw = null_mut();
    // SAFETY: The SID is validated and raw receives an allocated UTF-16 string.
    unsafe {
        check(ConvertSidToStringSidW(sid, &mut raw))?;
        let allocation =
            SecurityAllocation(NonNull::new(raw.cast()).ok_or(io::ErrorKind::InvalidData)?);
        let start = allocation.0.as_ptr().cast::<u16>();
        let mut length = 0;
        while *start.add(length) != 0 {
            length += 1;
        }
        Ok(String::from_utf16_lossy(std::slice::from_raw_parts(
            start, length,
        )))
    }
}

#[allow(unsafe_code)]
fn opened_path(handle: BorrowedHandle<'_>) -> io::Result<PathBuf> {
    let flags = VOLUME_NAME_GUID | FILE_NAME_OPENED;
    // SAFETY: The handle is live and a null buffer with zero size queries capacity.
    let required =
        unsafe { GetFinalPathNameByHandleW(handle.as_raw_handle(), null_mut(), 0, flags) };
    if required == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut path = vec![0_u16; required as usize];
    // SAFETY: The writable buffer has the stated capacity, including the terminator.
    let length = unsafe {
        GetFinalPathNameByHandleW(handle.as_raw_handle(), path.as_mut_ptr(), required, flags)
    };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    if length >= required {
        return Err(io::Error::other("opened path length changed"));
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..length as usize])))
}

fn invalid_owner_or_dacl() -> io::Error {
    denied("missing or invalid owner/DACL")
}

#[allow(unsafe_code)]
fn inspect<T>(
    handle: BorrowedHandle<'_>,
    validate: impl FnOnce(PSID, bool, Option<NonNull<ACL>>) -> io::Result<T>,
) -> io::Result<T> {
    let (mut owner, mut acl, mut sd) = (null_mut(), null_mut(), null_mut());
    // SAFETY: The out pointers are writable and the handle is held throughout.
    status(unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        )
    })?;
    let sd =
        SecurityAllocation(NonNull::new(sd).ok_or_else(|| denied("missing security descriptor"))?);
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: Non-null owner/ACL pointers refer into the live descriptor.
    unsafe {
        check(GetSecurityDescriptorControl(
            sd.0.as_ptr(),
            &mut control,
            &mut revision,
        ))?;
        if owner.is_null() || IsValidSid(owner) == 0 {
            return Err(invalid_owner_or_dacl());
        }
        let acl = NonNull::new(acl).filter(|acl| IsValidAcl(acl.as_ptr()) != 0);
        validate(owner, control & SE_DACL_PROTECTED != 0, acl)
    }
}

#[allow(unsafe_code)]
fn aces(
    acl: &ACL,
    mut observe: impl FnMut(ACE_HEADER, u32, PSID) -> io::Result<()>,
) -> io::Result<()> {
    for index in 0..u32::from(acl.AceCount) {
        let mut raw = null_mut();
        // SAFETY: inspect validated the ACL. Ordinary allow and deny ACEs
        // have identical layouts. Check the inline SID's extent before use.
        unsafe {
            check(GetAce(acl, index, &mut raw))?;
            let header = *raw.cast::<ACE_HEADER>();
            let sid_offset = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            let size = usize::from(header.AceSize);
            if !matches!(header.AceType, ALLOW | DENY) || size < sid_offset + 8 {
                return Err(denied("unsupported DACL entry"));
            }
            let inline = raw.cast::<u8>().add(sid_offset);
            let sid_length = 8 + 4 * usize::from(*inline.add(1));
            if sid_offset + sid_length > size || IsValidSid(inline.cast()) == 0 {
                return Err(denied("invalid DACL entry SID"));
            }
            observe(
                header,
                (*raw.cast::<ACCESS_ALLOWED_ACE>()).Mask,
                inline.cast(),
            )?;
        }
    }
    Ok(())
}

pub(super) fn verify_private(
    handle: BorrowedHandle<'_>,
    owner: &Owner,
    policy: Policy,
) -> io::Result<()> {
    inspect_private(handle, owner, policy, |_| Ok(()))
}

#[allow(unsafe_code)]
fn inspect_private<T>(
    handle: BorrowedHandle<'_>,
    owner: &Owner,
    policy: Policy,
    verified: impl FnOnce(NonNull<ACL>) -> io::Result<T>,
) -> io::Result<T> {
    inspect(handle, |actual, protected, acl| {
        if !owner.matches(actual) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                UnexpectedOwner {
                    path: opened_path(handle),
                    actual_sid: owner_sid_string(actual),
                },
            ));
        }
        let acl = acl.ok_or_else(invalid_owner_or_dacl)?;
        if !protected && policy != Policy::Mutable {
            return Err(denied("unprotected DACL"));
        }
        let mut effective = 0;
        let mut files_inherit = false;
        // SAFETY: inspect validated the ACL and holds its allocation live.
        aces(unsafe { acl.as_ref() }, |header, mask, sid| {
            if header.AceType != ALLOW || !owner.matches(sid) {
                return Err(denied("DACL grants access outside the owner policy"));
            }
            match policy {
                Policy::Directory if header.AceFlags == CONTAINER_INHERIT && mask == DIRECTORY => {
                    effective |= mask;
                }
                Policy::Directory
                    if header.AceFlags == (OBJECT_INHERIT | CONTAINER_INHERIT | INHERIT_ONLY)
                        && matches!(mask, INHERITED_FILE | LEGACY_INHERITED_FILE) =>
                {
                    files_inherit = true;
                }
                // Only an inherited entry may add FILE_EXECUTE. Explicit
                // private files, such as the wallet, stay exactly MUTABLE.
                Policy::Mutable
                    if header.AceFlags == if protected { 0 } else { INHERITED }
                        && (mask == MUTABLE || (!protected && mask == INHERITED_FILE)) =>
                {
                    effective |= mask;
                }
                Policy::Sealed if header.AceFlags == 0 && mask == SEALED => {
                    effective |= mask;
                }
                _ => return Err(denied("unexpected private DACL entry")),
            }
            Ok(())
        })?;
        let valid = match policy {
            Policy::Directory => effective == DIRECTORY && files_inherit,
            Policy::Mutable => effective == MUTABLE || (!protected && effective == INHERITED_FILE),
            Policy::Sealed => effective == SEALED,
        };
        if !valid {
            return Err(denied("incomplete private DACL"));
        }
        verified(acl)
    })
}

#[allow(unsafe_code)]
pub(super) fn verify_ancestor(handle: BorrowedHandle<'_>, owner: &Owner) -> io::Result<()> {
    inspect(handle, |actual, _, acl| {
        let acl = acl.ok_or_else(invalid_owner_or_dacl)?;
        verify_ancestor_acl(
            actual,
            // SAFETY: inspect validated the ACL and holds its allocation live.
            unsafe { acl.as_ref() },
            owner,
            || is_volume_root(handle),
        )
    })
}

#[allow(unsafe_code)]
fn is_volume_root(handle: BorrowedHandle<'_>) -> io::Result<bool> {
    // The volume-relative root name is a single backslash. A longer name
    // returns the required capacity, including the terminating NUL.
    let mut path = [0_u16; 2];
    // SAFETY: The handle is live and the buffer has the stated capacity.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            handle.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            VOLUME_NAME_NONE | FILE_NAME_OPENED,
        )
    };
    if length == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(length == 1 && path[0] == u16::from(b'\\'))
}

#[allow(unsafe_code)]
fn verify_ancestor_acl(
    actual: PSID,
    acl: &ACL,
    owner: &Owner,
    is_volume_root: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    if !owner.trusted_ancestor(actual) {
        return Err(denied("untrusted directory owner"));
    }
    const FILE_MAPPING: GENERIC_MAPPING = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut untrusted_delete = false;
    aces(acl, |header, mut mask, sid| {
        if header.AceType != ALLOW
            || header.AceFlags & INHERIT_ONLY != 0
            || owner.trusted_ancestor(sid)
        {
            return Ok(());
        }
        // SAFETY: The mask is writable and the file mapping is initialized.
        unsafe { MapGenericMask(&mut mask, &FILE_MAPPING) };
        if mask & (WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD) != 0 {
            return Err(denied("untrusted directory mutation rights"));
        }
        untrusted_delete |= mask & DELETE != 0;
        Ok(())
    })?;
    // A volume root cannot be removed or renamed.
    if untrusted_delete && !is_volume_root()? {
        return Err(denied("untrusted directory mutation rights"));
    }
    Ok(())
}

pub(super) fn seal(handle: BorrowedHandle<'_>, owner: &Owner) -> io::Result<()> {
    set_protected_dacl(handle, &Acl::new(owner, Policy::Sealed)?)?;
    verify_private(handle, owner, Policy::Sealed)
}

#[allow(unsafe_code)]
fn set_protected_dacl(handle: BorrowedHandle<'_>, acl: &Acl) -> io::Result<()> {
    // SAFETY: WRITE_DAC is held on the file and Windows copies the live ACL.
    status(unsafe {
        SetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl.0.as_ptr().cast_mut().cast(),
            null_mut(),
        )
    })
}

struct RestoreDacl<'a> {
    handle: BorrowedHandle<'a>,
    original: Option<Acl>,
}

impl RestoreDacl<'_> {
    fn restore(&mut self) -> io::Result<()> {
        if let Some(acl) = &self.original {
            set_protected_dacl(self.handle, acl)?;
            self.original = None;
        }
        Ok(())
    }
}

impl Drop for RestoreDacl<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.restore() {
            use io::Write as _;
            let _ = writeln!(
                io::stderr(),
                "could not restore the sealed Windows file DACL: {error}"
            );
        }
    }
}

// Process termination between the two DACL writes skips restoration.
// A subsequent sealed open rejects the temporary owner-only mask. If a link
// was installed, the usual single-link check also rejects both names.
#[allow(unsafe_code)]
pub(super) fn with_sealed_link_access<T>(
    handle: BorrowedHandle<'_>,
    owner: &Owner,
    link: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let original = inspect_private(handle, owner, Policy::Sealed, |acl| {
        // SAFETY: The validated ACL occupies AclSize bytes in the live descriptor.
        let bytes = usize::from(unsafe { (*acl.as_ptr()).AclSize });
        let mut copy = vec![0_u32; bytes.div_ceil(size_of::<u32>())];
        // SAFETY: The validated ACL occupies AclSize bytes in the live descriptor.
        unsafe {
            std::ptr::copy_nonoverlapping(
                acl.as_ptr().cast::<u8>(),
                copy.as_mut_ptr().cast(),
                bytes,
            );
        }
        Ok(Acl(copy))
    })?;
    let temporary = Acl::allow(owner, &[(0, SEALED | FILE_WRITE_ATTRIBUTES)])?;
    let mut restore = RestoreDacl {
        handle,
        original: Some(original),
    };
    set_protected_dacl(handle, &temporary)?;
    let result = link();
    restore.restore()?;
    result
}

#[cfg(test)]
#[allow(unsafe_code)]
pub(super) fn check_temporary_link_dacl(
    handle: BorrowedHandle<'_>,
    owner: &Owner,
) -> io::Result<(String, u32)> {
    inspect(handle, |actual, protected, acl| {
        if !owner.matches(actual) || !protected {
            return Err(denied("unexpected temporary link owner or DACL protection"));
        }
        let acl = acl.ok_or_else(invalid_owner_or_dacl)?;
        let mut observed = None;
        // SAFETY: inspect keeps the descriptor and its validated ACL live.
        aces(unsafe { acl.as_ref() }, |header, mask, sid| {
            if observed.is_some()
                || header.AceType != ALLOW
                || header.AceFlags != 0
                || !owner.matches(sid)
                || mask != (SEALED | FILE_WRITE_ATTRIBUTES)
            {
                return Err(denied("unexpected temporary link DACL entry"));
            }
            observed = Some(mask);
            Ok(())
        })?;
        Ok((
            owner_sid_string(actual)?,
            observed.ok_or_else(invalid_owner_or_dacl)?,
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::{
        Foundation::{GENERIC_ALL, GENERIC_WRITE},
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
        },
        Storage::FileSystem::{
            FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
            FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, SYNCHRONIZE,
        },
    };

    const ACCOUNT: &str = "S-1-5-21-1-2-3-1001";
    const OTHER_ACCOUNT: &str = "S-1-5-21-1-2-3-1002";
    const MODIFY: u32 = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

    #[allow(unsafe_code)]
    fn verify_fixture(owner: &str, entries: &str, root: bool) -> io::Result<()> {
        // Binary SID for ACCOUNT.
        let account = Owner(vec![0x0000_0501, 0x0500_0000, 21, 1, 2, 3, 1001]);
        let sddl: Vec<_> = format!("O:{owner}D:P{entries}")
            .encode_utf16()
            .chain([0])
            .collect();
        let mut raw = null_mut();
        // SAFETY: The input is terminated and the output pointer is writable.
        unsafe {
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SECURITY_DESCRIPTOR_REVISION,
                &mut raw,
                null_mut(),
            ))?;
            let descriptor = SecurityAllocation(NonNull::new(raw).unwrap());
            let (mut owner, mut acl) = (null_mut(), null_mut());
            let (mut present, mut defaulted) = (0, 0);
            check(GetSecurityDescriptorOwner(
                descriptor.0.as_ptr(),
                &mut owner,
                &mut defaulted,
            ))?;
            check(GetSecurityDescriptorDacl(
                descriptor.0.as_ptr(),
                &mut present,
                &mut acl,
                &mut defaulted,
            ))?;
            assert!(present != 0 && !acl.is_null() && IsValidAcl(acl) != 0);
            assert!(!owner.is_null() && IsValidSid(owner) != 0);
            verify_ancestor_acl(owner, &*acl, &account, || Ok(root))
        }
    }

    #[test]
    fn win_default_profile_ancestor_acls() {
        const CAPABILITY: &str = "S-1-15-3-1";
        const TRUSTED: &str = "(A;;FA;;;BA)(A;;FA;;;SY)";
        let root_cap = SYNCHRONIZE | FILE_READ_DATA | FILE_TRAVERSE | FILE_READ_ATTRIBUTES;
        let users_cap = SYNCHRONIZE | FILE_READ_DATA | FILE_TRAVERSE;
        let profile_cap = SYNCHRONIZE | FILE_TRAVERSE;
        let root = format!(
            "{TRUSTED}(A;;{MODIFY:#x};;;AU)(A;OICIIO;{MODIFY:#x};;;AU)\
             (A;;FRFX;;;BU)(A;;{root_cap:#x};;;{CAPABILITY})"
        );
        let users = format!(
            "{TRUSTED}(A;;FRFX;;;BU)(A;;FRFX;;;WD)(A;OICIIO;FRFX;;;BU)\
             (A;OICIIO;FRFX;;;WD)(A;;{users_cap:#x};;;{CAPABILITY})"
        );
        let profile = format!("{TRUSTED}(A;;FA;;;{ACCOUNT})(A;;{profile_cap:#x};;;{CAPABILITY})");
        for (path, owner, acl, is_root) in [
            (r"C:\", "BA", &root, true),
            (r"C:\Users", "SY", &users, false),
            (r"C:\Users\fixture", ACCOUNT, &profile, false),
            (r"C:\Users\fixture\AppData", ACCOUNT, &profile, false),
            (r"C:\Users\fixture\AppData\Local", ACCOUNT, &profile, false),
            (
                r"C:\Users\fixture\AppData\Local\Temp",
                ACCOUNT,
                &profile,
                false,
            ),
        ] {
            verify_fixture(owner, acl, is_root).unwrap_or_else(|error| panic!("{path}: {error}"));
        }
    }

    #[test]
    fn win_ancestor_replacement_rights() {
        for (right, mask, flags, root, allowed) in [
            ("WRITE_DAC", WRITE_DAC, "", false, false),
            ("WRITE_OWNER", WRITE_OWNER, "", false, false),
            ("GENERIC_ALL", GENERIC_ALL, "", false, false),
            ("DELETE on a non-root", DELETE, "", false, false),
            ("FILE_DELETE_CHILD", FILE_DELETE_CHILD, "", false, false),
            (
                "FILE_DELETE_CHILD on the root",
                FILE_DELETE_CHILD,
                "",
                true,
                false,
            ),
            ("FILE_ADD_FILE", FILE_ADD_FILE, "", false, true),
            (
                "FILE_ADD_SUBDIRECTORY",
                FILE_ADD_SUBDIRECTORY,
                "",
                false,
                true,
            ),
            (
                "FILE_WRITE_ATTRIBUTES",
                FILE_WRITE_ATTRIBUTES,
                "",
                false,
                true,
            ),
            ("FILE_WRITE_EA", FILE_WRITE_EA, "", false, true),
            ("GENERIC_WRITE", GENERIC_WRITE, "", false, true),
            ("inherit-only modify", MODIFY, "OICIIO", false, true),
            ("DELETE on the root", DELETE, "", true, true),
        ] {
            let acl = format!("(A;;FA;;;{ACCOUNT})(A;{flags};{mask:#x};;;{OTHER_ACCOUNT})");
            let result = verify_fixture(ACCOUNT, &acl, root);
            if allowed {
                result.unwrap_or_else(|error| panic!("{right}: {error}"));
            } else {
                let error = result.expect_err(right);
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{right}");
                assert_eq!(
                    error.to_string(),
                    "untrusted directory mutation rights",
                    "{right}"
                );
            }
        }
    }
}
