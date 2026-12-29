//! Pin a packaged executable with an owner-only executable DACL.
#![allow(unsafe_code)]

use std::{
    ffi::c_void,
    fs::{File, OpenOptions},
    io,
    mem::offset_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle},
    },
    path::Path,
    ptr::{NonNull, null_mut},
};

use nacre_host::windows::{
    files::{Directory, FileIdentity, Name, stamp},
    security::with_owner_security,
};

const FILE_SHARE_READ: u32 = 1;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const SE_FILE_OBJECT: i32 = 1;
const OWNER_AND_DACL: u32 = 0x0000_0005;
const ACL_SIZE_INFORMATION: u32 = 2;
const SE_DACL_PROTECTED: u16 = 0x1000;
const ACCESS_ALLOWED_ACE: u8 = 0;
const INHERIT_ONLY_ACE: u8 = 0x08;
const EXECUTE_OR_GENERIC: u32 = 0x0020 | GENERIC_EXECUTE | 0x1000_0000;

#[repr(C)]
struct AclSize {
    count: u32,
    used: u32,
    free: u32,
}

#[repr(C)]
struct Ace {
    kind: u8,
    flags: u8,
    size: u16,
    mask: u32,
    sid: u32,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(
        handle: *mut c_void,
        object: i32,
        requested: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut c_void,
        sacl: *mut *mut c_void,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetAce(acl: *const c_void, index: u32, ace: *mut *mut c_void) -> i32;
    fn GetSecurityDescriptorOwner(
        descriptor: *mut c_void,
        owner: *mut *mut c_void,
        defaulted: *mut i32,
    ) -> i32;
    fn GetSecurityDescriptorControl(
        descriptor: *mut c_void,
        flags: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn GetAclInformation(acl: *mut c_void, output: *mut c_void, bytes: u32, kind: u32) -> i32;
    fn IsValidSid(sid: *mut c_void) -> i32;
    fn EqualSid(left: *mut c_void, right: *mut c_void) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(allocation: *mut c_void) -> *mut c_void;
}

struct Allocation(NonNull<c_void>);

impl Drop for Allocation {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
        unsafe { LocalFree(self.0.as_ptr()) };
    }
}

pub(crate) fn pin(
    directory: &Directory,
    path: &Path,
    name: &Name,
) -> io::Result<(File, FileIdentity)> {
    directory.revalidate()?;
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_EXECUTE)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path.join(name.to_os_string()))?;
    let identity = stamp(file.as_handle())?.require_single_link()?.identity;
    directory
        .verify_name(name, identity)?
        .require_single_link()?;
    check_file_owner(&file)?;
    directory
        .verify_name(name, identity)?
        .require_single_link()?;
    Ok((file, identity))
}

fn check_file_owner(file: &File) -> io::Result<()> {
    let denied = || io::Error::from(io::ErrorKind::PermissionDenied);
    let mut actual = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    // SAFETY: the live file handle has READ_CONTROL, and the requested
    // output pointers remain writable. Owner and ACL borrow the descriptor.
    let result = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_AND_DACL,
            &mut actual,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result as i32));
    }
    let descriptor = Allocation(NonNull::new(descriptor).ok_or_else(denied)?);
    let mut flags = 0;
    let mut revision = 0;
    // SAFETY: the descriptor stays live and both outputs are writable.
    if unsafe { GetSecurityDescriptorControl(descriptor.0.as_ptr(), &mut flags, &mut revision) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    if acl.is_null() || actual.is_null() || flags & SE_DACL_PROTECTED == 0 {
        return Err(denied());
    }
    with_owner_security(READ_CONTROL, |template| {
        let mut owner = null_mut();
        let mut defaulted = 0;
        // SAFETY: the borrowed descriptor and outputs live through this call.
        if unsafe {
            GetSecurityDescriptorOwner(template.lpSecurityDescriptor, &mut owner, &mut defaulted)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: these are SIDs returned by valid live OS descriptors.
        if owner.is_null() || unsafe { EqualSid(owner, actual) } == 0 {
            return Err(denied());
        }
        let mut size = AclSize {
            count: 0,
            used: 0,
            free: 0,
        };
        // SAFETY: acl is present in the live file descriptor and size is writable.
        if unsafe {
            GetAclInformation(
                acl,
                std::ptr::from_mut(&mut size).cast(),
                size_of::<AclSize>() as u32,
                ACL_SIZE_INFORMATION,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut executable = false;
        for index in 0..size.count {
            let mut raw = null_mut();
            // SAFETY: index is within the reported ACL range and raw is writable.
            if unsafe { GetAce(acl, index, &mut raw) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if raw.is_null() {
                return Err(denied());
            }
            // SAFETY: GetAce has returned at least its four-byte ACE header.
            let (kind, flags, bytes) = unsafe {
                let header = raw.cast::<u8>();
                (*header, *header.add(1), *raw.cast::<u16>().add(1))
            };
            // A SID requires an eight-byte header and may have subauthorities.
            if kind != ACCESS_ALLOWED_ACE || (bytes as usize) < offset_of!(Ace, sid) + 8 {
                return Err(denied());
            }
            // SAFETY: this allow ACE has room for the mask and SID header,
            // and belongs to the validated ACL held by the live descriptor.
            let (mask, sid) = unsafe {
                let ace = raw.cast::<Ace>();
                (
                    (*ace).mask,
                    std::ptr::addr_of_mut!((*ace).sid).cast::<c_void>(),
                )
            };
            // SAFETY: the previous length check established the SID header.
            let subauthorities = unsafe { *sid.cast::<u8>().add(1) } as usize;
            if offset_of!(Ace, sid) + 8 + 4 * subauthorities > bytes as usize {
                return Err(denied());
            }
            // SAFETY: the SID is bounded by the validated ACE's allocation.
            if unsafe { IsValidSid(sid) == 0 || EqualSid(owner, sid) == 0 } {
                return Err(denied());
            }
            executable |= flags & INHERIT_ONLY_ACE == 0 && mask & EXECUTE_OR_GENERIC != 0;
        }
        executable.then_some(()).ok_or_else(denied)
    })
}

#[cfg(test)]
pub(crate) fn create_fixture_image(path: &Path) -> io::Result<File> {
    use std::{
        os::windows::{ffi::OsStrExt, io::FromRawHandle},
        ptr::null,
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            path: *const u16,
            access: u32,
            share: u32,
            security: *const c_void,
            creation: u32,
            flags: u32,
            template: *mut c_void,
        ) -> *mut c_void;
    }

    const OWNER_IMAGE_ACCESS: u32 = 0x0017_01bf;
    const CREATE_NEW: u32 = 1;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    // Verbatim Win32 paths require native separators even when the caller
    // built a DOS path with forward slashes.
    let mut path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .map(|unit| {
            if unit == u16::from(b'/') {
                u16::from(b'\\')
            } else {
                unit
            }
        })
        .collect();
    if path.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Win32 long paths are explicit. Fixture paths have already passed Root.
    let prefix: Vec<_> = r"\\?\".encode_utf16().collect();
    if !path.starts_with(&prefix) {
        path.splice(0..0, prefix);
    }
    path.push(0);
    with_owner_security(OWNER_IMAGE_ACCESS, |security| {
        // SAFETY: the terminated path and protected descriptor are live.
        // Exclusive creation cannot write through a preexisting name.
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_WRITE,
                0,
                std::ptr::from_ref(security).cast(),
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                null::<c_void>().cast_mut(),
            )
        };
        if handle as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: CreateFileW returned a newly owned file handle.
        Ok(unsafe { File::from_raw_handle(handle) })
    })
}
