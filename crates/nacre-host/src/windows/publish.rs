//! Windows directory namespace operations on verified handles.

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions},
    io,
    mem::{offset_of, size_of},
    num::NonZeroU64,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle, FromRawHandle},
    },
    ptr::{null, null_mut},
};

use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_SYNCHRONOUS_IO_NONALERT,
            FileRenameInformation, NtOpenFile, NtSetInformationFile,
        },
    },
    Win32::{
        Foundation::{
            ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_FUNCTION, ERROR_INVALID_LEVEL,
            ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, GENERIC_WRITE, OBJ_CASE_INSENSITIVE,
            OBJ_DONT_REPARSE, RtlNtStatusToDosError, UNICODE_STRING,
        },
        Storage::FileSystem::{
            DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
            FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo,
            FileDispositionInfoEx, FileRenameInfo, FlushFileBuffers, SYNCHRONIZE,
            SetFileInformationByHandle,
        },
        System::IO::IO_STATUS_BLOCK,
    },
};

use crate::publish::{DirectorySync, Entry, PublishError};

use super::{
    capacity::{DiskBudget, file_identity},
    check,
    files::{Stamp, changed, stamp},
};

pub(crate) use super::files::Name;
pub use super::files::{Directory, FileIdentity as EntryIdentity};

const OPEN_FLAGS: u32 = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
const SHARE_READ_WRITE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
const SHARE_ALL: u32 = SHARE_READ_WRITE | FILE_SHARE_DELETE;

pub(crate) fn name(parent: &Directory, name: &OsStr) -> io::Result<Name> {
    let name = Name::native(name)?;
    parent.check_name(&name)?;
    Ok(name)
}

pub(crate) fn open_entry(
    parent: &Directory,
    name: &Name,
    expected: EntryIdentity,
) -> io::Result<File> {
    parent.revalidate()?;
    let file = open_relative(parent, name)?;
    parent.revalidate()?;
    if verify_live_entry(stamp(file.as_handle())?)?.identity != expected {
        return Err(changed());
    }
    verify_live_entry(parent.verify_name(name, expected)?)?;
    Ok(file)
}

#[allow(unsafe_code)]
fn open_relative(parent: &Directory, name: &Name) -> io::Result<File> {
    let bytes =
        u16::try_from(size_of_val(name.units())).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut component = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.units().as_ptr().cast_mut(),
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: parent.handle().as_raw_handle(),
        ObjectName: &mut component,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: The parent handle, counted component and output buffers are
    // live. The call opens synchronously without following reparse points.
    let status = unsafe {
        NtOpenFile(
            &mut handle,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attrs,
            &mut status_block,
            SHARE_READ_WRITE,
            FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        )
    };
    if status < 0 {
        // SAFETY: Convert the NT status returned by the call above.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    // SAFETY: Successful NtOpenFile transferred ownership of the handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn verify_live_entry(evidence: Stamp) -> io::Result<Stamp> {
    if evidence.delete_pending || evidence.links == 0 || (evidence.directory && evidence.links != 1)
    {
        return Err(changed());
    }
    Ok(evidence)
}

fn unsupported(error: &io::Error) -> bool {
    error.raw_os_error().is_some_and(|code| {
        matches!(
            code as u32,
            ERROR_INVALID_FUNCTION
                | ERROR_INVALID_LEVEL
                | ERROR_NOT_SUPPORTED
                | ERROR_CALL_NOT_IMPLEMENTED
        )
    })
}

pub(crate) fn publish(
    stage: &Entry<'_>,
    parent: &Directory,
    name: &Name,
) -> Result<(), PublishError> {
    stage.parent.revalidate()?;
    parent.revalidate()?;
    let evidence = stamp(stage.file.as_handle())?.require_single_link()?;
    if !evidence.directory {
        return Err(io::Error::from(io::ErrorKind::NotADirectory).into());
    }
    stage
        .parent
        .verify_name(&stage.name, evidence.identity)?
        .require_single_link()?;
    if stage.parent.identity() == parent.identity()
        && parent
            .with_native_path(|path| {
                let found = OpenOptions::new()
                    .access_mode(FILE_READ_ATTRIBUTES)
                    .share_mode(SHARE_ALL)
                    .custom_flags(OPEN_FLAGS)
                    .open(path.join(name.to_os_string()))?;
                file_identity(found.as_handle())
            })
            .is_ok_and(|id| id == evidence.identity)
    {
        return Err(PublishError::AlreadyExists);
    }

    rename_new(&stage.file, parent, name)
}

#[allow(unsafe_code)]
fn rename_new(file: &File, parent: &Directory, name: &Name) -> Result<(), PublishError> {
    // Both classic rename classes take the same record on supported targets.
    const {
        assert!(size_of::<FILE_RENAME_INFO>() == size_of::<FILE_RENAME_INFORMATION>());
        assert!(
            offset_of!(FILE_RENAME_INFO, Anonymous)
                == offset_of!(FILE_RENAME_INFORMATION, Anonymous)
        );
        assert!(
            offset_of!(FILE_RENAME_INFO, RootDirectory)
                == offset_of!(FILE_RENAME_INFORMATION, RootDirectory)
        );
        assert!(
            offset_of!(FILE_RENAME_INFO, FileNameLength)
                == offset_of!(FILE_RENAME_INFORMATION, FileNameLength)
        );
        assert!(
            offset_of!(FILE_RENAME_INFO, FileName) == offset_of!(FILE_RENAME_INFORMATION, FileName)
        );
    }

    let start = offset_of!(FILE_RENAME_INFO, FileName);
    let length = size_of_val(name.units());
    let bytes = size_of::<FILE_RENAME_INFO>() + length;
    let mut buffer = vec![0_usize; bytes.div_ceil(size_of::<usize>())];
    let record = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: The aligned zeroed buffer covers the header, UTF-16 component
    // and terminator. Both handles stay live through the synchronous call.
    let result = check(unsafe {
        (*record).Anonymous.ReplaceIfExists = false;
        (*record).RootDirectory = parent.handle().as_raw_handle();
        (*record).FileNameLength = length as u32;
        std::ptr::copy_nonoverlapping(
            name.units().as_ptr(),
            buffer.as_mut_ptr().cast::<u8>().add(start).cast(),
            name.units().len(),
        );
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            record.cast(),
            bytes as u32,
        )
    });
    // Some Win32 versions reject a non-null RootDirectory before handling the
    // rename. Retry that form through the native API with the same two handles
    // and ReplaceIfExists still false.
    let (operation, result) = if result
        .as_ref()
        .is_err_and(|error| error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32))
    {
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: The record layouts match. The source handle is synchronous
        // and both handles and the record stay live throughout the call.
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut status_block,
                record.cast(),
                bytes as u32,
                FileRenameInformation,
            )
        };
        let result = if status < 0 {
            // SAFETY: Convert the NT status returned by the call above.
            Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(status) } as i32,
            ))
        } else {
            Ok(())
        };
        ("FileRenameInformation(ReplaceIfExists = false)", result)
    } else {
        ("FileRenameInfo(ReplaceIfExists = false)", result)
    };
    match result {
        Err(source) if unsupported(&source) => Err(PublishError::Unsupported { operation, source }),
        result => result.map_err(PublishError::from),
    }
}

#[allow(unsafe_code)]
pub(crate) fn sync(parent: &Directory) -> io::Result<DirectorySync> {
    parent.with_native_path(|path| {
        let file = OpenOptions::new()
            .access_mode(GENERIC_WRITE | FILE_READ_ATTRIBUTES)
            .share_mode(SHARE_ALL)
            .custom_flags(OPEN_FLAGS)
            .open(path)?;
        let evidence = stamp(file.as_handle())?;
        if !evidence.directory || evidence.identity != parent.identity() || evidence.delete_pending
        {
            return Err(changed());
        }
        // SAFETY: The verified directory handle is live and has GENERIC_WRITE.
        check(unsafe { FlushFileBuffers(file.as_raw_handle()) })?;
        Ok(DirectorySync::Flushed)
    })
}

pub(crate) fn allocation_unit(directory: &Directory) -> io::Result<NonZeroU64> {
    directory.revalidate()?;
    let budget = DiskBudget::new(directory.handle().try_clone_to_owned()?)?;
    Ok(budget.measure()?.allocation_unit)
}

#[allow(unsafe_code)]
pub(crate) fn remove(entry: &Entry<'_>) -> io::Result<()> {
    entry.parent.revalidate()?;
    let evidence = verify_live_entry(stamp(entry.file.as_handle())?)?;
    verify_live_entry(entry.parent.verify_name(&entry.name, evidence.identity)?)?;

    // The handle was opened through the staged link. Disposition applies to
    // that link even when other names have the same file ID.
    let extended = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: This is a live verified handle with DELETE access. The record
    // type and length match the information class.
    let result = check(unsafe {
        SetFileInformationByHandle(
            entry.file.as_raw_handle(),
            FileDispositionInfoEx,
            (&extended as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    });
    match result {
        Err(error)
            if unsupported(&error)
                || error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) => {}
        result => return result,
    }

    let legacy = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: The same verified handle is still live. The legacy class takes
    // a FILE_DISPOSITION_INFO record and removes the entry on close.
    check(unsafe {
        SetFileInformationByHandle(
            entry.file.as_raw_handle(),
            FileDispositionInfo,
            (&legacy as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    })
}
