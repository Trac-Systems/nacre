//! An independent observer inherits its gate and null output handles only.
#![allow(unsafe_code)]

use std::{
    ffi::{OsStr, OsString, c_void},
    fs::{File, OpenOptions},
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsHandle, FromRawHandle, OwnedHandle, RawHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    time::{Duration, Instant},
};

use nacre_host::windows::{files::Directory, process::InheritedHandle};

use super::{
    Failure, OBSERVE, Options, home_router_arg, observer_refusal, relay_arg, unavailable_io,
};

const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
const STARTF_USESTDHANDLES: u32 = 0x100;
const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const DETACHED_PROCESS: u32 = 0x0000_0008;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;

#[repr(C)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    geometry: [u32; 7],
    flags: u32,
    show: u16,
    reserved_bytes: u16,
    reserved_data: *mut u8,
    input: RawHandle,
    output: RawHandle,
    error: RawHandle,
}

#[repr(C)]
struct StartupInfoEx {
    info: StartupInfo,
    attributes: *mut c_void,
}

#[repr(C)]
struct ProcessInfo {
    process: RawHandle,
    thread: RawHandle,
    pid: u32,
    tid: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn InitializeProcThreadAttributeList(
        attributes: *mut c_void,
        count: u32,
        flags: u32,
        size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        attributes: *mut c_void,
        flags: u32,
        kind: usize,
        value: *const c_void,
        size: usize,
        previous: *mut c_void,
        returned: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(attributes: *mut c_void);
    fn CreateProcessW(
        executable: *const u16,
        command: *mut u16,
        process_security: *const c_void,
        thread_security: *const c_void,
        inherit: i32,
        flags: u32,
        environment: *const u16,
        directory: *const u16,
        startup: *const StartupInfo,
        result: *mut ProcessInfo,
    ) -> i32;
    fn GetSystemWindowsDirectoryW(output: *mut u16, length: u32) -> u32;
    fn WaitForSingleObject(handle: RawHandle, time: u32) -> u32;
    fn GetExitCodeProcess(handle: RawHandle, code: *mut u32) -> i32;
    fn TerminateProcess(handle: RawHandle, exit: u32) -> i32;
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new() -> io::Result<Self> {
        let mut bytes = 0;
        // SAFETY: a null list requests the required storage size.
        let result = unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes) };
        let error = io::Error::last_os_error();
        if result != 0 || bytes == 0 || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(error);
        }
        let words = bytes.div_ceil(size_of::<usize>());
        let mut storage = Vec::new();
        storage
            .try_reserve_exact(words)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        storage.resize(words, 0);
        // SAFETY: aligned, writable storage covers the queried size.
        check(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut bytes)
        })?;
        Ok(Self(storage))
    }

    fn pointer(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the initialized list is freed before its backing allocation.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn terminated(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut units: Vec<_> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

fn quote_argument(command: &mut Vec<u16>, value: &OsStr) -> io::Result<()> {
    const QUOTE: u16 = b'"' as u16;
    const SLASH: u16 = b'\\' as u16;
    if !command.is_empty() {
        command.push(b' ' as u16);
    }
    command.push(QUOTE);
    let mut slashes = 0;
    for unit in value.encode_wide() {
        match unit {
            0 => return Err(io::ErrorKind::InvalidInput.into()),
            SLASH => slashes += 1,
            _ => {
                let escape = if unit == QUOTE { slashes + 1 } else { 0 };
                command.extend(std::iter::repeat_n(SLASH, slashes + escape));
                command.push(unit);
                slashes = 0;
            }
        }
        if command.len().saturating_add(slashes) >= 32767 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    command.extend(std::iter::repeat_n(SLASH, slashes * 2));
    command.push(QUOTE);
    if command.len() >= 32767 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

fn environment() -> io::Result<Vec<u16>> {
    // SAFETY: size zero permits a null buffer and reports the required units.
    let units = unsafe { GetSystemWindowsDirectoryW(null_mut(), 0) };
    if units == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut root = Vec::new();
    root.try_reserve_exact(units as usize)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    root.resize(units as usize, 0);
    // SAFETY: the buffer has the reported writable length in UTF-16 units.
    let written = unsafe { GetSystemWindowsDirectoryW(root.as_mut_ptr(), units) };
    if written == 0 {
        return Err(io::Error::last_os_error());
    }
    if written >= units || !Path::new(&OsString::from_wide(&root[..written as usize])).is_absolute()
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut block = Vec::new();
    #[cfg(nacre_nt1_cli_test)]
    if let Some(home) = std::env::var_os("NACRE_NT1_TEST_ACCOUNT_HOME") {
        block.extend("NACRE_NT1_TEST_ACCOUNT_HOME=".encode_utf16());
        block.extend(terminated(&home)?);
    }
    block.extend("SystemRoot=".encode_utf16());
    block.extend(&root[..written as usize]);
    block.push(0);
    // The requester's temporary directory, which the observer hands on to
    // the worker as its own.
    let temporary = super::temporary_directory();
    for name in ["TEMP=", "TMP="] {
        block.extend(name.encode_utf16());
        block.extend(terminated(&temporary)?);
    }
    block.push(0);
    Ok(block)
}

pub(super) fn start(
    executable: &Path,
    data: &Path,
    id: &str,
    options: Options,
    channel: &File,
) -> io::Result<OwnedHandle> {
    let directory = executable.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !executable.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let current = Directory::open(directory)?;
    let directory = terminated(directory.as_os_str())?;
    let application = terminated(executable.as_os_str())?;
    let mut command = Vec::new();
    for arg in [
        executable.as_os_str(),
        OsStr::new(OBSERVE),
        OsStr::new(id),
        data.as_os_str(),
        OsStr::new(options.kind),
        OsStr::new(options.check_label()),
        OsStr::new(home_router_arg(options)),
        OsStr::new(relay_arg(options)),
    ] {
        quote_argument(&mut command, arg)?;
    }
    command.push(0);
    let environment = environment()?;
    let null_file = OpenOptions::new().read(true).write(true).open(r"\\.\NUL")?;
    let null_output = InheritedHandle::duplicate(null_file.as_handle())?;
    let input = InheritedHandle::duplicate(channel.as_handle())?;
    let handles = [
        input.child_value() as RawHandle,
        null_output.child_value() as RawHandle,
    ];
    let mut attributes = Attributes::new()?;
    // SAFETY: the two inheritable handles and their array stay live until
    // process creation has read the complete attribute list.
    check(unsafe {
        UpdateProcThreadAttribute(
            attributes.pointer(),
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            handles.as_ptr().cast(),
            size_of_val(&handles),
            null_mut(),
            null_mut(),
        )
    })?;
    // SAFETY: StartupInfo and ProcessInfo contain only integers and raw pointers.
    let mut startup: StartupInfoEx = unsafe { std::mem::zeroed() };
    let mut result: ProcessInfo = unsafe { std::mem::zeroed() };
    startup.info.size = size_of::<StartupInfoEx>() as u32;
    startup.info.flags = STARTF_USESTDHANDLES;
    startup.info.input = handles[0];
    startup.info.output = handles[1];
    startup.info.error = handles[1];
    startup.attributes = attributes.pointer();
    current.revalidate()?;
    // SAFETY: the paths and mutable command are terminated, the Unicode
    // environment is double terminated, and the startup structures are live.
    // The observer has no job owned by MCP. Any enclosing runner job stays in
    // force, and detach prevents a console close from ending the observer.
    check(unsafe {
        CreateProcessW(
            application.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            environment.as_ptr(),
            directory.as_ptr(),
            &startup.info,
            &mut result,
        )
    })?;
    // SAFETY: successful CreateProcessW returns two independent owned handles.
    let process = unsafe { OwnedHandle::from_raw_handle(result.process) };
    drop(unsafe { OwnedHandle::from_raw_handle(result.thread) });
    Ok(process)
}

fn wait(process: &OwnedHandle, timeout: Duration) -> io::Result<Option<u32>> {
    use std::os::windows::io::AsRawHandle;

    let milliseconds = u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX - 1)
        .min(u32::MAX - 1);
    // SAFETY: the handle stays open and was returned by CreateProcessW.
    match unsafe { WaitForSingleObject(process.as_raw_handle(), milliseconds) } {
        WAIT_OBJECT_0 => {
            let mut raw = 0;
            // SAFETY: the output is writable and the signaled process is retained.
            check(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut raw) })?;
            Ok(Some(raw))
        }
        WAIT_TIMEOUT => Ok(None),
        _ => Err(io::Error::last_os_error()),
    }
}

pub(super) fn terminate(process: &OwnedHandle, timeout: Duration) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;

    if wait(process, Duration::ZERO)?.is_none() {
        // SAFETY: terminate only the originally created observer process.
        let result = unsafe { TerminateProcess(process.as_raw_handle(), 1) };
        if let Err(error) = check(result)
            && wait(process, Duration::ZERO)?.is_none()
        {
            return Err(error);
        }
    }
    wait(process, timeout)?.ok_or(io::ErrorKind::TimedOut)?;
    Ok(())
}

pub(super) fn abort(
    process: &OwnedHandle,
    error: io::Error,
    cleanup: Duration,
) -> Result<Failure, Failure> {
    let deadline = Instant::now() + cleanup;
    let grace = if super::pipe_closed(&error) {
        cleanup.saturating_sub(super::POLL)
    } else {
        super::POLL.min(cleanup)
    };
    if let Some(raw) = wait(process, grace).map_err(unavailable_io)? {
        return Ok(observer_refusal(i32::try_from(raw).ok()));
    }
    terminate(process, deadline.saturating_duration_since(Instant::now()))
        .map_err(unavailable_io)?;
    Ok(unavailable_io(error))
}
