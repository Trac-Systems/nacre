use std::{
    env, io,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    },
    ptr::{null, null_mut},
};

#[repr(C)]
struct StartupInfo {
    size: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    position_and_size: [u32; 7],
    flags: u32,
    show_window: u16,
    reserved_size: u16,
    reserved_bytes: *mut u8,
    stdin: RawHandle,
    stdout: RawHandle,
    stderr: RawHandle,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInfo {
    process: RawHandle,
    thread: RawHandle,
    process_id: u32,
    thread_id: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateProcessW(
        image: *const u16,
        command: *mut u16,
        process_attributes: *const core::ffi::c_void,
        thread_attributes: *const core::ffi::c_void,
        inherit: i32,
        flags: u32,
        environment: *const core::ffi::c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        info: *mut ProcessInfo,
    ) -> i32;
    fn TerminateProcess(process: RawHandle, exit: u32) -> i32;
    fn WaitForSingleObject(handle: RawHandle, millis: u32) -> u32;
}

fn probe_child() -> io::Result<i32> {
    const CREATE_SUSPENDED: u32 = 4;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let image: Vec<u16> = env::current_exe()?
        .as_os_str()
        .encode_wide()
        .chain([0])
        .collect();
    // SAFETY: STARTUPINFOW permits all fields except cb to be zero.
    let mut startup: StartupInfo = unsafe { std::mem::zeroed() };
    startup.size = size_of::<StartupInfo>() as u32;
    let mut info = ProcessInfo::default();
    // SAFETY: The image is NUL-terminated, startup is initialized, and info is writable.
    let created = unsafe {
        CreateProcessW(
            image.as_ptr(),
            null_mut(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED | CREATE_NO_WINDOW,
            null(),
            null(),
            &startup,
            &mut info,
        )
    };
    if created == 0 {
        return io::Error::last_os_error()
            .raw_os_error()
            .filter(|&code| code != 0)
            .ok_or_else(|| io::Error::other("CreateProcessW failed without a Win32 error"));
    }

    // SAFETY: Successful creation returns two owned handles. The child stays suspended.
    let (child, _thread) = unsafe {
        (
            OwnedHandle::from_raw_handle(info.process),
            OwnedHandle::from_raw_handle(info.thread),
        )
    };
    // SAFETY: Both calls use the live process handle returned by CreateProcessW.
    if unsafe { TerminateProcess(child.as_raw_handle(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { WaitForSingleObject(child.as_raw_handle(), 5000) } != 0 {
        return Err(io::Error::other("suspended child did not terminate"));
    }
    Ok(0)
}

fn main() {
    // Only failed CreateProcessW calls return their raw Win32 error to the broker.
    std::process::exit(probe_child().unwrap_or(0x2000_0000));
}
