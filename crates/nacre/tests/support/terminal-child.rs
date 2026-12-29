//! Test-only Windows process adapter. Give the subject real console stdin
//! while retaining the two output pipes inherited from the fixture driver.

use std::{
    env,
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, RawHandle},
    process::{self, Command},
    ptr::null_mut,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut std::ffi::c_void,
        disposition: u32,
        flags: u32,
        template: RawHandle,
    ) -> RawHandle;
    fn SetStdHandle(kind: u32, handle: RawHandle) -> i32;
    fn GetConsoleMode(handle: RawHandle, mode: *mut u32) -> i32;
    fn SetConsoleMode(handle: RawHandle, mode: u32) -> i32;
}

fn console_input() -> io::Result<File> {
    const GENERIC_READ_WRITE: u32 = 0xc000_0000;
    const FILE_SHARE_READ_WRITE: u32 = 3;
    const OPEN_EXISTING: u32 = 3;
    const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    let name: Vec<_> = "CONIN$\0".encode_utf16().collect();
    // SAFETY: name is terminated and kept live through the call.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ_WRITE,
            FILE_SHARE_READ_WRITE,
            null_mut(),
            OPEN_EXISTING,
            0,
            null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateFileW transferred a fresh handle to the adapter.
    let input = unsafe { File::from_raw_handle(handle) };
    let mut mode = 0;
    // SAFETY: the single-threaded adapter owns this private ConPTY handle
    // through subject exit and the output mode slot is writable.
    unsafe {
        if GetConsoleMode(input.as_raw_handle(), &mut mode) == 0
            || SetConsoleMode(input.as_raw_handle(), mode & !ENABLE_ECHO_INPUT) == 0
            || SetStdHandle(STD_INPUT_HANDLE, input.as_raw_handle()) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(input)
}

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    let executable = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    let _console_input = match mode.to_str() {
        Some("console") => Some(console_input()?),
        Some("redirected") => None,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let status = Command::new(executable).args(args).status()?;
    process::exit(status.code().ok_or(io::ErrorKind::InvalidData)?);
}
