//! Generation-checked termination of Windows fixture processes.

use std::{
    io,
    time::{Duration, Instant},
};

use nacre_host::windows::process::{ProcessIdentity, process_has_exited};

const EXIT_WAIT: Duration = Duration::from_secs(30);

/// End exactly this process generation and wait until it has exited. A PID
/// alone never names the process: a reused PID is left alone.
#[allow(unsafe_code)]
pub(crate) fn terminate_generation(generation: ProcessIdentity, code: u32) -> io::Result<()> {
    use std::{
        ffi::c_void,
        os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn TerminateProcess(process: *mut c_void, code: u32) -> i32;
    }

    if process_has_exited(generation)? {
        return Ok(());
    }
    // SAFETY: this opens a noninheritable process handle with query and termination rights.
    let raw = unsafe { OpenProcess(0x0010_1001, 0, generation.pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcess returned this newly owned handle.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if generation.matches(process.as_handle())? {
        // SAFETY: the live handle refers to the exact fixture process measured above.
        if unsafe { TerminateProcess(process.as_raw_handle(), code) } == 0
            && !process_has_exited(generation)?
        {
            return Err(io::Error::last_os_error());
        }
        let deadline = Instant::now() + EXIT_WAIT;
        while !process_has_exited(generation)? {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    Ok(())
}
