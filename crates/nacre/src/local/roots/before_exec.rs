//! A child held between fork and exec, for tests of descriptor locks.
//!
//! The launcher root tests and the wallet custody tests share this file. The
//! standalone wallet test crates compile `wallet.rs` without `local`, so the
//! wallet tests include it by path.

use std::{
    io::{self, Read, Write},
    os::unix::process::CommandExt,
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    process::Command,
    thread,
};

/// Run a check while a new child still holds the parent's close-on-exec files.
#[allow(unsafe_code)]
pub(crate) fn with_child_before_exec<T>(check: impl FnOnce() -> T) -> T {
    let (mut ready, child_ready) = io::pipe().unwrap();
    let (child_gate, mut gate) = io::pipe().unwrap();
    let child = thread::spawn(move || {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exit 0"]);
        // SAFETY: The hook only calls async-signal-safe syscalls.
        unsafe {
            command.pre_exec(move || {
                let pid = nix::libc::getpid();
                rustix::io::write(&child_ready, &pid.to_ne_bytes())?;
                rustix::io::read(&child_gate, &mut [0])?;
                Ok(())
            });
        }
        command.status().unwrap()
    });

    let mut pid = [0; size_of::<nix::libc::pid_t>()];
    ready.read_exact(&mut pid).unwrap();
    let result = catch_unwind(AssertUnwindSafe(check));
    if result.is_err() {
        eprintln!(
            "child {} was still waiting before exec during the check",
            nix::libc::pid_t::from_ne_bytes(pid)
        );
    }
    gate.write_all(&[1]).unwrap();
    assert!(child.join().unwrap().success());
    result.unwrap_or_else(|panic| resume_unwind(panic))
}
