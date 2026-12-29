//! Safe adapters for Windows host resources.

use std::io;

pub mod capacity;
pub mod commit;
pub mod console;
pub mod fence;
pub mod files;
pub mod lease;
pub mod offset;
pub mod peer;
pub mod pipe;
pub mod process;
pub(super) mod publish;
pub mod security;

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
