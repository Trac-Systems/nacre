//! Interface matrix. Case discovery, coverage and the case fixtures
//! are shared. The test network fixture daemon serves a Unix socket or a Windows named pipe.
#[cfg(unix)]
include!("interface/unix.rs");

#[cfg(windows)]
include!("interface/windows.rs");
