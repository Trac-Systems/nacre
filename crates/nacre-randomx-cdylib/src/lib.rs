//! The light C ABI of `nacre-randomx`: `nacre_randomx.dll` on Windows,
//! `libnacre_randomx.dylib` on macOS and `libnacre_randomx.so` on Linux. See
//! the engine's README for C caller pointer and thread ownership requirements.
#![allow(unsafe_code)]

use std::ffi::{c_int, c_void};

#[unsafe(no_mangle)]
unsafe extern "C" fn nacre_randomx_light_create(key: *const u8) -> *mut c_void {
    // SAFETY: The caller supplies null or a readable 32-byte key.
    unsafe { engine::light::create(key) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nacre_randomx_light_hash(
    handle: *mut c_void,
    input: *const u8,
    length: usize,
    output: *mut u8,
) -> c_int {
    // SAFETY: The caller provides a live, exclusively accessed handle and valid buffers.
    if unsafe { engine::light::hash(handle, input, length, output) } {
        0
    } else {
        1
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn nacre_randomx_light_destroy(handle: *mut c_void) {
    // SAFETY: The caller supplies null or transfers ownership of a live handle.
    unsafe { engine::light::destroy(handle) };
}
