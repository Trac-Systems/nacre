//! Safe host measurement and accounting for process-local work.
use std::{io, num::NonZeroUsize};

pub mod alloc;
mod budget;
pub mod custody;
#[cfg(target_os = "macos")]
pub mod group;
#[cfg(any(target_os = "linux", all(test, unix)))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod publish;

pub mod service;
#[cfg(windows)]
pub mod windows;

pub use budget::{Budget, Capacity, Request, Reservation};

/// Worker slots available to the process, within the installed service
/// thread cap.
pub fn available_parallelism() -> io::Result<NonZeroUsize> {
    host_parallelism().map(service::cap_parallelism)
}

/// Available memory in bytes, within the installed service memory ceiling.
pub fn available_memory() -> io::Result<u64> {
    host_memory().map(service::cap_memory)
}

/// Number of logical CPUs available to the process.
#[cfg(not(windows))]
fn host_parallelism() -> io::Result<NonZeroUsize> {
    std::thread::available_parallelism()
}

/// Worker slots allowed by Windows affinity, CPU sets and job quotas.
#[cfg(windows)]
fn host_parallelism() -> io::Result<NonZeroUsize> {
    windows::capacity::available_cpu()?.workers()
}

/// Descriptors `available_memory` holds open at once. The Linux cgroup walk
/// keeps a directory, its child and one controller file open, so that the
/// child's name can be checked in the parent again after the read; a kernel
/// without statx mount ids also reads `/proc/self/fdinfo` for one more.
/// Android reads one file. The other hosts open no descriptors.
pub const MEMORY_SAMPLE_DESCRIPTORS: usize = if cfg!(target_os = "linux") {
    3
} else if cfg!(target_os = "android") {
    1
} else {
    0
};

/// Free descriptors for a step that needs `own` descriptors and samples
/// available memory before or after holding them.
pub const fn sampled_descriptors(own: usize) -> usize {
    if own > MEMORY_SAMPLE_DESCRIPTORS {
        own
    } else {
        MEMORY_SAMPLE_DESCRIPTORS
    }
}

/// Available memory in bytes under the current Windows process and job limits.
#[cfg(windows)]
fn host_memory() -> io::Result<u64> {
    windows::capacity::available_memory()
}

/// Available memory in bytes, accounting for finite Linux memory cgroups.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn host_memory() -> io::Result<u64> {
    use std::{ffi::c_int, fs, num::NonZeroU64};

    unsafe extern "C" {
        fn getpagesize() -> c_int;
    }

    // getpagesize takes no arguments and returns the kernel's base page size.
    let page_size = u64::try_from(unsafe { getpagesize() })
        .ok()
        .and_then(NonZeroU64::new)
        .ok_or(io::ErrorKind::InvalidData)?
        .get();
    let unlimited_pages = if cfg!(target_pointer_width = "32") {
        i32::MAX as u64
    } else {
        i64::MAX as u64 / page_size
    };
    linux::sample_memory(
        &fs::read_to_string("/proc/meminfo")?,
        &fs::read("/proc/self/cgroup")?,
        &fs::read("/proc/self/mountinfo")?,
        unlimited_pages * page_size,
        || {
            Ok((
                fs::read("/proc/self/cgroup")?,
                fs::read("/proc/self/mountinfo")?,
            ))
        },
    )
}

/// Available memory in bytes from the Android kernel's memory report.
#[cfg(target_os = "android")]
fn host_memory() -> io::Result<u64> {
    meminfo_available_bytes(&std::fs::read_to_string("/proc/meminfo")?)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn meminfo_available_bytes(meminfo: &str) -> io::Result<u64> {
    meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))
        .and_then(|line| line.trim_end().strip_suffix(" kB"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        .and_then(|kib| kib.checked_mul(1024))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Available memory in bytes from the free and inactive Mach page counters.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn host_memory() -> io::Result<u64> {
    use std::ffi::c_int;
    #[cfg(not(target_os = "macos"))]
    use std::ffi::c_long;

    #[cfg(target_os = "macos")]
    #[allow(deprecated)]
    use libc::{
        _SC_PAGESIZE, HOST_VM_INFO64, HOST_VM_INFO64_COUNT, KERN_SUCCESS, host_statistics64,
        mach_host_self, mach_task_self, sysconf,
    };

    // The host manifest provides libc on macOS. Other Apple targets can ask
    // for HOST_VM_INFO64_REV0_COUNT, which includes both required counters.
    #[cfg(not(target_os = "macos"))]
    const HOST_VM_INFO64_COUNT: u32 = 24;
    #[cfg(not(target_os = "macos"))]
    const HOST_VM_INFO64: c_int = 4;
    #[cfg(not(target_os = "macos"))]
    const KERN_SUCCESS: c_int = 0;
    #[cfg(not(target_os = "macos"))]
    const _SC_PAGESIZE: c_int = 29;

    #[cfg(not(target_os = "macos"))]
    unsafe extern "C" {
        static mut mach_task_self_: u32;
        fn mach_host_self() -> u32;
        fn host_statistics64(host: u32, flavor: c_int, info: *mut c_int, count: *mut u32) -> c_int;
        fn sysconf(name: c_int) -> c_long;
    }

    unsafe extern "C" {
        fn mach_port_deallocate(task: u32, name: u32) -> c_int;
    }

    #[repr(C, align(8))]
    struct Stats([u32; HOST_VM_INFO64_COUNT as usize]);

    let mut stats = Stats([0; HOST_VM_INFO64_COUNT as usize]);
    let mut count = HOST_VM_INFO64_COUNT;
    // The output buffer holds count Mach integers. Release the host send right
    // after the call. Older kernels may write fewer counters into the buffer.
    #[allow(deprecated)]
    let result = unsafe {
        #[cfg(target_os = "macos")]
        let task = mach_task_self();
        #[cfg(not(target_os = "macos"))]
        let task = mach_task_self_;
        let host = mach_host_self();
        let result = host_statistics64(
            host,
            HOST_VM_INFO64,
            stats.0.as_mut_ptr().cast(),
            &mut count,
        );
        mach_port_deallocate(task, host);
        result
    };
    if result != KERN_SUCCESS {
        return Err(io::ErrorKind::Other.into());
    }
    mach_available_bytes(count, || {
        let page_size = mach_page_size(unsafe { sysconf(_SC_PAGESIZE) }, io::Error::last_os_error)?;
        // vm_statistics64 starts with free, active, and inactive page counts.
        Ok((stats.0[0], stats.0[2], page_size))
    })
}

#[cfg(any(target_vendor = "apple", test))]
fn mach_page_size(
    page_size: std::ffi::c_long,
    last_os_error: impl FnOnce() -> io::Error,
) -> io::Result<u64> {
    match page_size {
        -1 => Err(last_os_error()),
        ..=0 => Err(io::ErrorKind::InvalidData.into()),
        size => Ok(size as u64),
    }
}

#[cfg(any(target_vendor = "apple", test))]
fn mach_available_bytes(
    count: u32,
    sample: impl FnOnce() -> io::Result<(u32, u32, u64)>,
) -> io::Result<u64> {
    if count < 3 {
        return Err(io::ErrorKind::Other.into());
    }
    let (free, inactive, page_size) = sample()?;
    let pages = u64::from(free) + u64::from(inactive);
    pages
        .checked_mul(page_size)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// Report the absence of a supported memory measurement.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    windows
)))]
fn host_memory() -> io::Result<u64> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Allocate storage for the first `bytes` of a new, empty file before it is
/// written, so the allocation follows the length and not the timing of the
/// later writes. A filesystem without this operation returns `Ok` and its
/// writes allocate the storage. A full volume returns `StorageFull`.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn preallocate(file: &std::fs::File, bytes: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if bytes == 0 {
        return Ok(());
    }
    let mut store = libc::fstore_t {
        fst_flags: libc::F_ALLOCATEALL,
        // Count from the physical end of file, which is zero for a new file.
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: 0,
        fst_length: libc::off_t::try_from(bytes).map_err(|_| io::ErrorKind::FileTooLarge)?,
        fst_bytesalloc: 0,
    };
    loop {
        // F_PREALLOCATE reads the request and writes fst_bytesalloc in this
        // live fstore_t. The descriptor stays open for the borrowed file.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) } != -1 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINTR) => continue,
            // The request is valid, so these report a filesystem without it.
            Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL) => return Ok(()),
            _ => return Err(error),
        }
    }
}

/// Allocate storage for the first `bytes` of a new, empty file before it is
/// written, so the allocation follows the length and not the timing of the
/// later writes. A filesystem without this operation returns `Ok` and its
/// writes allocate the storage. A full volume returns `StorageFull`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn preallocate(file: &std::fs::File, bytes: u64) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if bytes == 0 {
        return Ok(());
    }
    let length = libc::off_t::try_from(bytes).map_err(|_| io::ErrorKind::FileTooLarge)?;
    loop {
        // posix_fallocate takes plain integers and returns an error number.
        // The descriptor stays open for the borrowed file.
        match unsafe { libc::posix_fallocate(file.as_raw_fd(), 0, length) } {
            0 => return Ok(()),
            libc::EINTR => continue,
            // The range is valid, so these report a filesystem without it.
            libc::EOPNOTSUPP | libc::EINVAL => return Ok(()),
            code => return Err(io::Error::from_raw_os_error(code)),
        }
    }
}

/// Other Unix filesystems allocate the storage as the file is written.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn preallocate(_file: &std::fs::File, _bytes: u64) -> io::Result<()> {
    Ok(())
}

/// The current resident working set of this process in bytes.
#[cfg(target_os = "macos")]
#[allow(deprecated, unsafe_code)]
pub fn resident_bytes() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::uninit();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // Query only this task. The result is initialized on full success.
    let status = unsafe {
        libc::task_info(
            libc::mach_task_self(),
            libc::MACH_TASK_BASIC_INFO as libc::task_flavor_t,
            info.as_mut_ptr().cast(),
            &mut count,
        )
    };
    if status != libc::KERN_SUCCESS || count != libc::MACH_TASK_BASIC_INFO_COUNT {
        return None;
    }
    // SAFETY: task_info returned the complete result.
    Some(unsafe { info.assume_init() }.resident_size)
}

/// The current resident working set of this process in bytes.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn resident_bytes() -> Option<u64> {
    use std::{fs::File, io::Read};

    let mut fields = String::new();
    File::open("/proc/self/statm")
        .ok()?
        .take(128)
        .read_to_string(&mut fields)
        .ok()?;
    let resident = fields
        .split_ascii_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()?;
    // SAFETY: _SC_PAGESIZE is a valid sysconf selector without pointers.
    let page_size = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    resident.checked_mul(page_size)
}

/// The current resident working set of this process in bytes.
#[cfg(windows)]
pub fn resident_bytes() -> Option<u64> {
    Some(
        windows::capacity::current_process_usage()
            .ok()?
            .working_set_bytes,
    )
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn resident_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mach_memory_checks_counter_count() {
        assert_eq!(
            mach_available_bytes(2, || panic!("short Mach reply must stop the sample"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Other
        );
        for count in [3, 4] {
            assert_eq!(
                mach_available_bytes(count, || Ok((1, 2, 16_384))).unwrap(),
                49_152
            );
        }
    }

    #[test]
    fn mach_memory_keeps_page_size_errors() {
        let measure = |size, errno| {
            mach_available_bytes(3, || {
                let page_size = mach_page_size(size, || io::Error::from_raw_os_error(errno))?;
                Ok((1, 2, page_size))
            })
        };
        for errno in [5, 24] {
            assert_eq!(measure(-1, errno).unwrap_err().raw_os_error(), Some(errno));
        }
        for size in [-2, 0] {
            assert_eq!(
                measure(size, 24).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert_eq!(measure(1, 24).unwrap(), 3);
    }

    #[test]
    fn mach_memory_checks_page_arithmetic() {
        let measure = |page_size| mach_available_bytes(3, || Ok((u32::MAX, u32::MAX, page_size)));
        assert_eq!(measure(2_147_483_647).unwrap(), 18_446_744_060_824_649_730);
        assert_eq!(measure(2_147_483_648).unwrap(), 18_446_744_069_414_584_320);
        assert_eq!(
            measure(2_147_483_649).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn meminfo_distinguishes_zero_from_invalid_input() {
        assert_eq!(meminfo_available_bytes("MemAvailable: 0 kB\n").unwrap(), 0);
        assert_eq!(
            meminfo_available_bytes("MemAvailable: 4 kB \n").unwrap(),
            4096
        );
        for meminfo in [
            "MemFree: 4 kB",
            "MemAvailable: -1 kB",
            "MemAvailable: 18014398509481984 kB",
        ] {
            assert_eq!(
                meminfo_available_bytes(meminfo).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }
}
