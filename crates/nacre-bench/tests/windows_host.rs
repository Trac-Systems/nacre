#![cfg(windows)]
#![allow(unsafe_code)]

use std::{ffi::c_void, hint::black_box, io, mem::size_of, ptr::null_mut, time::Instant};

use std::os::windows::ffi::OsStrExt;

use nacre_bench::{Result, environment, machine, measure};
use serde_json::{Value, json};

type Handle = *mut c_void;

#[repr(C)]
#[derive(Default)]
struct FileTime(u32, u32);

impl FileTime {
    fn ticks(&self) -> u64 {
        (u64::from(self.1) << 32) | u64::from(self.0)
    }
}

#[repr(C)]
#[derive(Default)]
struct MemoryCounters {
    size: u32,
    page_faults: u32,
    peak_working_set: usize,
    working_set: usize,
    peak_paged_pool: usize,
    paged_pool: usize,
    peak_nonpaged_pool: usize,
    nonpaged_pool: usize,
    pagefile: usize,
    peak_pagefile: usize,
    private_commit: usize,
}

#[repr(C)]
#[derive(Default)]
struct SystemMemory {
    length: u32,
    load_percent: u32,
    total_physical: u64,
    free_physical: u64,
    commit_limit: u64,
    available_commit: u64,
    total_virtual: u64,
    available_virtual: u64,
    extended_virtual: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn GetProcessTimes(
        process: Handle,
        create: *mut FileTime,
        exit: *mut FileTime,
        kernel: *mut FileTime,
        user: *mut FileTime,
    ) -> i32;
    fn K32GetProcessMemoryInfo(process: Handle, counters: *mut MemoryCounters, size: u32) -> i32;
    fn GlobalMemoryStatusEx(memory: *mut SystemMemory) -> i32;
    fn QueryPerformanceCounter(ticks: *mut i64) -> i32;
    fn QueryPerformanceFrequency(ticks_per_second: *mut i64) -> i32;
    fn IsWow64Process2(process: Handle, image: *mut u16, native: *mut u16) -> i32;
    fn IsProcessInJob(process: Handle, job: Handle, member: *mut i32) -> i32;
    fn VirtualAlloc(address: Handle, size: usize, alloc_type: u32, protect: u32) -> Handle;
    fn VirtualFree(address: Handle, size: usize, free_type: u32) -> i32;
    fn GetDiskFreeSpaceExW(
        path: *const u16,
        caller: *mut u64,
        total: *mut u64,
        free: *mut u64,
    ) -> i32;
}

fn check(success: i32) -> io::Result<()> {
    if success == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct Sample {
    user: u64,
    kernel: u64,
    memory: MemoryCounters,
    global: SystemMemory,
}

fn sample() -> Result<Sample> {
    let mut created = FileTime::default();
    let mut exited = FileTime::default();
    let mut user = FileTime::default();
    let mut kernel = FileTime::default();
    let mut memory = MemoryCounters {
        size: size_of::<MemoryCounters>() as u32,
        ..Default::default()
    };
    let mut global = SystemMemory {
        length: size_of::<SystemMemory>() as u32,
        ..Default::default()
    };
    // The test calls the Windows APIs directly with writable output structures.
    unsafe {
        let process = GetCurrentProcess();
        check(GetProcessTimes(
            process,
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        ))?;
        check(K32GetProcessMemoryInfo(
            process,
            &mut memory,
            size_of::<MemoryCounters>() as u32,
        ))?;
        check(GlobalMemoryStatusEx(&mut global))?;
    }
    Ok(Sample {
        user: user.ticks(),
        kernel: kernel.ticks(),
        memory,
        global,
    })
}

fn ticks() -> Result<i64> {
    let mut value = 0;
    // QPC initializes one signed 64-bit counter on success.
    check(unsafe { QueryPerformanceCounter(&mut value) })?;
    Ok(value)
}

struct Allocation(Handle);

impl Drop for Allocation {
    fn drop(&mut self) {
        // MEM_RELEASE consumes the whole test-owned allocation.
        assert_ne!(unsafe { VirtualFree(self.0, 0, 0x8000) }, 0);
    }
}

fn between(label: &str, a: u64, observed: u64, b: u64, unit: &str) {
    let expected = a.min(b)..=a.max(b);
    println!("{label}: expected in {expected:?} {unit}, observed {observed}");
    assert!(
        expected.contains(&observed),
        "{label}: {observed} outside {expected:?}"
    );
}

#[test]
fn win_host_metrics() -> Result<()> {
    let mut image = 0;
    let mut native = 0;
    let mut member = 0;
    let mut frequency = 0;
    // All process queries use the current pseudo-handle and stack outputs.
    unsafe {
        let process = GetCurrentProcess();
        check(IsWow64Process2(process, &mut image, &mut native))?;
        check(IsProcessInJob(process, null_mut(), &mut member))?;
        check(QueryPerformanceFrequency(&mut frequency))?;
    }
    assert!(frequency > 0);
    let native_arch = match native {
        0x8664 => "x86_64",
        0xaa64 => "aarch64",
        _ => panic!("native PE machine {native:#06x}"),
    };
    let evidence = machine();
    assert_eq!(evidence["native_architecture"], native_arch);
    assert_eq!(evidence["architecture"], std::env::consts::ARCH);
    assert_eq!(
        evidence["emulated"],
        image != 0 || native_arch != std::env::consts::ARCH
    );
    println!(
        "native PE machine {native:#06x}, process machine {image:#06x}, in job {member}, evidence {evidence}"
    );

    let idle = sample()?;
    const BYTES: usize = 16 * 1024 * 1024;
    // Reserve and commit ordinary test data, then touch every byte to make it resident.
    let raw = unsafe { VirtualAlloc(null_mut(), BYTES, 0x3000, 0x04) };
    if raw.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let allocation = Allocation(raw);
    unsafe { raw.cast::<u8>().write_bytes(0x5a, BYTES) };
    black_box(raw);

    // Warm up the JSON and accounting paths before bracketing the counters.
    black_box(environment());
    let start = ticks()?;
    let (_, elapsed) = measure("win_host_metrics", || {
        let start = Instant::now();
        let mut value = 1u64;
        while start.elapsed().as_millis() < 30 {
            value = black_box(value.wrapping_mul(3).rotate_left(1));
        }
        Ok(((), json!({"value":value})))
    })?;
    let finish = ticks()?;
    let independent_nanos =
        u128::try_from(finish - start)? * 1_000_000_000 / u128::try_from(frequency)?;
    println!(
        "elapsed: expected positive and at most {independent_nanos} ns, observed {} ns",
        elapsed.as_nanos()
    );
    assert!(!elapsed.is_zero() && elapsed.as_nanos() <= independent_nanos);

    let before = sample()?;
    let record = environment();
    let after = sample()?;
    let usage = &record["process_usage"];
    let read = |value: &Value| value.as_u64().expect("known integer process counter");
    for (field, low, high) in [
        ("user_100ns", before.user, after.user),
        ("system_100ns", before.kernel, after.kernel),
    ] {
        between(field, low, read(&usage[field]), high, "100 ns ticks");
    }
    for (ticks, seconds) in [
        ("user_100ns", "user_seconds"),
        ("system_100ns", "system_seconds"),
    ] {
        assert_eq!(
            usage[seconds].as_f64(),
            Some(read(&usage[ticks]) as f64 / 10_000_000.0)
        );
    }
    between(
        "peak working set",
        before.memory.peak_working_set as u64,
        read(&usage["peak_rss_bytes"]),
        after.memory.peak_working_set as u64,
        "bytes",
    );
    between(
        "working set",
        before.memory.working_set as u64,
        read(&record["resident_bytes"]),
        after.memory.working_set as u64,
        "bytes",
    );
    assert_eq!(
        read(&record["rss_kib"]),
        read(&record["resident_bytes"]) / 1024
    );
    assert!(read(&usage["peak_rss_bytes"]) >= read(&record["resident_bytes"]));
    for name in ["page_faults_requiring_io", "block_inputs", "block_outputs"] {
        assert!(usage[name].is_null(), "{name} must be unknown");
    }
    assert!(record["uptime"].is_null() && record["heavy_processes"].is_null());
    let commit = read(&usage["private_commit_bytes"]);
    assert!(commit >= u64::try_from(idle.memory.private_commit + BYTES)?);
    let headroom = &record["memory_headroom"];
    // A job created by someone else (an SSH session, for example) is measured
    // too. Its visible limits can only lower these host-wide ceilings.
    let physical = read(&headroom["physical_bytes"]);
    assert!(physical > 0 && physical <= before.global.total_physical);
    let commit_headroom = read(&headroom["commit_bytes"]);
    assert!(commit_headroom > 0 && commit_headroom <= before.global.commit_limit);
    assert!(read(&headroom["address_space_bytes"]) <= before.global.total_virtual);
    let slots = read(&evidence["worker_slots"]);
    assert!(slots > 0 && slots <= read(&evidence["logical_parallelism"]));
    drop(allocation);
    let released = sample()?.memory.private_commit as u64;
    println!(
        "private commit after releasing {BYTES} bytes: expected below {commit}, observed {released}; headroom {headroom}"
    );
    assert!(released < commit);
    Ok(())
}

#[test]
fn win_host_disk() -> Result<()> {
    use nacre_host::windows::{capacity::DiskBudget, files::Directory};

    let path = std::env::temp_dir();
    let directory = Directory::open(&path)?;
    let disk = DiskBudget::new(directory.handle().try_clone_to_owned()?)?;
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let sample = || -> Result<(u64, u64)> {
        let mut caller = 0;
        let mut free = 0;
        // The test passes a terminated path and stack outputs. Total volume size is unused.
        check(unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut caller, null_mut(), &mut free) })?;
        Ok((caller, free))
    };
    let before = sample()?;
    let capacity = disk.measure()?;
    let after = sample()?;
    between(
        "caller free space",
        before.0,
        capacity.available_bytes,
        after.0,
        "bytes",
    );
    between(
        "volume free space",
        before.1,
        capacity.volume_free_bytes,
        after.1,
        "bytes",
    );
    let cluster = capacity.allocation_unit.get();
    for (length, expected) in [
        (cluster - 1, cluster),
        (cluster, cluster),
        (cluster + 1, 2 * cluster),
    ] {
        let observed = capacity.allocation_bytes([length])?;
        println!("{length} file bytes, expected {expected} allocated bytes, observed {observed}");
        assert_eq!(observed, expected);
    }
    let first = disk
        .try_reserve(&[1])?
        .ok_or("one cluster reservation refused")?;
    let second = disk
        .try_reserve(&[1, 1])?
        .ok_or("two cluster reservation refused")?;
    assert_eq!(first.bytes(), cluster);
    assert_eq!(second.bytes(), 2 * cluster);
    drop(first);
    drop(second);
    let retry = disk
        .try_reserve(&[1, 1, 1])?
        .ok_or("released capacity could not be reacquired")?;
    assert_eq!(retry.bytes(), 3 * cluster);
    println!(
        "disk reservation released and reacquired {} bytes",
        retry.bytes()
    );
    Ok(())
}
