use std::{
    io,
    num::NonZeroUsize,
    sync::{
        Barrier,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};

use nacre_host::{Budget, Capacity, Request};

fn request(bytes: u64) -> Request {
    Request {
        fixed_bytes: bytes,
        setup_bytes: 0,
        workers: NonZeroUsize::MIN,
        max_buffers: 0,
        bytes_per_buffer: 0,
    }
}

#[test]
fn win_concurrent_reservations_release_and_retry() {
    let reading = std::sync::Arc::new(AtomicU64::new(0));
    let live = reading.clone();
    let account = Budget::new(move || {
        Ok(Capacity {
            parallelism: NonZeroUsize::new(3).unwrap(),
            available_bytes: live.load(Ordering::SeqCst),
            byte_limit: u64::MAX,
        })
    });
    let outcome = account.try_reserve_with_status(&request(1)).unwrap().err();
    eprintln!("0 bytes, expected OutOfMemory, observed {outcome:?}");
    assert_eq!(outcome, Some(io::ErrorKind::OutOfMemory));
    for free in [4, 5, 6, 9, 10, 11] {
        reading.store(free, Ordering::SeqCst);
        let held = Barrier::new(3);
        let release = Barrier::new(3);
        thread::scope(|scope| {
            let attempt = || loop {
                match account.try_reserve_with_status(&request(5)).unwrap() {
                    Err(io::ErrorKind::WouldBlock) => thread::yield_now(),
                    other => break other.ok(),
                }
            };
            let held = &held;
            let release = &release;
            let run = move || {
                let reservation = attempt();
                held.wait();
                release.wait();
                reservation
            };
            let first = scope.spawn(run);
            let second = scope.spawn(run);
            held.wait();
            release.wait();
            let first = first.join().unwrap();
            let second = second.join().unwrap();
            let actual = usize::from(first.is_some()) + usize::from(second.is_some());
            let expected = usize::try_from(free / 5).unwrap();
            eprintln!(
                "{free} bytes for two 5-byte requests, expected {expected} grants, observed {actual}"
            );
            assert_eq!(actual, expected);
            drop((first, second));
        });
        assert_eq!(
            account
                .try_reserve(&request(free))
                .unwrap()
                .unwrap()
                .bytes(),
            free
        );
    }
}

#[test]
fn win_warm_reservation_accounts_at_machine_width() {
    use std::sync::Arc;

    let free = Arc::new(AtomicU64::new(u64::MAX));
    let live = free.clone();
    let account = Budget::new(move || {
        Ok(Capacity {
            parallelism: NonZeroUsize::new(3).unwrap(),
            available_bytes: live.load(Ordering::SeqCst),
            byte_limit: u64::MAX,
        })
    });
    let warm_bytes = u64::MAX - 1;
    let mut setup = account.try_reserve(&request(warm_bytes)).unwrap().unwrap();
    let mut cache = setup.split(warm_bytes, 0);
    drop(setup);

    // Prior to initialization the cache needs headroom.
    assert!(account.try_reserve(&request(2)).unwrap().is_none());
    free.store(1, Ordering::SeqCst);
    assert!(account.try_reserve(&request(1)).unwrap().is_none());
    cache.set_resident(warm_bytes);
    for bytes in [0, 1, 2] {
        let actual = account.try_reserve(&request(bytes)).unwrap().is_some();
        eprintln!(
            "{bytes} promised bytes with a warm cache, expected {}, observed {actual}",
            bytes <= 1
        );
        assert_eq!(actual, bytes <= 1);
    }
    cache.set_resident(0);
    assert!(account.try_reserve(&request(1)).unwrap().is_none());
    drop(cache);
    free.store(u64::MAX, Ordering::SeqCst);
    assert_eq!(
        account
            .try_reserve(&request(u64::MAX))
            .unwrap()
            .unwrap()
            .bytes(),
        u64::MAX
    );
    assert!(u64::try_from(u128::from(u64::MAX) + 1).is_err());
}

#[cfg(windows)]
mod native {

    use super::*;
    use std::{
        fs::{File, OpenOptions},
        io::{BufRead, BufReader, Read, Seek, SeekFrom, Write},
        mem::size_of,
        os::windows::{
            ffi::OsStrExt,
            fs::OpenOptionsExt,
            io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
            process::CommandExt,
        },
        path::{Path, PathBuf},
        process::{Child, Command, Stdio},
        ptr::{null, null_mut},
        time::{Duration, Instant, SystemTime},
    };

    use nacre_host::windows::capacity::{
        DiskBudget, DiskGrowth, JobCpu, JobMemory, MemoryBytes, ProcessorGroup, allocated_bytes,
        allocated_bytes_once, available_cpu, available_cpu_for_current_thread, current_job_cpu,
        current_job_memory, current_process_usage, file_identity,
        install_job_ancestor_measurements, job_cpu, job_memory, memory_headroom,
        with_commit_admission,
    };
    use nacre_host::windows::process::{Launch, job_budget};
    use windows_sys::Win32::{
        Foundation::{ERROR_COMMITMENT_LIMIT, ERROR_NOT_ENOUGH_MEMORY, HANDLE, SetLastError},
        Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, GetCompressedFileSizeW, GetDiskFreeSpaceExW,
        },
        System::{
            IO::DeviceIoControl,
            JobObjects::{
                AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob,
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
                JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_JOB_MEMORY,
                JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectCpuRateControlInformation,
                JobObjectExtendedLimitInformation, QueryInformationJobObject,
                SetInformationJobObject,
            },
            Memory::{
                MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc,
                VirtualAllocEx, VirtualFree, VirtualFreeEx,
            },
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
            SystemInformation::{GROUP_AFFINITY, GetSystemInfo, SYSTEM_INFO},
            Threading::{
                ALL_PROCESSOR_GROUPS, CREATE_SUSPENDED, DETACHED_PROCESS, GetActiveProcessorCount,
                GetCurrentProcess, GetCurrentThread, GetProcessAffinityMask,
                GetThreadGroupAffinity, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                SetProcessAffinityMask, SetProcessDefaultCpuSetMasks, SetThreadSelectedCpuSetMasks,
            },
        },
    };

    const MIB: usize = 1024 * 1024;
    const RUNNER_CPU_RATE: u32 = 2_500;
    const OUTER_COMMIT_ROOM: usize = 28 * MIB;
    const CHILD: &str = "NACRE_TEST_CAPACITY_CHILD";

    fn check(result: i32) {
        assert_ne!(result, 0, "{}", io::Error::last_os_error());
    }

    #[allow(unsafe_code)]
    fn job() -> OwnedHandle {
        // SAFETY: Null arguments request an unnamed job with default attributes.
        let job = unsafe { CreateJobObjectW(null(), null()) };
        assert!(!job.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: CreateJobObjectW returned a newly owned handle on success.
        unsafe { OwnedHandle::from_raw_handle(job) }
    }

    #[test]
    fn win_memory_dimensions_and_handoff() {
        use std::{
            cell::Cell,
            sync::{Arc, Mutex},
        };

        const PAGE: u64 = 4096;
        let roomy = MemoryBytes {
            physical: 10 * PAGE,
            commit: 10 * PAGE,
            address_space: 10 * PAGE,
        };
        let state = Arc::new(Mutex::new((roomy, 10 * PAGE)));
        let live = state.clone();
        let budget = Budget::new_with_memory(move || {
            let (memory, ceiling) = *live.lock().unwrap();
            Ok((memory, NonZeroUsize::new(4).unwrap(), ceiling))
        });

        for touches in 0..=2 {
            for spare in [0, PAGE - 1, PAGE, PAGE + 1, 2 * PAGE] {
                *state.lock().unwrap() = (
                    MemoryBytes {
                        commit: 2 * PAGE + spare,
                        ..roomy
                    },
                    10 * PAGE,
                );
                let held = budget.try_reserve(&request(2 * PAGE)).unwrap().unwrap();
                let (_, after) = held
                    .with_memory_handoff(
                        MemoryBytes {
                            commit: 2 * PAGE,
                            address_space: 2 * PAGE,
                            physical: 0,
                        },
                        || {
                            let mut reading = state.lock().unwrap();
                            reading.0.commit -= 2 * PAGE;
                            reading.0.address_space -= 2 * PAGE;
                            Ok(())
                        },
                    )
                    .unwrap();
                after.unwrap();
                for _ in 0..touches {
                    let (_, after) = held
                        .with_memory_handoff(
                            MemoryBytes {
                                physical: PAGE,
                                ..Default::default()
                            },
                            || {
                                state.lock().unwrap().0.physical -= PAGE;
                                Ok(())
                            },
                        )
                        .unwrap();
                    after.unwrap();
                }
                let granted = budget.try_reserve(&request(PAGE)).unwrap().is_some();
                assert_eq!(granted, spare >= PAGE);
                eprintln!("{touches} pages touched, {spare} bytes of commit left, grant {granted}");
            }
        }

        for limit in [3 * PAGE - 1, 3 * PAGE, 3 * PAGE + 1] {
            for (reading, ceiling) in [
                (
                    MemoryBytes {
                        physical: limit,
                        ..roomy
                    },
                    10 * PAGE,
                ),
                (
                    MemoryBytes {
                        address_space: limit,
                        ..roomy
                    },
                    10 * PAGE,
                ),
                (roomy, limit),
            ] {
                *state.lock().unwrap() = (reading, ceiling);
                let held = budget.try_reserve(&request(2 * PAGE)).unwrap().unwrap();
                assert_eq!(
                    budget.try_reserve(&request(PAGE)).unwrap().is_some(),
                    limit >= 3 * PAGE
                );
                drop(held);
            }
        }

        *state.lock().unwrap() = (roomy, 10 * PAGE);
        let mut held = budget.try_reserve(&request(2 * PAGE)).unwrap().unwrap();
        let physical = MemoryBytes {
            physical: PAGE,
            ..Default::default()
        };
        state.lock().unwrap().0.physical = 2 * PAGE - 1;
        let called = Cell::new(false);
        let failure = held
            .with_memory_handoff(physical, || {
                called.set(true);
                Ok(())
            })
            .unwrap_err();
        assert_eq!(failure.kind(), io::ErrorKind::OutOfMemory);
        assert!(!called.get());

        state.lock().unwrap().0.physical = 2 * PAGE;
        let (allocated, after) = held
            .with_memory_handoff(physical, || {
                state.lock().unwrap().0.physical = PAGE - 1;
                Ok(1)
            })
            .unwrap();
        assert_eq!(allocated, 1);
        assert_eq!(after.unwrap_err().kind(), io::ErrorKind::OutOfMemory);
        assert!(budget.try_reserve(&request(1)).unwrap().is_none());
        held.set_memory_reflected(MemoryBytes::default()).unwrap();
        state.lock().unwrap().0.physical = 2 * PAGE + 1;
        assert!(budget.try_reserve(&request(1)).unwrap().is_some());
    }

    #[allow(unsafe_code)]
    fn set_memory(job: &OwnedHandle, process: Option<usize>, total: Option<usize>) {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        if let Some(bytes) = process {
            info.ProcessMemoryLimit = bytes;
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        }
        if let Some(bytes) = total {
            info.JobMemoryLimit = bytes;
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        }
        // SAFETY: The handle is owned and the limit record has the required layout.
        check(unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            )
        });
    }

    #[allow(unsafe_code)]
    fn set_process_limit(job: &OwnedHandle, limit: u32) {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        if limit != 0 {
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            info.BasicLimitInformation.ActiveProcessLimit = limit;
        }
        // SAFETY: The job is owned, and the typed input lives through the call.
        check(unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            )
        });
    }

    #[allow(unsafe_code)]
    fn set_cpu(job: &OwnedHandle, rate: u32) {
        let mut info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
            ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
            ..Default::default()
        };
        info.Anonymous.CpuRate = rate;
        // SAFETY: The handle and the CPU-rate structure are valid for this call.
        check(unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectCpuRateControlInformation,
                (&raw const info).cast(),
                size_of_val(&info) as u32,
            )
        });
    }

    #[allow(unsafe_code)]
    fn private_commit(process: HANDLE) -> usize {
        let len = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
        let mut info = PROCESS_MEMORY_COUNTERS_EX {
            cb: len,
            ..Default::default()
        };
        // SAFETY: The process handle is live and info is an EX-sized output.
        check(unsafe { GetProcessMemoryInfo(process, (&raw mut info).cast(), len) });
        info.PrivateUsage
    }

    #[allow(unsafe_code)]
    fn aggregate_commit(job: &OwnedHandle) -> usize {
        // Query the live current/peak pair directly for the independent sample.
        let mut info = [0_u64; 2];
        let mut len = 0;
        // SAFETY: The job handle is owned and the output has two aligned u64s.
        check(unsafe {
            QueryInformationJobObject(
                job.as_raw_handle(),
                28,
                info.as_mut_ptr().cast(),
                size_of_val(&info) as u32,
                &mut len,
            )
        });
        assert_eq!(len as usize, size_of_val(&info));
        assert!(info[1] >= info[0]);
        usize::try_from(info[0]).unwrap()
    }

    struct Commit {
        ptr: *mut std::ffi::c_void,
        bytes: usize,
    }

    impl Commit {
        #[allow(unsafe_code)]
        fn new(bytes: usize) -> io::Result<Self> {
            // SAFETY: Null asks the kernel to choose an address; both flags and
            // the protection are valid. No pointer is dereferenced.
            let ptr =
                unsafe { VirtualAlloc(null(), bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
            if ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { ptr, bytes })
        }

        #[allow(unsafe_code)]
        fn touch_page(&self, offset: usize) {
            assert!(offset < self.bytes);
            // SAFETY: This fixture owns the live writable allocation, and
            // offset is within it. A volatile write forces a first touch.
            unsafe { self.ptr.cast::<u8>().add(offset).write_volatile(1) };
        }
    }

    impl Drop for Commit {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: This is the base of our reservation. MEM_RELEASE requires zero size.
            check(unsafe { VirtualFree(self.ptr, 0, MEM_RELEASE) });
        }
    }

    fn child(role: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "native::win_constrained_job",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, role)
            .creation_flags(DETACHED_PROCESS);
        command
    }

    // Closing stdin also releases the sibling on unwind.
    struct Sibling(Child);

    impl Drop for Sibling {
        fn drop(&mut self) {
            drop(self.0.stdin.take());
            let _ = self.0.wait();
        }
    }

    fn sibling() -> Sibling {
        let mut sibling = Sibling(
            child("sibling")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut output = BufReader::new(sibling.0.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "sibling exited before commit"
            );
            if line.trim() == "WINDOWS_CAPACITY_COMMITTED" {
                break;
            }
        }
        // Keep the stdout reader open until the test harness exits.
        sibling.0.stdout = Some(output.into_inner());
        sibling
    }

    #[test]
    fn win_constrained_job() {
        match std::env::var(CHILD).as_deref() {
            Ok("sibling") => {
                let allocation = Commit::new(8 * MIB).unwrap();
                println!("\nWINDOWS_CAPACITY_COMMITTED");
                io::stdout().flush().unwrap();
                let _ = io::stdin().read(&mut [0_u8]).unwrap();
                drop(allocation);
            }
            Ok("worker") => {
                let mut gate = [0];
                io::stdin().read_exact(&mut gate).unwrap();
                assert_eq!(gate, [b'w']);
                constrained_measurements();
            }
            Ok("unknown") => {
                let mut gate = [0];
                io::stdin().read_exact(&mut gate).unwrap();
                assert_eq!(gate, [b'w']);
                check_unknown_ancestry();
            }
            Ok("foreign") => {
                let mut gate = [0];
                io::stdin().read_exact(&mut gate).unwrap();
                assert_eq!(gate, [b'w']);
                foreign_job_measurements();
            }
            Ok("nested") => nested_foreign_worker(),
            _ => {
                let inside_job = running_inside_job();
                if !inside_job {
                    eprintln!("win_constrained_job: job-free exact ancestry");
                    run_constrained_worker();
                }
                eprintln!(
                    "win_constrained_job: foreign ancestry (supervisor in job: {inside_job})"
                );
                let mut worker = child("foreign").stdin(Stdio::piped()).spawn().unwrap();
                worker.stdin.take().unwrap().write_all(b"w").unwrap();
                assert!(worker.wait().unwrap().success());
            }
        }
    }

    fn option_value<T: std::fmt::Display>(value: Option<T>) -> String {
        value.map_or_else(|| "-".into(), |value| value.to_string())
    }

    fn parse_value<T: std::str::FromStr>(field: &str) -> Option<T> {
        (field != "-").then(|| field.parse().ok().expect("numeric job measurement"))
    }

    #[allow(unsafe_code)]
    fn is_member(process: HANDLE, job: HANDLE) -> bool {
        let mut member = 0;
        // SAFETY: the current-process pseudo-handle or owning Child outlives
        // this call, as does any explicit job. The BOOL output is writable.
        check(unsafe { IsProcessInJob(process, job, &mut member) });
        member != 0
    }

    #[allow(unsafe_code)]
    fn assign(job: &OwnedHandle, process: HANDLE) {
        // SAFETY: the supervisor owns both handles while the child awaits its gate.
        check(unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) });
        assert!(is_member(process, job.as_raw_handle()));
    }

    #[allow(unsafe_code)]
    fn running_inside_job() -> bool {
        // SAFETY: the pseudo-handle names the supervisor for the membership query.
        is_member(unsafe { GetCurrentProcess() }, null_mut())
    }

    #[test]
    #[allow(unsafe_code)]
    fn win_outer_commit_boundary() {
        struct SuspendedChild(Child);

        impl Drop for SuspendedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let outer = job();
        let inner = job();
        // The supervisor stays outside both fixture jobs. The suspended
        // target cannot change their charge while the supervisor measures.
        let child = SuspendedChild(
            Command::new(std::env::current_exe().unwrap())
                .arg("--list")
                .creation_flags(DETACHED_PROCESS | CREATE_SUSPENDED)
                .spawn()
                .unwrap(),
        );
        let process = child.0.as_raw_handle();
        assign(&outer, process);
        assign(&inner, process);

        let mut info = SYSTEM_INFO::default();
        // SAFETY: the initialized output has the required SYSTEM_INFO layout.
        unsafe { GetSystemInfo(&mut info) };
        let page = info.dwPageSize as usize;
        assert!(page > 0 && OUTER_COMMIT_ROOM.is_multiple_of(page));

        // Reserve the address range before sampling. The target owns the
        // range until exit, and each trial commits at the same aligned base.
        // SAFETY: the owned process handle permits VM operations; null lets
        // Windows select the address. The supervisor never dereferences it.
        let base = unsafe {
            VirtualAllocEx(
                process,
                null(),
                OUTER_COMMIT_ROOM + page,
                MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!base.is_null(), "{}", io::Error::last_os_error());
        let commit = |bytes: usize| {
            // SAFETY: the reserved range covers every size used below.
            let committed =
                unsafe { VirtualAllocEx(process, base, bytes, MEM_COMMIT, PAGE_READWRITE) };
            if committed.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        };
        let decommit = |bytes: usize| {
            // SAFETY: each caller decommits only the pages it just committed.
            check(unsafe { VirtualFreeEx(process, base, bytes, MEM_DECOMMIT) });
        };
        // Windows also charges the page tables that map the range. Commit the
        // whole range once, then measure what the tested room really costs.
        let cold = aggregate_commit(&outer);
        commit(OUTER_COMMIT_ROOM + page).unwrap();
        decommit(OUTER_COMMIT_ROOM + page);
        let charge = aggregate_commit(&outer);
        commit(OUTER_COMMIT_ROOM).unwrap();
        let room = aggregate_commit(&outer) - charge;
        decommit(OUTER_COMMIT_ROOM);
        eprintln!(
            "outer job commit: {cold} bytes before, {charge} after warm-up, {OUTER_COMMIT_ROOM} data bytes cost {room}"
        );
        assert!(room >= OUTER_COMMIT_ROOM);
        let measured_job = outer.try_clone().unwrap();
        let budget = Budget::new_with_memory_measurement(move || {
            use nacre_host::windows::capacity::{JobVisibility, MemoryMeasurement};
            let commit = job_memory(measured_job.as_handle())?
                .aggregate_available_bytes
                .unwrap();
            Ok((
                MemoryMeasurement {
                    bytes: MemoryBytes {
                        commit,
                        physical: u64::MAX,
                        address_space: u64::MAX,
                    },
                    jobs: JobVisibility::Incomplete,
                },
                std::num::NonZeroUsize::MIN,
                u64::MAX,
            ))
        });
        let remote_commit = |grant: &nacre_host::Reservation| {
            let consumed = MemoryBytes {
                commit: grant.bytes(),
                address_space: grant.bytes(),
                physical: 0,
            };
            grant.with_memory_handoff(consumed, || commit(grant.bytes() as usize))
        };
        if room > OUTER_COMMIT_ROOM {
            set_memory(&outer, None, Some(charge + OUTER_COMMIT_ROOM));
            let grant = budget
                .try_reserve_commit_only(&request(OUTER_COMMIT_ROOM as u64))
                .unwrap()
                .unwrap();
            let error = remote_commit(&grant).unwrap_err();
            assert!(matches!(
                error.raw_os_error().unwrap() as u32,
                ERROR_COMMITMENT_LIMIT | ERROR_NOT_ENOUGH_MEMORY
            ));
            drop(grant);
            assert_eq!(aggregate_commit(&outer), charge);
        }
        set_memory(&outer, None, Some(charge + room));
        let grant = budget
            .try_reserve_commit_only(&request(OUTER_COMMIT_ROOM as u64))
            .unwrap()
            .unwrap();
        let ((), committed) = remote_commit(&grant).unwrap();
        committed.unwrap();
        assert_eq!(aggregate_commit(&outer) - charge, room);
        decommit(OUTER_COMMIT_ROOM);
        drop(grant);
        assert_eq!(
            job_memory(inner.as_handle())
                .unwrap()
                .aggregate_available_bytes,
            None
        );

        for bytes in [
            OUTER_COMMIT_ROOM - 1,
            OUTER_COMMIT_ROOM,
            OUTER_COMMIT_ROOM + 1,
        ] {
            assert_eq!(aggregate_commit(&outer), charge);
            assert_eq!(
                job_memory(outer.as_handle())
                    .unwrap()
                    .aggregate_available_bytes,
                Some(room as u64)
            );
            let rounded = bytes.next_multiple_of(page);
            let expected = rounded <= OUTER_COMMIT_ROOM;
            let result = commit(bytes).map(|()| aggregate_commit(&outer) - charge);
            eprintln!(
                "outer job commit: demand {bytes} bytes, page {page} bytes, rounded {rounded} bytes, expected grant {expected}, observed {result:?}"
            );
            assert_eq!(result.is_ok(), expected);
            match result {
                Ok(observed) => {
                    assert_eq!(observed, room);
                    decommit(rounded);
                }
                Err(error) => {
                    let code = error.raw_os_error().unwrap() as u32;
                    assert!(
                        matches!(code, ERROR_COMMITMENT_LIMIT | ERROR_NOT_ENOUGH_MEMORY),
                        "{error}"
                    );
                }
            }
            assert_eq!(aggregate_commit(&outer), charge);
        }
    }

    fn check_unknown_ancestry() {
        let visible = current_job_cpu().unwrap();
        assert_eq!(visible.hard_rate, Some(RUNNER_CPU_RATE));
        assert!(available_cpu().unwrap().workers().unwrap().get() > 0);
        assert!(memory_headroom().unwrap().commit > 0);
        eprintln!("unregistered job: measured commit and the visible CPU cap");
    }

    #[allow(unsafe_code)]
    fn nested_foreign_worker() {
        assert!(memory_headroom().unwrap().commit > 0);
        assert_eq!(available_cpu().unwrap().workers().unwrap().get(), 1);
        // SAFETY: this role is started with the launcher's fresh private channel.
        unsafe { nacre_host::windows::process::install_inherited_job_ancestors() }.unwrap();
        assert!(memory_headroom().unwrap().commit > 0);
        assert_eq!(available_cpu().unwrap().workers().unwrap().get(), 1);
    }

    #[allow(unsafe_code)]
    fn foreign_job_measurements() {
        let outer = job();
        let inner = job();
        // SAFETY: this dedicated test runner can join both jobs and owns their handles.
        let process = unsafe { GetCurrentProcess() };
        assign(&outer, process);
        assign(&inner, process);

        const LIMIT: usize = 32 * MIB;
        const RELEASE: usize = 8 * MIB;
        let mut info = SYSTEM_INFO::default();
        // SAFETY: the initialized output has the required SYSTEM_INFO layout.
        unsafe { GetSystemInfo(&mut info) };
        let page = info.dwPageSize as usize;
        assert!(LIMIT.is_multiple_of(page) && RELEASE.is_multiple_of(page));

        set_memory(&inner, None, Some(aggregate_commit(&inner) + 2 * LIMIT));
        let before = job_memory(inner.as_handle())
            .unwrap()
            .aggregate_available_bytes
            .unwrap();
        let visible = memory_headroom().unwrap().commit;
        let after = job_memory(inner.as_handle())
            .unwrap()
            .aggregate_available_bytes
            .unwrap();
        assert!((before.min(after)..=before.max(after)).contains(&visible));
        assert!(visible > (LIMIT + RELEASE) as u64);
        assert!(available_cpu().unwrap().workers().unwrap().get() > 0);

        let executable = std::env::current_exe().unwrap();
        let arguments = [
            std::ffi::OsStr::new("--exact"),
            std::ffi::OsStr::new("native::win_constrained_job"),
        ];
        let environment = [(std::ffi::OsStr::new(CHILD), std::ffi::OsStr::new("nested"))];
        let mut launch = Launch::new(&executable);
        launch.arguments = &arguments;
        launch.environment = &environment;
        launch.measure_ancestors = true;
        let account = job_budget(u64::MAX);
        let other_account = job_budget(u64::MAX);
        let demand = request((LIMIT / 2) as u64);
        set_process_limit(&outer, 2);
        let suspended = launch.create(&account, &demand).unwrap();
        let refused = launch.create(&other_account, &demand);
        assert!(matches!(refused, Err(error) if error.kind() == io::ErrorKind::ResourceBusy));
        // SAFETY: the owner holds the suspended child alive and the open
        // requests only query access for its identity and memberships.
        let raw = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                suspended.identity().pid,
            )
        };
        assert!(!raw.is_null(), "{}", io::Error::last_os_error());
        // SAFETY: OpenProcess returned this new owned handle.
        let child = unsafe { OwnedHandle::from_raw_handle(raw) };
        assert!(suspended.identity().matches(child.as_handle()).unwrap());
        for inherited in [&outer, &inner] {
            assert!(is_member(child.as_raw_handle(), inherited.as_raw_handle()));
        }
        drop(child);
        let nested = suspended.resume().unwrap();
        assert_eq!(
            nested
                .wait(Instant::now() + Duration::from_secs(20), None)
                .unwrap(),
            0
        );
        nested
            .wait_empty(Instant::now() + Duration::from_secs(20))
            .unwrap();
        drop(nested);
        // Keep the process limit in force and verify that the visible drop
        // in active processes makes room for a replacement.
        let replacement = launch
            .create(&other_account, &demand)
            .unwrap()
            .resume()
            .unwrap();
        assert_eq!(
            replacement
                .wait(Instant::now() + Duration::from_secs(20), None)
                .unwrap(),
            0
        );
        replacement
            .wait_empty(Instant::now() + Duration::from_secs(20))
            .unwrap();
        drop(replacement);
        set_process_limit(&outer, 0);
        eprintln!(
            "hidden active processes 1 / 2 / 3: runner / admitted / retryably refused, then admitted after exit"
        );

        let recoverable = Commit::new(RELEASE).unwrap();
        // Warm both paths before constraining the outer job.
        drop(with_commit_admission(LIMIT as u64, || Commit::new(LIMIT)).unwrap());
        drop(
            account
                .account()
                .try_reserve(&request(LIMIT as u64))
                .unwrap()
                .unwrap(),
        );
        let starting_charge = aggregate_commit(&outer);
        // Leave commit for bookkeeping between sampling and VirtualAlloc.
        // The successful payloads and the refused payload straddle the actual
        // outer headroom, with a margin on both sides.
        let outer_limit = starting_charge + OUTER_COMMIT_ROOM;
        set_memory(&outer, None, Some(outer_limit));
        for bytes in [LIMIT - RELEASE - 1, LIMIT - RELEASE] {
            let grant = account
                .account()
                .try_reserve_with_status(&request(bytes as u64))
                .unwrap()
                .expect("visible measurements must admit the smaller payload");
            let available = outer_limit.saturating_sub(aggregate_commit(&outer));
            assert!(available > bytes);
            let (allocation, committed) = grant
                .with_native_commit(grant.bytes(), || Commit::new(bytes))
                .unwrap_or_else(|error| {
                    panic!("outer job reported {available} bytes free for {bytes}: {error}")
                });
            committed.unwrap();
            drop((allocation, grant));
            eprintln!("hidden commit: committed {bytes} bytes with {available} bytes free");
        }

        let refused = LIMIT + 1;
        let visible = memory_headroom().unwrap().commit;
        let grant = account
            .account()
            .try_reserve_with_status(&request(refused as u64))
            .unwrap()
            .expect("visible measurements must admit the payload above the hidden limit");
        let outer_available = outer_limit.saturating_sub(aggregate_commit(&outer));
        assert!(outer_available < refused && visible >= refused as u64);
        let before = aggregate_commit(&inner);
        assert_eq!(
            grant.job_visibility(),
            nacre_host::windows::capacity::JobVisibility::Incomplete
        );
        let outcome = grant.with_native_commit(grant.bytes(), || Commit::new(refused));
        let after = aggregate_commit(&inner);
        let error = match outcome {
            Err(error) => error,
            Ok(_) => panic!("outer job accepted {refused} bytes with {outer_available} free"),
        };
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        let raw = error
            .get_ref()
            .and_then(|source| source.downcast_ref::<io::Error>())
            .and_then(io::Error::raw_os_error);
        assert!(raw.is_some(), "missing native commit error: {error}");
        drop(grant);
        eprintln!(
            "hidden commit: outer job had {outer_available} bytes free, visible estimate was {visible}; {refused} admitted bytes returned retryable {error} (Win32 {raw:?})"
        );

        // LIMIT is the last whole page below the refusal. The ceiling stores
        // charge plus that page boundary, so bracket the charge at learning.
        let ceiling = before.min(after) + LIMIT..=before.max(after) + LIMIT;
        let learned = check_learned_boundary(&account, &inner, &ceiling);
        drop(recoverable);
        let recovered = check_learned_boundary(&account, &inner, &ceiling);
        assert!(recovered > learned, "releasing commit must raise headroom");

        // A limit change with no local release is visible through a successful
        // commit measurement at the first page beyond the learned ceiling.
        set_memory(&outer, None, Some(starting_charge + LIMIT + 2 * RELEASE));
        let deadline = Instant::now() + Duration::from_secs(10);
        let larger = request((recovered + page) as u64);
        loop {
            if let Some(grant) = account.account().try_reserve(&larger).unwrap() {
                let bytes = grant.bytes();
                drop(with_commit_admission(bytes, || Commit::new(bytes as usize)).unwrap());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "raised foreign limit did not recover"
            );
            thread::sleep(Duration::from_millis(25));
        }
        eprintln!(
            "raised foreign job limit recovered above {} bytes",
            recovered
        );
    }

    fn check_learned_boundary(
        account: &nacre_host::windows::process::JobBudget,
        inner: &OwnedHandle,
        ceiling: &std::ops::RangeInclusive<usize>,
    ) -> usize {
        let before = aggregate_commit(inner);
        let limit = usize::try_from(memory_headroom().unwrap().commit).unwrap();
        let after = aggregate_commit(inner);
        assert!(
            before.min(after) + limit <= *ceiling.end()
                && before.max(after) + limit >= *ceiling.start(),
            "expected learned job ceiling {ceiling:?}, got {limit} bytes free at charge {before}..{after}"
        );
        for bytes in [limit - 1, limit, limit + 1] {
            let grant = account
                .account()
                .try_reserve_with_status(&request(bytes as u64))
                .unwrap();
            assert_eq!(
                grant.err(),
                (bytes > limit).then_some(io::ErrorKind::OutOfMemory),
                "learned commit {limit}, demand {bytes}"
            );
        }
        eprintln!(
            "learned commit bytes {} / {limit} / {}: granted / granted / refused",
            limit - 1,
            limit + 1
        );
        limit
    }

    fn run_constrained_worker() {
        let runner = job();
        set_cpu(&runner, RUNNER_CPU_RATE);
        assert_eq!(
            job_cpu(runner.as_handle()).unwrap().hard_rate,
            Some(RUNNER_CPU_RATE)
        );
        let relay = job();

        let mut unknown = child("unknown").stdin(Stdio::piped()).spawn().unwrap();
        assign(&runner, unknown.as_raw_handle());
        unknown.stdin.take().unwrap().write_all(b"w").unwrap();
        assert!(unknown.wait().unwrap().success());

        // The supervisor owns the outermost two jobs and enrolls the worker
        // before opening its gate. The worker adds its two local jobs below.
        let mut worker = child("worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        assign(&runner, worker.as_raw_handle());
        assign(&relay, worker.as_raw_handle());
        let mut input = worker.stdin.take().unwrap();
        input.write_all(b"w").unwrap();
        let mut errors = worker.stderr.take().unwrap();
        let drain_errors = thread::spawn(move || {
            let mut output = Vec::new();
            errors.read_to_end(&mut output).unwrap();
            output
        });
        let mut output = String::new();
        for line in BufReader::new(worker.stdout.take().unwrap()).lines() {
            let line = line.unwrap();
            match line.as_str() {
                "WINDOWS_CAPACITY_BIND_RUNNER" => {
                    let limit = aggregate_commit(&runner).checked_add(4 * MIB).unwrap();
                    set_memory(&runner, None, Some(limit));
                    writeln!(input, "{limit}").unwrap();
                }
                "WINDOWS_CAPACITY_MEMORY" => {
                    for job in [&runner, &relay] {
                        let memory = job_memory(job.as_handle()).unwrap();
                        write!(
                            input,
                            "{} {} ",
                            option_value(memory.process_limit_bytes),
                            option_value(memory.aggregate_available_bytes)
                        )
                        .unwrap();
                    }
                    writeln!(input).unwrap();
                }
                "WINDOWS_CAPACITY_CPU" => {
                    for job in [&runner, &relay] {
                        let cpu = job_cpu(job.as_handle()).unwrap();
                        write!(
                            input,
                            "{} {} {}",
                            option_value(cpu.hard_rate),
                            u8::from(cpu.relative_rate_unknown),
                            cpu.groups.len()
                        )
                        .unwrap();
                        for group in cpu.groups {
                            write!(input, " {}:{}", group.number, group.mask).unwrap();
                        }
                        write!(input, " ").unwrap();
                    }
                    writeln!(input).unwrap();
                }
                _ => {
                    output.push_str(&line);
                    output.push('\n');
                }
            }
        }
        let status = worker.wait().unwrap();
        let errors = drain_errors.join().unwrap();
        let errors = String::from_utf8_lossy(&errors);
        assert!(
            status.success(),
            "constrained worker exited with {status}\n{output}{errors}"
        );
        print!("{errors}");
    }

    fn inherited_sample(request: &str) -> io::Result<String> {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "\n{request}")?;
        stdout.flush()?;
        drop(stdout);
        let mut reply = String::new();
        if io::stdin().read_line(&mut reply)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(reply)
    }

    fn inherited_memory() -> io::Result<Vec<JobMemory>> {
        let reply = inherited_sample("WINDOWS_CAPACITY_MEMORY")?;
        let mut fields = reply.split_whitespace();
        let mut jobs = Vec::new();
        for _ in 0..2 {
            jobs.push(JobMemory {
                process_limit_bytes: parse_value(fields.next().unwrap()),
                aggregate_available_bytes: parse_value(fields.next().unwrap()),
            });
        }
        assert!(fields.next().is_none());
        Ok(jobs)
    }

    fn inherited_cpu() -> io::Result<Vec<JobCpu>> {
        let reply = inherited_sample("WINDOWS_CAPACITY_CPU")?;
        let mut fields = reply.split_whitespace();
        let mut jobs = Vec::new();
        for _ in 0..2 {
            let hard_rate = parse_value(fields.next().unwrap());
            let relative_rate_unknown = fields.next().unwrap() == "1";
            let count = fields.next().unwrap().parse::<usize>().unwrap();
            let groups = fields
                .by_ref()
                .take(count)
                .map(|field| {
                    let (number, mask) = field.split_once(':').unwrap();
                    ProcessorGroup {
                        number: number.parse().unwrap(),
                        mask: mask.parse().unwrap(),
                    }
                })
                .collect::<Vec<_>>();
            assert_eq!(groups.len(), count);
            jobs.push(JobCpu {
                groups,
                hard_rate,
                relative_rate_unknown,
            });
        }
        assert!(fields.next().is_none());
        Ok(jobs)
    }

    #[allow(unsafe_code)]
    fn constrained_measurements() {
        // SAFETY: The current process pseudo-handle is valid in this child.
        let process = unsafe { GetCurrentProcess() };
        assert!(is_member(process, null_mut()));
        let outer = job();
        let inner = job();
        assign(&outer, process);
        let immediate = current_job_cpu().unwrap();
        assert_eq!(immediate, job_cpu(outer.as_handle()).unwrap());
        assert_eq!(immediate.hard_rate, None);
        let ancestors = inherited_cpu().unwrap();
        let runner = &ancestors[0];
        eprintln!(
            "CPU hard cap in units of 1/10000: expected runner {RUNNER_CPU_RATE}, observed {:?}; expected immediate uncapped, observed {:?}",
            runner.hard_rate, immediate.hard_rate
        );
        assert_eq!(runner.hard_rate, Some(RUNNER_CPU_RATE));
        assert_eq!(ancestors[1].hard_rate, None);
        let alone = aggregate_commit(&outer);
        let sibling = sibling();
        let with_sibling = aggregate_commit(&outer);
        eprintln!(
            "outer current commit increased from {alone} to {with_sibling} bytes with a sibling"
        );
        assert!(with_sibling >= alone + 8 * MIB);
        assign(&inner, process);
        assert!(is_member(sibling.0.as_raw_handle(), outer.as_raw_handle()));
        assert!(!is_member(sibling.0.as_raw_handle(), inner.as_raw_handle()));
        assert_eq!(
            current_job_memory().unwrap(),
            job_memory(inner.as_handle()).unwrap()
        );
        assert_eq!(
            current_job_cpu().unwrap(),
            job_cpu(inner.as_handle()).unwrap()
        );
        // The worker uses one live exchange for the externally owned jobs;
        // the worker's outer test job adds the third ancestor.
        let memory_job = outer.try_clone().unwrap();
        let cpu_job = outer.try_clone().unwrap();
        let exchange = std::sync::Arc::new(std::sync::Mutex::new(()));
        let cpu_exchange = exchange.clone();
        install_job_ancestor_measurements(
            move || {
                let _guard = exchange.lock().unwrap();
                let mut jobs = inherited_memory()?;
                jobs.push(job_memory(memory_job.as_handle())?);
                Ok(jobs)
            },
            move || {
                let _guard = cpu_exchange.lock().unwrap();
                let mut jobs = inherited_cpu()?;
                jobs.push(job_cpu(cpu_job.as_handle())?);
                Ok(jobs)
            },
        )
        .unwrap();

        // SAFETY: ALL_PROCESSOR_GROUPS requests the total active processor count.
        let system = u64::from(unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) });
        assert!(system > 0);
        let runner_rate = u128::from(RUNNER_CPU_RATE);
        let unbound = available_cpu().unwrap();
        let affinity_ns = unbound.logical_processors() as u128 * 1_000_000_000;
        for rate in [1, 2, 4_999, 5_000, 5_001, 9_999, 10_000] {
            set_cpu(&outer, rate);
            let observed = available_cpu().unwrap();
            let expected_ns =
                (u128::from(system) * runner_rate * u128::from(rate) * 10).min(affinity_ns);
            let expected = (expected_ns / 100_000) as u64;
            eprintln!(
                "outer rate {rate}/10000, expected {expected} CPU-time units, observed {}",
                observed.rate_units()
            );
            assert_eq!(observed.rate_units(), expected);
            assert_eq!(
                observed
                    .cpu_time(Duration::from_secs(1))
                    .unwrap()
                    .as_nanos(),
                expected_ns
            );
        }
        set_cpu(&outer, 5_000);
        set_cpu(&inner, 5_000);
        let nested = available_cpu().unwrap();
        assert_eq!(
            nested.rate_units(),
            ((u128::from(system) * runner_rate * 2500 * 10).min(affinity_ns) / 100_000) as u64
        );
        let expected_ns = (u128::from(system) * 62_500_000).min(affinity_ns);
        let expected_workers = expected_ns.div_ceil(1_000_000_000);
        let nanos = nested.cpu_time(Duration::from_secs(1)).unwrap().as_nanos();
        let workers = nested.workers().unwrap().get() as u128;
        assert_eq!((workers, nanos), (expected_workers, expected_ns));
        eprintln!("jobs 4 workers {workers} ns/s {nanos} across {system} active processors");

        // A single processor mask is always contained in the current group.
        let mut mask = 0;
        let mut system_mask = 0;
        // SAFETY: Both masks are writable and the pseudo-handle is live.
        check(unsafe { GetProcessAffinityMask(process, &mut mask, &mut system_mask) });
        let first = mask.isolate_lowest_one();
        let mut affinity = GROUP_AFFINITY::default();
        // SAFETY: The thread pseudo-handle is live and returns its primary group.
        check(unsafe { GetThreadGroupAffinity(GetCurrentThread(), &mut affinity) });
        affinity.Mask = first;
        // SAFETY: This fixture changes only its own CPU set defaults. The mask
        // belongs to its primary group and Windows copies it before returning.
        check(unsafe { SetProcessDefaultCpuSetMasks(process, &affinity, 1) });
        assert_eq!(available_cpu().unwrap().logical_processors(), 1);
        // SAFETY: The null mask resets the fixture's process CPU set defaults.
        check(unsafe { SetProcessDefaultCpuSetMasks(process, null(), 0) });
        let cpu = available_cpu().unwrap();
        thread::scope(|scope| {
            scope
                .spawn(|| {
                    cpu.place_current_worker(0).unwrap();
                    let mut selected = GROUP_AFFINITY::default();
                    // SAFETY: This reads and changes only the disposable worker's placement.
                    check(unsafe { GetThreadGroupAffinity(GetCurrentThread(), &mut selected) });
                    selected.Mask = selected.Mask.isolate_lowest_one();
                    check(unsafe {
                        SetThreadSelectedCpuSetMasks(GetCurrentThread(), &selected, 1)
                    });
                    assert_eq!(
                        available_cpu_for_current_thread()
                            .unwrap()
                            .logical_processors(),
                        1
                    );
                })
                .join()
                .unwrap();
        });
        // SAFETY: first contains an allowed processor in the process primary group.
        check(unsafe { SetProcessAffinityMask(process, first) });
        assert_eq!(
            available_cpu_for_current_thread()
                .unwrap()
                .logical_processors(),
            1
        );
        assert_eq!(available_cpu().unwrap().logical_processors(), 1);

        // The process limits and job limits are checked separately with slack
        // in the other dimension. The independent readings bracket our sample.
        let before = private_commit(process);
        let usage = current_process_usage().unwrap();
        let charge = private_commit(process);
        assert!(
            (before.min(charge) as u64..=before.max(charge) as u64)
                .contains(&usage.private_commit_bytes)
        );
        assert!(usage.peak_working_set_bytes >= usage.working_set_bytes);
        assert!(usage.handles > 0);
        let process_limit = charge + 4 * MIB;
        set_memory(&inner, Some(process_limit), None);
        compare_headroom("process private commit", process_limit, || {
            private_commit(process)
        });

        let total_limit = aggregate_commit(&outer) + 4 * MIB;
        set_memory(&inner, None, None);
        set_memory(&outer, None, Some(total_limit));
        compare_headroom("outer aggregate commit", total_limit, || {
            aggregate_commit(&outer)
        });

        let budget = Budget::new_with_memory(|| {
            Ok((memory_headroom()?, NonZeroUsize::new(2).unwrap(), u64::MAX))
        });
        let demand = request(6 * MIB as u64);
        assert_eq!(
            budget.try_reserve_with_status(&demand).unwrap().err(),
            Some(io::ErrorKind::OutOfMemory)
        );
        let denied = Commit::new(demand.fixed_bytes as usize);
        assert!(
            denied.is_err(),
            "Windows accepted an allocation above the job commit limit"
        );
        drop(sibling);
        let reservation = budget
            .try_reserve(&demand)
            .unwrap()
            .expect("sibling exit frees aggregate commit");
        let before = private_commit(process);
        let bytes = reservation.bytes();
        let (allocation, rechecked) = reservation
            .with_memory_handoff(
                MemoryBytes {
                    commit: bytes,
                    address_space: bytes,
                    ..Default::default()
                },
                || Commit::new(bytes as usize),
            )
            .unwrap();
        rechecked.unwrap();
        let after = private_commit(process);
        eprintln!(
            "larger commit requested {} bytes, observed {} additional private bytes",
            reservation.bytes(),
            after - before
        );
        assert!(after >= before + reservation.bytes() as usize);
        compare_headroom(
            "outer aggregate commit with allocated work",
            total_limit,
            || aggregate_commit(&outer),
        );
        let mut info = SYSTEM_INFO::default();
        // SAFETY: The initialized SYSTEM_INFO is writable for the call.
        unsafe { GetSystemInfo(&mut info) };
        let page = u64::from(info.dwPageSize);
        assert!(page > 0 && 2 * page <= bytes);
        for touched in 0..=2 {
            if touched != 0 {
                let (_, after_touch) = reservation
                    .with_memory_handoff(
                        MemoryBytes {
                            physical: page,
                            ..Default::default()
                        },
                        || {
                            allocation.touch_page(((touched - 1) * page) as usize);
                            Ok(())
                        },
                    )
                    .unwrap();
                after_touch.unwrap();
            }
            assert!(budget.try_reserve(&request(page)).unwrap().is_some());
        }
        drop(allocation);
        drop(reservation);
        compare_headroom("outer aggregate commit after release", total_limit, || {
            aggregate_commit(&outer)
        });

        let larger_limit = aggregate_commit(&outer) + 16 * MIB;
        set_memory(&outer, None, Some(larger_limit));
        let larger = budget
            .try_reserve(&request(12 * MIB as u64))
            .unwrap()
            .unwrap();
        let bytes = larger.bytes();
        let (allocation, rechecked) = larger
            .with_memory_handoff(
                MemoryBytes {
                    commit: bytes,
                    address_space: bytes,
                    ..Default::default()
                },
                || Commit::new(bytes as usize),
            )
            .unwrap();
        rechecked.unwrap();
        compare_headroom("increased outer aggregate limit", larger_limit, || {
            aggregate_commit(&outer)
        });
        drop((allocation, larger));

        // Withdraw the local ceiling. Only the externally owned runner now
        // binds, so a partial chain would grant more than the live runner sample.
        set_memory(&outer, None, None);
        let limit: usize = inherited_sample("WINDOWS_CAPACITY_BIND_RUNNER")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let runner_available = || {
            inherited_memory().unwrap()[0]
                .aggregate_available_bytes
                .unwrap()
        };
        let before = runner_available();
        let observed = memory_headroom().unwrap().commit;
        let after = runner_available();
        eprintln!(
            "runner limit {limit}, expected {}..={} commit bytes, observed {observed}",
            before.min(after),
            before.max(after)
        );
        assert!((before.min(after)..=before.max(after)).contains(&observed));
    }

    fn compare_headroom(label: &str, limit: usize, used: impl Fn() -> usize) {
        let before = limit.saturating_sub(used()) as u64;
        let observed = nacre_host::available_memory().unwrap();
        let after = limit.saturating_sub(used()) as u64;
        eprintln!(
            "{label}, expected {}..={} bytes, observed {observed}",
            before.min(after),
            before.max(after)
        );
        assert!(
            (before.min(after)..=before.max(after)).contains(&observed),
            "{label}"
        );
    }

    fn directory(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
            .unwrap()
    }

    #[allow(unsafe_code)]
    fn disk_free(path: &Path) -> (u64, u64) {
        let mut path: Vec<u16> = path.as_os_str().encode_wide().collect();
        path.push(0);
        let (mut caller, mut volume) = (0, 0);
        // SAFETY: The path is nul-terminated and the two u64 outputs are valid.
        check(unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut caller, null_mut(), &mut volume) });
        (caller, volume)
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(root: &Path) -> Self {
            let stamp = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = root.join(format!("nacre-capacity-{}-{stamp}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[allow(unsafe_code)]
    fn mark_sparse(file: &File) {
        // FSCTL_SET_SPARSE from winioctl.h.
        const FSCTL_SET_SPARSE: u32 = 0x0009_00c4;
        let mut returned = 0;
        // SAFETY: The file is live and synchronous. The optional input is
        // absent, no output buffer is required, and returned is writable.
        check(unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                null(),
                0,
                null_mut(),
                0,
                &mut returned,
                null_mut(),
            )
        });
    }

    #[allow(unsafe_code)]
    fn compressed_size(path: &Path) -> u64 {
        let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut high = 0;
        // SAFETY: The path is nul-terminated and the high DWORD is writable.
        let low = unsafe {
            SetLastError(0);
            GetCompressedFileSizeW(path.as_ptr(), &mut high)
        };
        if low == u32::MAX {
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(0));
        }
        (u64::from(high) << 32) | u64::from(low)
    }

    fn sparse_write(test: &Path, disk: &DiskBudget, unit: u64) {
        // NTFS allocates sparse data in units of 16 clusters.
        let sparse_unit = 16 * unit;
        for bytes in [sparse_unit - 1, sparse_unit, sparse_unit + 1] {
            let physical_bytes = bytes.next_multiple_of(sparse_unit);
            let path = test.join(format!("sparse-{bytes}"));
            let mut file = File::create_new(&path).unwrap();
            mark_sparse(&file);
            let length = 2 * sparse_unit;
            file.set_len(length).unwrap();
            file.sync_all().unwrap();
            let before = compressed_size(&path);
            assert_eq!(before, 0);
            assert_eq!(allocated_bytes(file.as_handle()).unwrap(), before);
            let bounds = disk.measure().unwrap();
            let quota = disk
                .try_reserve_growth(&[DiskGrowth {
                    physical_bytes: 0,
                    stream_bytes: bounds.available_bytes,
                }])
                .unwrap()
                .unwrap();
            assert!(
                disk.try_reserve_growth(&[DiskGrowth {
                    physical_bytes,
                    stream_bytes: 1,
                }])
                .unwrap()
                .is_none()
            );
            let mut footprint = disk
                .try_reserve_growth(&[DiskGrowth {
                    physical_bytes,
                    stream_bytes: 0,
                }])
                .unwrap()
                .unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            assert_eq!(
                io::copy(&mut io::repeat(1).take(bytes), &mut file).unwrap(),
                bytes
            );
            file.sync_all().unwrap();
            let allocated = compressed_size(&path) - before;
            eprintln!(
                "sparse write {bytes} bytes, reserved {} bytes, observed allocation growth {allocated}, stream growth 0",
                footprint.bytes()
            );
            assert_eq!(allocated, footprint.bytes());
            assert_eq!(file.metadata().unwrap().len(), length);
            assert_eq!(allocated_bytes(file.as_handle()).unwrap(), allocated);
            footprint.set_allocated(allocated, 0).unwrap();
            drop((file, footprint, quota));
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn win_disk_quota_and_allocation() {
        let root = PathBuf::from(
            std::env::var_os("NACRE_TEST_QUOTA_ROOT")
                .expect("set NACRE_TEST_QUOTA_ROOT to the writable NTFS quota fixture"),
        );
        let test = TestDirectory::new(&root);
        let (caller, volume) = disk_free(&test.0);
        eprintln!("quota fixture caller free {caller} bytes, volume free {volume} bytes");
        assert!(
            caller < volume,
            "test token must have an enforced quota below free volume bytes"
        );

        let disk = DiskBudget::new(directory(&test.0).into()).unwrap();
        let second = DiskBudget::new(directory(&root).into()).unwrap();
        let capacity = disk.measure().unwrap();
        assert_eq!(capacity.available_bytes, caller);
        assert!(capacity.volume_free_bytes >= caller);
        let unit = capacity.allocation_unit.get();
        for (size, expected) in [
            (0, 0),
            (1, unit),
            (unit - 1, unit),
            (unit, unit),
            (unit + 1, 2 * unit),
        ] {
            let actual = capacity.allocation_bytes([size]).unwrap();
            eprintln!(
                "{size} logical bytes, expected {expected} allocated bytes, observed {actual}"
            );
            assert_eq!(actual, expected);
        }
        let max = caller;
        assert!(max >= 2 * unit);
        assert!(capacity.volume_free_bytes.saturating_sub(caller) >= unit);
        for bytes in [max - 1, max, max + 1] {
            let actual = disk.try_reserve(&[bytes]).unwrap().is_some();
            eprintln!(
                "request {bytes} logical bytes under a {caller}-byte quota remainder, expected {}, observed {actual}",
                bytes <= max
            );
            assert_eq!(actual, bytes <= max);
        }

        let mut held = disk.try_reserve(&[max]).unwrap().unwrap();
        thread::scope(|scope| {
            let contender = scope.spawn(|| second.try_reserve(&[1]).unwrap().is_none());
            assert!(contender.join().unwrap());
        });
        assert_eq!(
            held.set_allocated(0, max + 1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        drop(held);

        let path = test.0.join("file");
        let file = File::create_new(&path).unwrap();
        assert_eq!(allocated_bytes(file.as_handle()).unwrap(), 0);
        let link = test.0.join("link");
        let mut footprint = disk.try_reserve(&[unit, unit]).unwrap().unwrap();
        // Positional progress and failed or interrupted writes leave the
        // unallocated remainder pending until the writer rolls back.
        assert_eq!(
            io::copy(&mut io::repeat(1).take(unit), &mut &file).unwrap(),
            unit
        );
        file.sync_all().unwrap();
        let used = allocated_bytes(file.as_handle()).unwrap();
        assert_eq!(used, unit);
        footprint.set_allocated(used, unit).unwrap();
        std::fs::hard_link(&path, &link).unwrap();
        let link_file = File::open(&link).unwrap();
        assert_eq!(
            file_identity(file.as_handle()).unwrap(),
            file_identity(link_file.as_handle()).unwrap()
        );
        assert_eq!(allocated_bytes(link_file.as_handle()).unwrap(), used);
        for (handles, expected) in [
            (vec![], 0),
            (vec![file.as_handle()], used),
            (vec![file.as_handle(), link_file.as_handle()], used),
        ] {
            let count = handles.len();
            let observed = allocated_bytes_once(handles).unwrap();
            eprintln!(
                "{count} handles to one file, expected {expected} allocated bytes, observed {observed}"
            );
            assert_eq!(observed, expected);
        }
        let (after_write, _) = disk_free(&test.0);
        eprintln!(
            "after a one-unit write and hard link, expected caller quota {max} - {unit} bytes, observed {after_write}"
        );
        assert_eq!(after_write, max - unit);
        assert!(second.try_reserve(&[after_write]).unwrap().is_none());

        // Cancel before the second planned write, remove the first, and
        // recover the same total volume account for a new operation.
        drop((file, link_file));
        footprint.set_allocated(0, 0).unwrap();
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(path).unwrap();
        drop(footprint);
        let after_rollback = disk.measure().unwrap().available_bytes;
        eprintln!("rollback, expected {max} caller bytes, observed {after_rollback}");
        assert_eq!(after_rollback, max);
        assert!(second.try_reserve(&[max]).unwrap().is_some());
        sparse_write(&test.0, &disk, unit);
    }
}
