//! Operator caps for the whole local service and the resources its process
//! tree uses.
//!
//! The caps are process-wide. Once installed, every later
//! [`crate::available_parallelism`] and [`crate::available_memory`] reading
//! of this process stays within them, so each work account sizes its workers
//! and admissions under the operator's bound. The memory ceiling covers this
//! process and its live descendants together: the caller samples [`usage`]
//! and records the result with [`record_resident`].

use std::{
    io,
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

/// The most processes one sample visits. A larger tree is reported as an
/// error, never as a partial sum.
pub const MAX_PROCESSES: usize = 1024;

static THREADS: AtomicUsize = AtomicUsize::new(0);
static MEMORY: AtomicU64 = AtomicU64::new(u64::MAX);
static GPU_HEADROOM: AtomicU64 = AtomicU64::new(0);
static RESIDENT: AtomicU64 = AtomicU64::new(0);

/// Operator caps for the service. `None` leaves that resource to the host.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Caps {
    /// Compute threads of each worker pool. This sizes the pools and is no
    /// scheduling ceiling: only a process-group quota of the service manager
    /// holds the tree's CPU use at a hard bound.
    pub threads: Option<NonZeroUsize>,
    /// Resident bytes of this process and its descendants together.
    pub memory_bytes: Option<u64>,
    /// Graphics memory every device must keep free beside this service.
    pub gpu_headroom_bytes: Option<u64>,
}

/// Memory and CPU time of a process tree.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub resident_bytes: u64,
    pub cpu_nanos: u64,
    pub processes: usize,
}

/// Install `caps` for this process. A memory ceiling needs a measurable
/// process tree: on a host without one this returns `Unsupported` and
/// installs nothing.
pub fn install(caps: Caps) -> io::Result<()> {
    if caps.memory_bytes.is_some() {
        record_resident(usage()?.resident_bytes);
    }
    THREADS.store(caps.threads.map_or(0, NonZeroUsize::get), Ordering::Release);
    MEMORY.store(caps.memory_bytes.unwrap_or(u64::MAX), Ordering::Release);
    GPU_HEADROOM.store(caps.gpu_headroom_bytes.unwrap_or(0), Ordering::Release);
    Ok(())
}

/// The installed caps.
pub fn caps() -> Caps {
    Caps {
        threads: NonZeroUsize::new(THREADS.load(Ordering::Acquire)),
        memory_bytes: Some(MEMORY.load(Ordering::Acquire)).filter(|bytes| *bytes != u64::MAX),
        gpu_headroom_bytes: Some(GPU_HEADROOM.load(Ordering::Acquire)).filter(|bytes| *bytes != 0),
    }
}

/// Record the service's latest resident bytes for later memory readings.
pub fn record_resident(bytes: u64) {
    RESIDENT.store(bytes, Ordering::Release);
}

/// Graphics bytes a device must keep free. Zero without a cap.
pub fn gpu_headroom() -> u64 {
    GPU_HEADROOM.load(Ordering::Acquire)
}

pub(crate) fn cap_parallelism(found: NonZeroUsize) -> NonZeroUsize {
    capped_parallelism(found, THREADS.load(Ordering::Acquire))
}

pub(crate) fn cap_memory(available: u64) -> u64 {
    capped_memory(
        available,
        MEMORY.load(Ordering::Acquire),
        RESIDENT.load(Ordering::Acquire),
    )
}

fn capped_parallelism(found: NonZeroUsize, cap: usize) -> NonZeroUsize {
    NonZeroUsize::new(cap).map_or(found, |cap| found.min(cap))
}

fn capped_memory(available: u64, ceiling: u64, resident: u64) -> u64 {
    available.min(ceiling.saturating_sub(resident))
}

/// The resident memory and CPU time of this process and all its live
/// descendants. A process that exits during the sample is skipped.
pub fn usage() -> io::Result<Usage> {
    imp::usage()
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code, deprecated)]
mod imp {
    use std::{ffi::c_int, io, mem};

    use super::{MAX_PROCESSES, Usage};

    pub(super) fn usage() -> io::Result<Usage> {
        let timebase = timebase()?;
        let root = libc::pid_t::try_from(std::process::id())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        let mut usage = Usage::default();
        let mut pending = vec![root];
        let mut visited = 0;
        while let Some(pid) = pending.pop() {
            visited += 1;
            if visited > MAX_PROCESSES {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            match rusage(pid) {
                Some(info) => {
                    usage.resident_bytes =
                        usage.resident_bytes.saturating_add(info.ri_phys_footprint);
                    let ticks = info.ri_user_time.saturating_add(info.ri_system_time);
                    usage.cpu_nanos = usage.cpu_nanos.saturating_add(timebase.nanos(ticks));
                    usage.processes += 1;
                }
                // This process is always live.
                None if pid == root => return Err(io::Error::last_os_error()),
                None => continue,
            }
            pending.extend(children(pid)?);
        }
        Ok(usage)
    }

    fn rusage(pid: libc::pid_t) -> Option<libc::rusage_info_v2> {
        let mut info = mem::MaybeUninit::<libc::rusage_info_v2>::zeroed();
        // RUSAGE_INFO_V2 fills one rusage_info_v2 for a live process.
        let status =
            unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, info.as_mut_ptr().cast()) };
        (status == 0).then(|| unsafe { info.assume_init() })
    }

    fn children(pid: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
        let mut buffer = vec![0 as libc::pid_t; MAX_PROCESSES + 1];
        let bytes = c_int::try_from(buffer.len() * mem::size_of::<libc::pid_t>())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // The kernel writes at most `bytes` bytes of pids and returns how
        // many it wrote. A process that has gone has no children.
        let count = unsafe { libc::proc_listchildpids(pid, buffer.as_mut_ptr().cast(), bytes) };
        let Ok(count) = usize::try_from(count) else {
            return Ok(Vec::new());
        };
        if count > MAX_PROCESSES {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        buffer.truncate(count);
        buffer.retain(|&child| child > 0 && child != pid);
        Ok(buffer)
    }

    /// The Mach time unit of the rusage CPU counters.
    struct Timebase {
        numer: u64,
        denom: u64,
    }

    impl Timebase {
        fn nanos(&self, ticks: u64) -> u64 {
            u64::try_from(u128::from(ticks) * u128::from(self.numer) / u128::from(self.denom))
                .unwrap_or(u64::MAX)
        }
    }

    fn timebase() -> io::Result<Timebase> {
        let mut info = libc::mach_timebase_info { numer: 0, denom: 0 };
        // mach_timebase_info fills the two fields of the supplied struct.
        if unsafe { libc::mach_timebase_info(&mut info) } != libc::KERN_SUCCESS || info.denom == 0 {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        Ok(Timebase {
            numer: u64::from(info.numer),
            denom: u64::from(info.denom),
        })
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod imp {
    use std::{fs, io};

    use super::{MAX_PROCESSES, Usage, proc_tree};

    pub(super) fn usage() -> io::Result<Usage> {
        // SAFETY: both selectors are valid sysconf names without pointers.
        let (ticks, page) = unsafe {
            (
                libc::sysconf(libc::_SC_CLK_TCK),
                libc::sysconf(libc::_SC_PAGESIZE),
            )
        };
        let (Ok(ticks), Ok(page)) = (u64::try_from(ticks), u64::try_from(page)) else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        let mut stats = Vec::new();
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            // A process that exits during the scan is skipped.
            let Ok(text) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            if let Some(stat) = proc_tree::parse_stat(&text) {
                stats.push((pid, stat));
            }
            if stats.len() > 64 * MAX_PROCESSES {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
        }
        proc_tree::tree_usage(std::process::id(), &stats, ticks, page)
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod imp {
    use std::io;

    use super::Usage;

    pub(super) fn usage() -> io::Result<Usage> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The Linux `/proc/<pid>/stat` reading, also checked on other Unix test
/// hosts.
#[cfg(any(target_os = "linux", all(test, unix)))]
mod proc_tree {
    use std::{collections::BTreeMap, io};

    use super::{MAX_PROCESSES, Usage};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(super) struct Stat {
        pub(super) parent: u32,
        pub(super) cpu_ticks: u64,
        pub(super) resident_pages: u64,
    }

    /// Parse one stat line. The command name is parenthesized and can hold
    /// spaces and parentheses, so fields are counted after the last `)`.
    pub(super) fn parse_stat(text: &str) -> Option<Stat> {
        let fields: Vec<&str> = text
            .get(text.rfind(')')? + 1..)?
            .split_ascii_whitespace()
            .collect();
        // After the name: state (3), ppid (4), ..., utime (14), stime (15),
        // ..., rss (24), numbered as in proc(5).
        let field = |number: usize| fields.get(number - 3).copied();
        let utime: u64 = field(14)?.parse().ok()?;
        let stime: u64 = field(15)?.parse().ok()?;
        Some(Stat {
            parent: field(4)?.parse().ok()?,
            cpu_ticks: utime.checked_add(stime)?,
            resident_pages: field(24)?.parse::<i64>().ok()?.try_into().unwrap_or(0),
        })
    }

    /// The sum over `root` and its descendants in `stats`.
    pub(super) fn tree_usage(
        root: u32,
        stats: &[(u32, Stat)],
        ticks_per_second: u64,
        page_bytes: u64,
    ) -> io::Result<Usage> {
        if ticks_per_second == 0 {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut by_pid = BTreeMap::new();
        for &(pid, stat) in stats {
            children.entry(stat.parent).or_default().push(pid);
            by_pid.insert(pid, stat);
        }
        if !by_pid.contains_key(&root) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let mut usage = Usage::default();
        let mut pending = vec![root];
        while let Some(pid) = pending.pop() {
            let Some(stat) = by_pid.remove(&pid) else {
                continue;
            };
            usage.processes += 1;
            if usage.processes > MAX_PROCESSES {
                return Err(io::ErrorKind::OutOfMemory.into());
            }
            usage.resident_bytes = usage
                .resident_bytes
                .saturating_add(stat.resident_pages.saturating_mul(page_bytes));
            let nanos = u128::from(stat.cpu_ticks) * 1_000_000_000 / u128::from(ticks_per_second);
            usage.cpu_nanos = usage
                .cpu_nanos
                .saturating_add(u64::try_from(nanos).unwrap_or(u64::MAX));
            if let Some(next) = children.get(&pid) {
                pending.extend(next.iter().copied().filter(|&child| child != pid));
            }
        }
        Ok(usage)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn line(pid: u32, name: &str, parent: u32, utime: u64, stime: u64, rss: i64) -> String {
            let mut fields = vec![String::from("S"), parent.to_string()];
            // Fields 5 through 13.
            fields.extend((5..=13).map(|_| "0".to_owned()));
            fields.push(utime.to_string());
            fields.push(stime.to_string());
            // Fields 16 through 23.
            fields.extend((16..=23).map(|_| "0".to_owned()));
            fields.push(rss.to_string());
            fields.push("18446744073709551615".to_owned());
            format!("{pid} ({name}) {}\n", fields.join(" "))
        }

        #[test]
        fn stat_fields_follow_the_last_parenthesis() {
            let stat = parse_stat(&line(7, "a) (b", 1, 30, 12, 256)).unwrap();
            assert_eq!(
                stat,
                Stat {
                    parent: 1,
                    cpu_ticks: 42,
                    resident_pages: 256
                }
            );
            assert_eq!(parse_stat("7 (short) S 1 2"), None);
            assert_eq!(parse_stat("no name"), None);
            assert_eq!(
                parse_stat(&line(7, "kernel", 2, 0, 0, -1))
                    .unwrap()
                    .resident_pages,
                0
            );
        }

        #[test]
        fn tree_usage_sums_the_root_and_its_descendants_only() {
            let stat = |parent, cpu_ticks, resident_pages| Stat {
                parent,
                cpu_ticks,
                resident_pages,
            };
            let stats = [
                (1, stat(0, 1_000, 1_000)),
                (10, stat(1, 100, 10)),
                (11, stat(10, 50, 5)),
                (12, stat(11, 25, 2)),
                // A sibling of the root and its child.
                (20, stat(1, 7, 7)),
                (21, stat(20, 7, 7)),
            ];
            let usage = tree_usage(10, &stats, 100, 4096).unwrap();
            assert_eq!(
                usage,
                Usage {
                    resident_bytes: 17 * 4096,
                    cpu_nanos: 1_750_000_000,
                    processes: 3,
                }
            );
            assert_eq!(
                tree_usage(99, &stats, 100, 4096).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
            assert_eq!(
                tree_usage(10, &stats, 0, 4096).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            // A cycle in a racing scan is visited once.
            let cycle = [(5, stat(6, 1, 1)), (6, stat(5, 1, 1))];
            assert_eq!(tree_usage(5, &cycle, 1, 1).unwrap().processes, 2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_lower_readings_without_raising_them() {
        let four = NonZeroUsize::new(4).unwrap();
        assert_eq!(capped_parallelism(four, 0), four);
        assert_eq!(capped_parallelism(four, 2).get(), 2);
        assert_eq!(capped_parallelism(four, 8), four);
        assert_eq!(capped_memory(100, u64::MAX, 7), 100);
        assert_eq!(capped_memory(100, 50, 20), 30);
        assert_eq!(capped_memory(100, 50, 60), 0);
        assert_eq!(capped_memory(10, 50, 20), 10);
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    #[allow(unsafe_code)]
    fn usage_covers_a_child_process() {
        use std::{
            process::{Command, Stdio},
            thread,
            time::{Duration, Instant},
        };

        let alone = usage().unwrap();
        assert!(
            alone.processes >= 1 && alone.resident_bytes > 0,
            "{alone:?}"
        );
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let with_child = loop {
            let sample = usage().unwrap();
            if sample.processes >= 2 || Instant::now() > until {
                break sample;
            }
            thread::sleep(Duration::from_millis(10));
        };
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(with_child.processes >= 2, "{with_child:?}");

        // The tree's CPU time is in nanoseconds, like this process's own
        // rusage. Its idle child adds nothing.
        let own = || {
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
            // getrusage fills the struct for this process.
            assert_eq!(
                unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
                0
            );
            let usage = unsafe { usage.assume_init() };
            let nanos = |time: libc::timeval| {
                time.tv_sec as u64 * 1_000_000_000 + time.tv_usec as u64 * 1_000
            };
            nanos(usage.ru_utime) + nanos(usage.ru_stime)
        };
        let (tree, mine) = (usage().unwrap().cpu_nanos, own());
        let start = Instant::now();
        let mut spin = 0u64;
        while start.elapsed() < Duration::from_millis(300) {
            spin = std::hint::black_box(spin.wrapping_add(1));
        }
        let mine = own() - mine;
        let tree = usage().unwrap().cpu_nanos - tree;
        assert!(mine > 0);
        assert!(
            tree >= mine / 2 && tree <= mine * 2 + 100_000_000,
            "tree {tree} ns against own {mine} ns"
        );
    }
}
