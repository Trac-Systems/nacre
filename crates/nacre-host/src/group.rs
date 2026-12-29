//! Process groups of reviewed local fixtures on macOS (spec 13 §7).
//!
//! The daemon starts a reviewed fixture image as the leader of a new
//! process group. These reads sample and end that group as a whole. They
//! never follow a process that leaves its group.

#![allow(unsafe_code)]

use std::{
    ffi::{c_char, c_int, c_void},
    io, mem,
};

/// The most members one sample reads. A larger group is reported as full.
pub const MAX_MEMBERS: usize = 1024;

/// A process's group and its kernel start time, which tell a recorded group
/// leader apart from a later process that reuses its ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub pgid: u32,
    pub started: (u64, u64),
}

/// The process IDs in group `pgid`, including members not yet reaped.
/// `None` when the group has more than [`MAX_MEMBERS`] members.
pub fn members(pgid: i32) -> io::Result<Option<Vec<i32>>> {
    if pgid <= 1 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut buffer = vec![0 as libc::pid_t; MAX_MEMBERS + 1];
    let bytes = c_int::try_from(buffer.len() * mem::size_of::<libc::pid_t>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // The kernel writes at most `bytes` bytes of pids into the buffer and
    // returns how many it wrote.
    let count = unsafe { libc::proc_listpgrppids(pgid, buffer.as_mut_ptr().cast(), bytes) };
    let count = usize::try_from(count).map_err(|_| io::Error::last_os_error())?;
    if count > MAX_MEMBERS {
        return Ok(None);
    }
    buffer.truncate(count);
    buffer.retain(|&pid| pid > 0);
    Ok(Some(buffer))
}

/// Resident bytes of one live process, or `None` once it is gone.
pub fn resident_bytes(pid: i32) -> Option<u64> {
    let mut info = mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
    let size = c_int::try_from(mem::size_of::<libc::proc_taskinfo>()).ok()?;
    // PROC_PIDTASKINFO fills exactly one proc_taskinfo on success.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            info.as_mut_ptr().cast::<c_void>(),
            size,
        )
    };
    (written == size).then(|| unsafe { info.assume_init() }.pti_resident_size)
}

/// The group and start time of a process, or `None` once it is gone.
pub fn identity(pid: i32) -> Option<Identity> {
    let mut info = mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = c_int::try_from(mem::size_of::<libc::proc_bsdinfo>()).ok()?;
    // PROC_PIDTBSDINFO fills exactly one proc_bsdinfo on success.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast::<c_void>(),
            size,
        )
    };
    if written != size {
        return None;
    }
    let info = unsafe { info.assume_init() };
    Some(Identity {
        pgid: info.pbi_pgid,
        started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
    })
}

/// Send SIGKILL to every member of group `pgid`. An empty group is not an
/// error.
pub fn kill(pgid: i32) -> io::Result<()> {
    if pgid <= 1 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // killpg only signals members of the named group.
    if unsafe { libc::killpg(pgid, libc::SIGKILL) } == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

/// The open descriptors other than 0, 1 and 2 that lack close-on-exec, so
/// a new program would inherit them.
pub fn inheritable_descriptors() -> io::Result<Vec<c_int>> {
    let mut open = Vec::new();
    for entry in std::fs::read_dir("/dev/fd")? {
        let name = entry?.file_name();
        if let Some(fd) = name.to_str().and_then(|name| name.parse::<c_int>().ok())
            && fd > 2
        {
            open.push(fd);
        }
    }
    // The listing's own descriptor is closed by now. F_GETFD on a closed
    // descriptor fails with EBADF, which leaves nothing to inherit.
    open.retain(|&fd| {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        flags >= 0 && flags & libc::FD_CLOEXEC == 0
    });
    Ok(open)
}

/// Kernel limits a fixture leader starts with. Its descendants inherit them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// CPU seconds of each process.
    pub cpu_seconds: u64,
    /// The largest file each process may write.
    pub file_bytes: u64,
}

/// Start `command` as the leader of a new process group. The child closes
/// every inheritable descriptor except its standard streams, disables core
/// files and applies `limits` before it executes the program. Returns the
/// child, whose ID is the group ID.
pub fn spawn(
    command: &mut std::process::Command,
    limits: Limits,
) -> io::Result<std::process::Child> {
    use std::os::unix::process::CommandExt;

    let inherited = inheritable_descriptors()?;
    let rlimits = [
        (libc::RLIMIT_CORE, 0),
        (libc::RLIMIT_CPU, limits.cpu_seconds),
        (libc::RLIMIT_FSIZE, limits.file_bytes),
    ];
    command.process_group(0);
    // The closure runs in the forked child before exec. It only calls
    // close and setrlimit, which are async-signal-safe, on data prepared
    // before the fork.
    unsafe {
        command.pre_exec(move || {
            for &fd in &inherited {
                libc::close(fd);
            }
            for (resource, value) in rlimits {
                let limit = libc::rlimit {
                    rlim_cur: value as libc::rlim_t,
                    rlim_max: value as libc::rlim_t,
                };
                if libc::setrlimit(resource, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    command.spawn()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Sandbox {
    /// This process has no sandbox. A child can be given its own.
    None,
    /// This process runs in a sandbox that denies network operations by
    /// default. Its children inherit that sandbox and cannot add another.
    DeniesNetwork,
    /// This process runs in a sandbox that permits network by default.
    PermitsNetwork,
}

unsafe extern "C" {
    // libsystem_sandbox. A null operation asks whether `pid` is sandboxed.
    // Otherwise a nonzero result means the operation is denied by default.
    fn sandbox_check(pid: libc::pid_t, operation: *const c_char, kind: c_int, ...) -> c_int;
}

/// The sandbox this process runs in, as its children inherit it.
pub fn sandbox() -> Sandbox {
    let pid = std::process::id() as libc::pid_t;
    // Filter type 0 (SANDBOX_FILTER_NONE) asks about the operation itself.
    let check = |operation: Option<&std::ffi::CStr>| unsafe {
        sandbox_check(
            pid,
            operation.map_or(std::ptr::null(), |name| name.as_ptr()),
            0,
        )
    };
    if check(None) != 1 {
        return Sandbox::None;
    }
    if [c"network-outbound", c"network-inbound", c"network-bind"]
        .into_iter()
        .all(|operation| check(Some(operation)) == 1)
    {
        Sandbox::DeniesNetwork
    } else {
        Sandbox::PermitsNetwork
    }
}

#[cfg(test)]
mod tests {
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn group_reads_follow_one_process_group() {
        let limits = Limits {
            cpu_seconds: 30,
            file_bytes: 0,
        };
        let leader = spawn(
            Command::new("/bin/sh")
                .args(["-c", "ulimit -f; ulimit -t; sleep 30 & sleep 30"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped()),
            limits,
        )
        .unwrap();
        let pgid = leader.id() as i32;
        let until = Instant::now() + Duration::from_secs(5);
        let started = loop {
            let started = members(pgid).unwrap().unwrap();
            // The shell may run its last command in place.
            if started.len() >= 2 || Instant::now() > until {
                break started;
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert!(started.contains(&pgid) && started.len() >= 2, "{started:?}");
        let id = identity(pgid).unwrap();
        assert_eq!(id.pgid, pgid as u32);
        assert!(resident_bytes(pgid).unwrap() > 0);
        assert!(identity(std::process::id() as i32).unwrap().started.0 > 0);

        kill(pgid).unwrap();
        let output = leader.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&output.stdout), "0\n30\n");
        let until = Instant::now() + Duration::from_secs(5);
        while !members(pgid).unwrap().unwrap().is_empty() {
            assert!(Instant::now() < until, "the group drains");
            thread::sleep(Duration::from_millis(10));
        }
        kill(pgid).unwrap();
        assert!(resident_bytes(pgid).is_none());
        assert!(members(1).is_err());
        assert!(kill(0).is_err());
        let inherited = inheritable_descriptors().unwrap();
        assert!(inherited.iter().all(|&fd| fd > 2), "{inherited:?}");
    }
}
