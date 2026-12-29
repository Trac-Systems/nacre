use std::io;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
pub(super) fn available_memory() -> Option<u128> {
    let read = |path: &Path| std::fs::read_to_string(path);
    let host = kib(&read(Path::new("/proc/meminfo")).ok()?, "MemAvailable:")?;
    let membership = read(Path::new("/proc/self/cgroup")).ok()?;
    let mounts = read(Path::new("/proc/self/mountinfo")).ok()?;
    let cgroup = cgroup_headroom(&membership, &mounts, read).ok()?;
    let limits = read(Path::new("/proc/self/limits")).ok()?;
    let address_limit = limits.lines().find_map(|line| {
        line.strip_prefix("Max address space")?
            .split_whitespace()
            .next()
    })?;
    let process = if address_limit == "unlimited" {
        None
    } else {
        let limit = address_limit.parse::<u128>().ok()?;
        let status = read(Path::new("/proc/self/status")).ok()?;
        Some(limit.saturating_sub(kib(&status, "VmSize:")?))
    };
    [Some(host), cgroup, process].into_iter().flatten().min()
}

#[cfg(target_os = "linux")]
fn kib(text: &str, name: &str) -> Option<u128> {
    text.lines().find_map(|line| {
        let mut fields = line.strip_prefix(name)?.split_whitespace();
        let count = fields.next()?.parse::<u128>().ok()?;
        (fields.next()? == "kB").then(|| count.saturating_mul(1024))
    })
}

fn mount_path(field: &str) -> PathBuf {
    PathBuf::from(
        field
            .replace("\\040", " ")
            .replace("\\011", "\t")
            .replace("\\012", "\n")
            .replace("\\134", "\\"),
    )
}

fn cgroup_headroom(
    membership: &str,
    mounts: &str,
    mut read: impl FnMut(&Path) -> io::Result<String>,
) -> io::Result<Option<u128>> {
    fn invalid() -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unresolved cgroup memory measurement",
        )
    }

    let mut unified = None;
    let mut memory = None;
    for line in membership.lines() {
        let (hierarchy, rest) = line.split_once(':').ok_or_else(invalid)?;
        let (controllers, group) = rest.split_once(':').ok_or_else(invalid)?;
        let hierarchy: u32 = hierarchy.parse().map_err(|_| invalid())?;
        let group = Path::new(group);
        if !group.is_absolute()
            || !group.components().all(|part| {
                matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
        {
            return Err(invalid());
        }
        let controller = if hierarchy == 0 && controllers.is_empty() {
            &mut unified
        } else if hierarchy != 0 && controllers.split(',').any(|name| name == "memory") {
            &mut memory
        } else if hierarchy != 0 && !controllers.is_empty() {
            continue;
        } else {
            return Err(invalid());
        };
        if controller.replace(group).is_some() {
            return Err(invalid());
        }
    }

    // In a hybrid hierarchy the memory controller belongs to exactly one
    // hierarchy. An explicit v1 memory membership takes precedence.
    let (group, unified) = match (memory, unified) {
        (Some(group), _) => (group, false),
        (None, Some(group)) => (group, true),
        (None, None) => {
            for line in mounts.lines() {
                let (_, filesystem) = line.split_once(" - ").ok_or_else(invalid)?;
                let kind = filesystem.split_whitespace().next().ok_or_else(invalid)?;
                if matches!(kind, "cgroup" | "cgroup2") {
                    return Err(invalid());
                }
            }
            return Ok(None);
        }
    };
    let mut found: Option<(usize, bool, PathBuf, PathBuf)> = None;
    for line in mounts.lines() {
        let (mount, filesystem) = line.split_once(" - ").ok_or_else(invalid)?;
        let mut filesystem = filesystem.split_whitespace();
        let kind = filesystem.next().ok_or_else(invalid)?;
        let matches = if unified {
            kind == "cgroup2"
        } else {
            kind == "cgroup"
                && filesystem
                    .nth(1)
                    .ok_or_else(invalid)?
                    .split(',')
                    .any(|option| option == "memory")
        };
        if !matches {
            continue;
        }
        let mut mounted = mount.split_whitespace().skip(3);
        let root = mount_path(mounted.next().ok_or_else(invalid)?);
        let point = mount_path(mounted.next().ok_or_else(invalid)?);
        if !root.is_absolute() || !point.is_absolute() {
            return Err(invalid());
        }
        let Ok(relative) = group.strip_prefix(&root) else {
            continue;
        };
        let depth = root.components().count();
        if found.as_ref().is_none_or(|(prior, ..)| depth < *prior) {
            found = Some((depth, root == Path::new("/"), point.join(relative), point));
        }
    }
    let (_, hierarchy_root, group, mount) = found.ok_or_else(invalid)?;
    let (limit_name, current_name) = if unified {
        ("memory.max", "memory.current")
    } else {
        ("memory.limit_in_bytes", "memory.usage_in_bytes")
    };
    let mut headroom = None;
    for directory in group.ancestors() {
        let limit = match read(&directory.join(limit_name)) {
            Ok(raw) if unified && raw.trim() == "max" => None,
            Ok(raw) => Some(raw.trim().parse::<u128>().map_err(|_| invalid())?),
            Err(error) if unified && error.kind() == io::ErrorKind::NotFound => {
                if directory == mount && hierarchy_root {
                    // Cgroup v2 omits memory.max at the hierarchy root.
                    read(&directory.join("cgroup.controllers"))?;
                    None
                } else if directory != mount {
                    // A descendant without the memory controller still
                    // inherits the limits of ancestors with that controller.
                    let parent = directory.parent().ok_or_else(invalid)?;
                    let controllers = read(&parent.join("cgroup.subtree_control"))?;
                    if controllers.split_whitespace().any(|name| name == "memory") {
                        return Err(error);
                    }
                    None
                } else {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        };
        if let Some(limit) = limit {
            let current = read(&directory.join(current_name))?
                .trim()
                .parse::<u128>()
                .map_err(|_| invalid())?;
            let free = limit.saturating_sub(current);
            headroom = Some(headroom.map_or(free, |prior: u128| prior.min(free)));
        }
        if directory == mount {
            break;
        }
    }
    Ok(headroom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_distinguishes_unlimited_from_unresolved_memory() {
        let mount = "25 22 0:32 /root /sys/fs/cgroup rw - cgroup2 cgroup rw";
        let membership = "0::/root/job";
        let missing = |_: &Path| Err(io::ErrorKind::NotFound.into());
        let unlimited = |_: &Path| Ok("max".to_owned());
        assert_eq!(cgroup_headroom(membership, mount, unlimited).unwrap(), None);
        assert!(cgroup_headroom(membership, "", unlimited).is_err());
        assert!(cgroup_headroom("0::/other/job", mount, unlimited).is_err());
        assert!(cgroup_headroom(membership, mount, missing).is_err());
        assert!(cgroup_headroom("malformed", mount, unlimited).is_err());
        let v1 = "2:memory:/job";
        let v1_mount = "30 22 0:44 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory";
        assert!(cgroup_headroom(v1, v1_mount, missing).is_err());
    }

    #[test]
    fn cgroup_mounts_require_resolved_memory_membership() {
        let v2 = "25 22 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw";
        let v1 = "30 22 0:44 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory";
        let proc = "31 22 0:45 / /proc rw - proc proc rw";
        let read = |_: &Path| panic!("unresolved membership cannot name a controller file");
        assert_eq!(
            [
                cgroup_headroom("", v2, read).is_err(),
                cgroup_headroom("3:cpu:/job", v1, read).is_err(),
            ],
            [true, true],
        );
        assert_eq!(cgroup_headroom("", proc, read).unwrap(), None);
        assert_eq!(cgroup_headroom("3:cpu:/job", proc, read).unwrap(), None);
    }

    #[test]
    fn cgroup_reads_visible_ancestors_when_child_has_no_memory_controller() {
        let mounts = concat!(
            "44 22 0:32 /team/job /job rw - cgroup2 cgroup rw\n",
            "25 22 0:32 / /sys/fs/cgroup rw - cgroup2 cgroup rw",
        );
        let usage = |path: &Path| match path.to_str().unwrap() {
            "/sys/fs/cgroup/cgroup.controllers" => Ok("cpu memory".into()),
            "/sys/fs/cgroup/team/cgroup.subtree_control" => Ok("cpu".into()),
            "/sys/fs/cgroup/team/memory.max" => Ok("1000".into()),
            "/sys/fs/cgroup/team/memory.current" => Ok("750".into()),
            _ => Err(io::ErrorKind::NotFound.into()),
        };
        assert_eq!(
            cgroup_headroom("0::/team/job", mounts, usage).unwrap(),
            Some(250),
        );
    }

    #[test]
    fn cgroup_memory_includes_a_tighter_ancestor() {
        let mount = "25 22 0:32 /root /sys/fs/cgroup rw - cgroup2 cgroup rw";
        let usage = |path: &Path| match path.to_str().unwrap() {
            "/sys/fs/cgroup/team/job/memory.max" => Ok("max".to_owned()),
            "/sys/fs/cgroup/team/memory.max" => Ok("536870912".to_owned()),
            "/sys/fs/cgroup/team/memory.current" => Ok("419430400".to_owned()),
            "/sys/fs/cgroup/memory.max" => Ok("max".to_owned()),
            _ => Err(io::ErrorKind::NotFound.into()),
        };
        assert_eq!(
            cgroup_headroom("0::/root/team/job\n", mount, usage).unwrap(),
            Some(112 << 20)
        );
        assert!(
            cgroup_headroom("0::/root/team/job\n", mount, |path| {
                if path.ends_with("memory.current") {
                    Err(io::ErrorKind::NotFound.into())
                } else {
                    usage(path)
                }
            })
            .is_err()
        );
    }
}
