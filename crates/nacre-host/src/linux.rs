#![cfg(any(target_os = "linux", target_os = "macos"))]

#[cfg(any(test, target_os = "linux"))]
use std::fs;

use std::{
    collections::HashMap,
    ffi::{CStr, CString, OsStr, OsString},
    fs::File,
    io::{self, BufRead, BufReader, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::MetadataExt,
        },
    },
    path::{Component, Path, PathBuf},
    rc::Rc,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Hierarchy {
    V1,
    V2,
}

type CheckMount<'a> = &'a dyn Fn(&File, u64) -> io::Result<()>;

pub(super) fn sample_memory(
    meminfo: &str,
    groups: &[u8],
    mountinfo: &[u8],
    v1_unlimited: u64,
    reread: impl FnOnce() -> io::Result<(Vec<u8>, Vec<u8>)>,
) -> io::Result<u64> {
    measure(
        meminfo,
        groups,
        mountinfo,
        v1_unlimited,
        cfg!(target_os = "linux").then(std::process::id),
        &check_mount,
        || {
            let (current_groups, current_mountinfo) = reread()?;
            if current_groups != groups || current_mountinfo != mountinfo {
                return Err(changed_sample());
            }
            Ok(())
        },
    )
}

#[cfg(any(test, not(target_os = "linux")))]
pub(super) fn available_memory(
    meminfo: &str,
    groups: &[u8],
    mountinfo: &[u8],
    v1_unlimited: u64,
) -> io::Result<u64> {
    // Fixture records describe simulated mounts on the local filesystem.
    measure(
        meminfo,
        groups,
        mountinfo,
        v1_unlimited,
        None,
        &|_, _| Ok(()),
        || Ok(()),
    )
}

fn measure(
    meminfo: &str,
    groups: &[u8],
    mountinfo: &[u8],
    v1_unlimited: u64,
    member_pid: Option<u32>,
    check_mount: CheckMount<'_>,
    recheck_inputs: impl FnOnce() -> io::Result<()>,
) -> io::Result<u64> {
    let mut available = super::meminfo_available_bytes(meminfo)?;

    let mut seen = HashMap::new();
    let mut owners = HashMap::new();
    let mut memberships = Vec::new();
    for line in proc_lines(groups) {
        let mut fields = line.splitn(3, |&byte| byte == b':');
        let (Some(id), Some(controllers), Some(group)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let id = parse_number::<u64>(id)?;
        if let Some(previous) = seen.insert(id, line) {
            if previous != line {
                return Err(changed_sample());
            }
            continue;
        }
        let mut memory = false;
        if !controllers.is_empty() {
            for name in controllers.split(|&byte| byte == b',') {
                if owners
                    .insert(name, id)
                    .is_some_and(|previous| previous != id)
                {
                    return Err(changed_sample());
                }
                memory |= name == b"memory";
            }
        }
        let hierarchy = if id == 0 && controllers.is_empty() {
            Hierarchy::V2
        } else if memory {
            Hierarchy::V1
        } else {
            continue;
        };
        let group = Path::new(OsStr::from_bytes(group));
        validate_path(group)?;
        memberships.push((group, hierarchy));
    }
    if memberships.is_empty() {
        recheck_inputs()?;
        return Ok(available);
    }

    let mounts = proc_lines(mountinfo)
        .map(parse_mount)
        .collect::<io::Result<Vec<_>>>()?;
    let tree = MountTree::build(&mounts)?;
    let mut evidence = Vec::new();
    for (group, hierarchy) in memberships {
        let (headroom, directories) = hierarchy_memory(
            group,
            hierarchy,
            &mounts,
            &tree,
            v1_unlimited,
            check_mount,
            member_pid,
        )?;
        available = available.min(headroom);
        evidence.push(directories);
    }
    recheck_inputs()?;
    for directories in evidence {
        directories
            .recheck(check_mount)
            .map_err(|_| changed_sample())?;
    }
    Ok(available)
}

fn proc_lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
}

fn has_memory(controllers: &[u8]) -> bool {
    controllers
        .split(|&byte| byte == b',')
        .any(|name| name == b"memory")
}

struct Mount {
    id: u64,
    parent: u64,
    device: (u32, u32),
    point: PathBuf,
    controller: Option<(Hierarchy, PathBuf)>,
}

fn parse_number<T: std::str::FromStr>(field: &[u8]) -> io::Result<T> {
    str::from_utf8(field)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

fn parse_mount(line: &[u8]) -> io::Result<Mount> {
    let mut fields = line.split(|&byte| byte == b' ');
    let mut next = || fields.next().ok_or(io::ErrorKind::InvalidData);
    let id = parse_number(next()?)?;
    let parent = parse_number(next()?)?;
    let mut device = next()?.splitn(2, |&byte| byte == b':');
    let major = parse_number(device.next().ok_or(io::ErrorKind::InvalidData)?)?;
    let minor = parse_number(device.next().ok_or(io::ErrorKind::InvalidData)?)?;
    let root = next()?;
    let point = decode_mount_path(next()?)?;
    fields
        .find(|&field| field == b"-")
        .ok_or(io::ErrorKind::InvalidData)?;
    let fs_type = fields.next().ok_or(io::ErrorKind::InvalidData)?;
    let options = fields.nth(1).ok_or(io::ErrorKind::InvalidData)?;
    let hierarchy = match fs_type {
        b"cgroup" if has_memory(options) => Some(Hierarchy::V1),
        b"cgroup2" => Some(Hierarchy::V2),
        _ => None,
    };
    Ok(Mount {
        id,
        parent,
        device: (major, minor),
        point,
        controller: hierarchy
            .map(|hierarchy| Ok::<_, io::Error>((hierarchy, decode_mount_path(root)?)))
            .transpose()?,
    })
}

#[derive(Default)]
struct MountPath {
    parent: usize,
    has_children: bool,
    has_mount: bool,
    visible: Option<usize>,
    ambiguous: bool,
}

struct MountTree<'a> {
    paths: Vec<MountPath>,
    children: HashMap<(usize, &'a OsStr), usize>,
    points: Vec<usize>,
}

impl<'a> MountTree<'a> {
    fn build(mounts: &'a [Mount]) -> io::Result<Self> {
        let mut tree = Self {
            paths: vec![MountPath::default()],
            children: HashMap::new(),
            points: Vec::with_capacity(mounts.len()),
        };
        let mut mounts_by_id = HashMap::with_capacity(mounts.len());
        for (index, mount) in mounts.iter().enumerate() {
            if mounts_by_id.insert(mount.id, index).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut point = 0;
            for name in path_names(&mount.point) {
                // A node is always inserted after its parent.
                let next = tree.children.entry((point, name)).or_insert_with(|| {
                    tree.paths[point].has_children = true;
                    tree.paths.push(MountPath {
                        parent: point,
                        ..MountPath::default()
                    });
                    tree.paths.len() - 1
                });
                point = *next;
            }
            tree.paths[point].has_mount = true;
            tree.points.push(point);
        }

        // A missing parent represents a boundary only where the table has
        // no ancestor mount. A self-parent is valid only at the root.
        let mut inside = vec![false; tree.paths.len()];
        for (point, path) in tree.paths.iter().enumerate().skip(1) {
            inside[point] = inside[path.parent] || tree.paths[path.parent].has_mount;
        }
        let mut attachments = HashMap::with_capacity(mounts.len());
        let mut descendants = vec![Vec::new(); mounts.len()];
        let mut connected = vec![false; mounts.len()];
        let mut pending = Vec::new();
        for (index, mount) in mounts.iter().enumerate() {
            let point = tree.points[index];
            let parent = mounts_by_id
                .get(&mount.parent)
                .copied()
                .filter(|&p| p != index);
            if attachments.insert((point, parent), index).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            match parent {
                Some(parent) if mount.point.starts_with(&mounts[parent].point) => {
                    descendants[parent].push(index);
                }
                None if (point == 0 || mount.id != mount.parent) && !inside[point] => {
                    pending.push(index);
                }
                _ => {}
            }
        }
        while let Some(index) = pending.pop() {
            connected[index] = true;
            pending.extend(&descendants[index]);
        }
        for (index, &point) in tree.points.iter().enumerate() {
            tree.paths[point].ambiguous |= !connected[index];
        }

        for point in 0..tree.paths.len() {
            let path = &tree.paths[point];
            let mut covering = tree.paths[path.parent].visible;
            // A covered mount's children remain connected but invisible.
            while let Some(&next) = attachments.get(&(point, covering)) {
                if !connected[next] {
                    break;
                }
                covering = Some(next);
            }
            tree.paths[point].visible = covering;
        }
        Ok(tree)
    }

    fn child(&self, parent: Option<usize>, name: &OsStr) -> Option<usize> {
        // Once the path leaves the index, it cannot encounter a mount farther down.
        self.children.get(&(parent?, name)).copied()
    }
}

fn path_names(path: &Path) -> impl Iterator<Item = &OsStr> {
    path.iter().filter(|&name| name != "/")
}

#[derive(Default)]
struct Ancestor {
    reading: Option<(DirectoryIdentity, Reading)>,
    error: Option<Rc<io::Error>>,
    suffix_error: Option<Rc<io::Error>>,
}

fn record_error(slot: &mut Option<Rc<io::Error>>, error: Rc<io::Error>) {
    // Use the ordering of ErrorKind, independent of mount IDs and row order.
    if slot.as_ref().is_none_or(|old| error.kind() < old.kind()) {
        *slot = Some(error);
    }
}

type DirectoryIdentity = (u64, u64);

struct DirectoryStep {
    identity: DirectoryIdentity,
    depth: usize,
    next: Option<usize>,
    child: Option<DirectoryIdentity>,
    retry: Option<usize>,
    rechecked: bool,
}

struct DirectoryEvidence<'a> {
    names: Vec<CString>,
    views: Vec<(&'a Mount, usize)>,
    // Each view validates its own root. Identical suffixes can share steps
    // when the mount table shows no overmounts along those suffixes.
    steps: Vec<DirectoryStep>,
    edges: Vec<Option<usize>>,
}

impl DirectoryEvidence<'_> {
    fn recheck(mut self, check_mount: CheckMount<'_>) -> io::Result<()> {
        let mut roots = Vec::with_capacity(self.views.len());
        for &(mount, root) in &self.views {
            let mount_point = CString::new(mount.point.as_os_str().as_bytes())?;
            let mut parent = None;
            let mut name = mount_point.as_c_str();
            let mut index = root;
            loop {
                let step = &mut self.steps[index];
                let dir = open_directory(parent.as_ref(), name)?;
                let identity = directory_identity(&dir)?;
                check_mount(&dir, mount.id)?;
                // An open descriptor can still stat successfully after rmdir.
                // Observe the name again after validating the held descriptor.
                if identity != step.identity || lookup_directory(parent.as_ref(), name)? != identity
                {
                    return Err(changed_sample());
                }
                if std::mem::replace(&mut step.rechecked, true) {
                    break;
                }
                let Some(next) = step.next else { break };
                name = &self.names[step.depth];
                parent = Some(dir);
                index = next;
            }
            roots.push((mount_point, root));
        }
        self.confirm_names(&roots)
    }

    fn confirm_names(&self, roots: &[(CString, usize)]) -> io::Result<()> {
        // Observe the named chain after all mount checks, including checks
        // on aliases that entered a previously visited suffix. Check edges
        // from the leaf back to the roots so a child held under a displaced
        // parent still needs that parent's name to resolve. These lookups
        // bound the directory observation. Controller reads and proc reads
        // are separate observations, with no atomic kernel snapshot.
        let mut seen = vec![false; self.steps.len()];
        let mut chain = Vec::new();
        for (point, root) in roots {
            let mut index = *root;
            let step = &self.steps[index];
            if seen[index]
                || (step.next.is_none_or(|next| seen[next])
                    && self.edges.get(step.depth) != Some(&Some(index)))
            {
                continue;
            }
            let mut dir = open_directory(None, point)?;
            loop {
                chain.push(index);
                seen[index] = true;
                let step = &self.steps[index];
                let Some(next) = step.next.filter(|&next| !seen[next]) else {
                    break;
                };
                dir = open_directory(Some(&dir), &self.names[step.depth])?;
                index = next;
            }
            // Each segment stays on one mount. Follow its parents back
            // without keeping a descriptor for every component.
            while let Some(index) = chain.pop() {
                let step = &self.steps[index];
                if directory_identity(&dir)? != step.identity
                    || (self.edges.get(step.depth) == Some(&Some(index))
                        && Some(lookup_directory(Some(&dir), &self.names[step.depth])?)
                            != step.child)
                {
                    return Err(changed_sample());
                }
                if !chain.is_empty() {
                    dir = open_directory(Some(&dir), c"..")?;
                }
            }
        }
        for (point, root) in roots {
            if lookup_directory(None, point)? != self.steps[*root].identity {
                return Err(changed_sample());
            }
        }
        Ok(())
    }
}

fn directory_identity(dir: &File) -> io::Result<DirectoryIdentity> {
    let metadata = dir.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

#[allow(unsafe_code)]
fn lookup_directory(parent: Option<&File>, name: &CStr) -> io::Result<DirectoryIdentity> {
    let fd = parent.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    let mut stat = std::mem::MaybeUninit::uninit();
    // The descriptor stays open and name is NUL-terminated. On success
    // fstatat initializes the stat structure.
    unsafe {
        // Use the large-file variant where the default stat can truncate
        // the inode number or report EOVERFLOW.
        #[cfg(all(
            target_os = "linux",
            any(target_env = "gnu", target_env = "uclibc"),
            target_pointer_width = "32"
        ))]
        let stat_at = libc::fstatat64;
        #[cfg(not(all(
            target_os = "linux",
            any(target_env = "gnu", target_env = "uclibc"),
            target_pointer_width = "32"
        )))]
        let stat_at = libc::fstatat;
        if stat_at(
            fd,
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        let stat = stat.assume_init();
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        // The native widths vary across libc targets.
        #[allow(clippy::unnecessary_cast)]
        let identity = (stat.st_dev as u64, stat.st_ino as u64);
        Ok(identity)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    Unlimited,
    Finite { cap: u64, used: u64 },
}

#[derive(Default)]
struct ControllerPath<'a> {
    depth: Option<usize>,
    file: Option<(usize, &'a OsStr)>,
}

fn record_reading(
    ancestor: &mut Ancestor,
    identity: DirectoryIdentity,
    reading: Result<Reading, ViewError>,
) -> io::Result<bool> {
    match reading {
        Ok(reading) => {
            if ancestor
                .reading
                .replace((identity, reading))
                .is_some_and(|previous| previous != (identity, reading))
            {
                return Err(changed_sample());
            }
            Ok(true)
        }
        Err(ViewError::Unmapped) => Ok(false),
        Err(ViewError::Read(error)) => {
            record_error(&mut ancestor.error, Rc::new(error));
            Ok(false)
        }
        Err(ViewError::Changed(error)) => Err(error),
    }
}

fn pending_read(steps: &mut [DirectoryStep], start: usize) -> Option<usize> {
    // Retry links point to the first failed read in a shared suffix.
    // Leave the links shared and shorten them as aliases fill the holes.
    let mut pending = steps[start].retry;
    while let Some(index) = pending {
        let next = steps[index].retry;
        if next == pending {
            break;
        }
        pending = next;
    }
    let mut index = start;
    while let Some(next) = steps[index].retry {
        if Some(next) == pending {
            break;
        }
        steps[index].retry = pending;
        index = next;
    }
    pending
}

struct DescendantPath {
    bytes: Vec<u8>,
    offsets: Vec<usize>,
}

impl DescendantPath {
    fn new(names: &[CString]) -> Self {
        let mut bytes = Vec::new();
        let mut offsets = Vec::with_capacity(names.len() + 1);
        for name in names {
            offsets.push(bytes.len());
            bytes.extend_from_slice(name.to_bytes());
            bytes.push(b'/');
        }
        offsets.push(bytes.len());
        Self { bytes, offsets }
    }

    #[allow(unsafe_code)]
    fn open(&mut self, parent: &File, mut from: usize, to: usize) -> io::Result<File> {
        let mut dir = None;
        loop {
            let start = self.offsets[from];
            // Split long paths at the kernel's argument limit. The group
            // depth itself is unrestricted.
            let limit = libc::PATH_MAX as usize;
            let next = if self.offsets[to] - start <= limit {
                to
            } else {
                let count =
                    self.offsets[from + 1..=to].partition_point(|&offset| offset - start <= limit);
                from + count.max(1)
            };
            let end = self.offsets[next] - 1;
            self.bytes[end] = 0;
            // Each component is NUL-free and this modified slash terminates
            // the span. Restore it after openat stops using the span.
            let path = unsafe { CStr::from_bytes_with_nul_unchecked(&self.bytes[start..=end]) };
            let opened = open_directory(Some(dir.as_ref().unwrap_or(parent)), path);
            self.bytes[end] = b'/';
            if next == to {
                return opened;
            }
            dir = Some(opened?);
            from = next;
        }
    }
}

fn hierarchy_memory<'a>(
    group: &'a Path,
    hierarchy: Hierarchy,
    mounts: &'a [Mount],
    tree: &MountTree<'_>,
    v1_unlimited: u64,
    check_mount: CheckMount<'_>,
    member_pid: Option<u32>,
) -> io::Result<(u64, DirectoryEvidence<'a>)> {
    let names: Vec<_> = path_names(group).collect();
    let mapping: Vec<_> = mounts
        .iter()
        .map(|mount| match &mount.controller {
            Some((kind, root)) if *kind == hierarchy => ControllerPath {
                depth: group.starts_with(root).then(|| path_names(root).count()),
                file: root
                    .parent()
                    .zip(root.file_name())
                    .and_then(|(parent, name)| {
                        group
                            .starts_with(parent)
                            .then(|| (path_names(parent).count(), name))
                    }),
            },
            _ => ControllerPath::default(),
        })
        .collect();
    let widest = mapping
        .iter()
        .filter_map(|path| path.depth)
        .min()
        .ok_or_else(unresolved_cgroup)?;
    // Visible mounts at the widest root must agree on the device.
    // Only that device can supply readings for the rest of this hierarchy.
    let mut device = None;
    for (index, path) in mapping.iter().enumerate() {
        let point = &tree.paths[tree.points[index]];
        if path.depth == Some(widest)
            && point.visible == Some(index)
            && !point.ambiguous
            && device
                .replace(mounts[index].device)
                .is_some_and(|previous| previous != mounts[index].device)
        {
            return Err(changed_sample());
        }
    }
    let mut ancestors: Vec<_> = (0..=names.len()).map(|_| Ancestor::default()).collect();
    let mut evidence = DirectoryEvidence {
        names: names
            .iter()
            .map(|name| CString::new(name.as_bytes()))
            .collect::<Result<_, _>>()?,
        views: Vec::new(),
        steps: Vec::new(),
        edges: vec![None; names.len()],
    };
    let mut shared = HashMap::new();
    let mut descendant_path = None;
    let v1_member = member_pid
        .filter(|_| hierarchy == Hierarchy::V1)
        .map(|pid| pid.to_string());

    let read_view = |dir: &File, index: usize, current_point, depth| {
        let mount = &mounts[index];
        let open = |name: &CStr, flags| {
            let file_name = OsStr::from_bytes(name.to_bytes());
            let child = tree
                .child(current_point, file_name)
                .map(|child| &tree.paths[child]);
            let file_mount = child.and_then(|path| path.visible).unwrap_or(index);
            if child.is_some_and(|path| path.ambiguous)
                || (file_mount != index
                    && (mapping[file_mount].file != Some((depth, file_name))
                        || mounts[file_mount].device != mount.device))
            {
                return Err(ViewError::Unmapped);
            }
            let file = open_relative(Some(dir), name, flags).map_err(|error| {
                if file_mount != index && error.kind() == io::ErrorKind::NotFound {
                    ViewError::Changed(changed_sample())
                } else {
                    error.into()
                }
            })?;
            check_mount(&file, mounts[file_mount].id).map_err(ViewError::Changed)?;
            Ok(file)
        };
        if depth == names.len()
            && let Some(pid) = &v1_member
        {
            // A v1 rename can restore both proc paths between
            // snapshots. The task list binds the leaf to the process.
            check_v1_member(open, pid)
                .and_then(|()| remaining_memory(open, hierarchy, v1_unlimited))
        } else {
            remaining_memory(open, hierarchy, v1_unlimited)
        }
    };

    for (index, path) in mapping.iter().enumerate() {
        let Some(start) = path.depth else { continue };
        let mut point = Some(tree.points[index]);
        // A hidden mount is not a view, even if its root appears to match.
        let mount = &mounts[index];
        if tree.paths[tree.points[index]].visible != Some(index)
            || device.is_some_and(|device| mount.device != device)
        {
            continue;
        }
        let mount_point = CString::new(mount.point.as_os_str().as_bytes())?;
        let mut directory = None;
        let mut expected_child = None;
        let first = evidence.steps.len();
        let mut link = None;
        for depth in start..ancestors.len() {
            let (parent, name) = if let Some(directory) = &directory {
                (Some(directory), evidence.names[depth - 1].as_c_str())
            } else {
                (None, mount_point.as_c_str())
            };
            let current_point = point;
            let path = current_point.map(|point| &tree.paths[point]);
            if path
                .and_then(|path| path.visible)
                .is_some_and(|next| next != index)
            {
                // A descendant mount with the right controller path is
                // visited from its own mount point.
                break;
            }
            let dir = match open_directory(parent, name) {
                Ok(dir) => dir,
                Err(error) => {
                    if expected_child.as_ref().is_some_and(Result::is_ok)
                        && matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        )
                    {
                        return Err(changed_sample());
                    }
                    record_error(&mut ancestors[depth].suffix_error, Rc::new(error));
                    break;
                }
            };
            let identity = directory_identity(&dir).map_err(|_| changed_sample())?;
            // Continue independently wherever the mount tree can affect
            // this directory's files or its descendants.
            let key = path
                .is_none_or(|path| !path.has_children && !path.ambiguous)
                .then_some((mount.device, depth, identity));
            let cached: Option<usize> = key.and_then(|key| shared.get(&key).copied());
            // Take the child's name evidence from this parent open,
            // before performing mount checks or reading controllers.
            let next_identity = if cached.is_none() {
                point = names
                    .get(depth)
                    .filter(|_| path.is_some_and(|path| path.has_children))
                    .and_then(|name| tree.child(current_point, name));
                let next_mount = point.and_then(|point| tree.paths[point].visible);
                evidence
                    .names
                    .get(depth)
                    .filter(|_| {
                        point.is_none_or(|point| !tree.paths[point].ambiguous)
                            && next_mount.is_none_or(|next| {
                                next == index
                                    || (mapping[next].depth == Some(depth + 1)
                                        && mounts[next].device == mount.device)
                            })
                    })
                    .map(|name| lookup_directory(Some(&dir), name))
            } else {
                None
            };
            check_mount(&dir, mount.id)?;
            if expected_child.is_some_and(|expected| expected.ok() != Some(identity)) {
                return Err(changed_sample());
            }
            expected_child = next_identity;

            let step_index = cached.unwrap_or(evidence.steps.len());
            if evidence.steps.len() > first {
                evidence.steps.last_mut().unwrap().next = Some(step_index);
            }
            link.get_or_insert(step_index);
            if let Some(cached) = cached {
                // Both views have the same directory and an uncovered
                // suffix. Keep the shared identity evidence and visit
                // only directories with unresolved reads in this view.
                let mut pending = pending_read(&mut evidence.steps, cached);
                let mut previous = depth;
                let mut alias_dir = None;
                while let Some(index_in_suffix) = pending {
                    let step = &evidence.steps[index_in_suffix];
                    let depth = step.depth;
                    if depth > previous {
                        let base = alias_dir.as_ref().unwrap_or(&dir);
                        let path = descendant_path
                            .get_or_insert_with(|| DescendantPath::new(&evidence.names));
                        alias_dir = match path.open(base, previous, depth) {
                            Ok(file) => Some(file),
                            Err(error) => {
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                                ) {
                                    return Err(changed_sample());
                                }
                                record_error(&mut ancestors[depth].error, Rc::new(error));
                                break;
                            }
                        };
                    }
                    let opened = alias_dir.as_ref().unwrap_or(&dir);
                    if depth > previous {
                        check_mount(opened, mount.id)?;
                        if directory_identity(opened)? != step.identity {
                            return Err(changed_sample());
                        }
                    }
                    previous = depth;
                    let reading = read_view(opened, index, None, depth);
                    let read = record_reading(&mut ancestors[depth], step.identity, reading)?;
                    pending = step
                        .next
                        .and_then(|next| pending_read(&mut evidence.steps, next));
                    if read {
                        evidence.steps[index_in_suffix].retry = pending;
                    }
                }
                if lookup_directory(parent, name).ok() != Some(identity) {
                    return Err(changed_sample());
                }
                break;
            }
            if let Some(key) = key {
                shared.insert(key, step_index);
            }
            let mut read_failed = false;

            // A broken attachment makes this point ambiguous. Its descendants
            // can still be reached through the connected mount if their opened
            // directories agree with it.
            if !path.is_some_and(|path| path.ambiguous) {
                let reading = read_view(&dir, index, current_point, depth);
                read_failed = matches!(&reading, Err(ViewError::Read(_)));
                record_reading(&mut ancestors[depth], identity, reading)?;
            }
            if lookup_directory(parent, name).ok() != Some(identity) {
                return Err(changed_sample());
            }
            evidence.steps.push(DirectoryStep {
                identity,
                depth,
                next: None,
                child: expected_child
                    .as_ref()
                    .and_then(|result| result.as_ref().ok().copied()),
                retry: read_failed.then_some(step_index),
                rechecked: false,
            });
            directory = Some(dir);
        }
        for index in (first..evidence.steps.len()).rev() {
            let step = &evidence.steps[index];
            if step.retry.is_none()
                && let Some(next) = step.next
            {
                evidence.steps[index].retry = evidence.steps[next].retry;
            }
        }
        if let Some(root) = link {
            evidence.views.push((mount, root));
        }
    }

    let mut headroom = u64::MAX;
    let mut failure = None;
    let mut prefix_error = None;
    for ancestor in ancestors.iter_mut().skip(widest) {
        if let Some(error) = ancestor.suffix_error.take() {
            record_error(&mut prefix_error, error);
        }
        match ancestor.reading {
            Some((_, Reading::Finite { cap, used })) => {
                headroom = headroom.min(cap.saturating_sub(used))
            }
            Some((_, Reading::Unlimited)) => {}
            None => {
                let mut error = ancestor.error.take();
                if let Some(prefix) = &prefix_error {
                    record_error(&mut error, Rc::clone(prefix));
                }
                failure = Some(error);
            }
        }
    }
    drop(prefix_error);
    if let Some(failure) = failure {
        return Err(failure.map_or_else(unresolved_cgroup, |error| {
            Rc::try_unwrap(error).unwrap_or_else(|error| error.kind().into())
        }));
    }

    // Each depth has a single reading identity. Join adjacent readings
    // only where a view observed that child's identity from that parent.
    // A separate bind of the leaf cannot fill in a missing parent edge.
    for (index, step) in evidence.steps.iter().enumerate() {
        if let Some(edge) = evidence.edges.get_mut(step.depth)
            && ancestors[step.depth]
                .reading
                .is_some_and(|(id, _)| id == step.identity)
            && let Some((child, _)) = ancestors[step.depth + 1].reading
            && step.child == Some(child)
        {
            edge.get_or_insert(index);
        }
    }
    if evidence.edges[widest..].iter().any(Option::is_none) {
        return Err(changed_sample());
    }
    Ok((headroom, evidence))
}

fn changed_sample() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "inconsistent process memory cgroup sample",
    )
}

fn unresolved_cgroup() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "process memory cgroup has no matching mount",
    )
}

fn decode_mount_path(mut field: &[u8]) -> io::Result<PathBuf> {
    let mut path = Vec::with_capacity(field.len());
    while let Some((&byte, rest)) = field.split_first() {
        field = rest;
        if byte != b'\\' {
            path.push(byte);
            continue;
        }
        let (escape, rest) = field
            .split_at_checked(3)
            .ok_or(io::ErrorKind::InvalidData)?;
        path.push(match escape {
            b"040" => b' ',
            b"011" => b'\t',
            b"012" => b'\n',
            b"134" => b'\\',
            _ => return Err(io::ErrorKind::InvalidData.into()),
        });
        field = rest;
    }
    let path = PathBuf::from(OsString::from_vec(path));
    validate_path(&path)?;
    Ok(path)
}

fn validate_path(path: &Path) -> io::Result<()> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

enum ViewError {
    Unmapped,
    Read(io::Error),
    Changed(io::Error),
}

impl From<io::Error> for ViewError {
    fn from(error: io::Error) -> Self {
        if error.raw_os_error() == Some(libc::ENODEV) {
            // Kernfs reports this when the controller file has been deactivated.
            Self::Changed(changed_sample())
        } else {
            Self::Read(error)
        }
    }
}

#[allow(unsafe_code)]
fn open_relative(dir: Option<&File>, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let fd = dir.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    // The path is NUL-terminated, and the optional directory stays open.
    // These flags never create a file, so openat needs no mode argument.
    let result = unsafe {
        libc::openat(
            fd,
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    // openat returned a new descriptor owned by this call.
    Ok(unsafe { File::from_raw_fd(result) })
}

fn directory_flags() -> libc::c_int {
    #[cfg(target_os = "linux")]
    return libc::O_PATH | libc::O_DIRECTORY;
    #[cfg(target_os = "macos")]
    return libc::O_SEARCH;
}

fn open_directory(parent: Option<&File>, name: &CStr) -> io::Result<File> {
    open_relative(parent, name, directory_flags())
}

fn evidence_flags() -> libc::c_int {
    #[cfg(target_os = "linux")]
    return libc::O_PATH;
    #[cfg(target_os = "macos")]
    return libc::O_EVTONLY | libc::O_NONBLOCK;
}

#[cfg(target_os = "linux")]
fn check_mount(file: &File, expected: u64) -> io::Result<()> {
    let actual = match statx_mount_id(file) {
        Some(id) => id,
        None => {
            let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
            info.lines()
                .find_map(|line| line.strip_prefix("mnt_id:"))
                .and_then(|id| id.trim().parse().ok())
                .ok_or(io::ErrorKind::InvalidData)?
        }
    };
    if actual != expected {
        return Err(changed_sample());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn check_mount(_: &File, _: u64) -> io::Result<()> {
    Ok(())
}

#[cfg(all(target_os = "linux", any(target_env = "gnu", target_env = "musl")))]
#[allow(unsafe_code)]
fn statx_mount_id(file: &File) -> Option<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::statx>::zeroed();
    // With AT_EMPTY_PATH the kernel queries the open descriptor itself.
    let result = unsafe {
        libc::syscall(
            libc::SYS_statx,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            stat.as_mut_ptr(),
        )
    };
    if result != 0 {
        return None;
    }
    // A successful call wrote the statx structure. The mask identifies
    // fields supported by this kernel and filesystem.
    let stat = unsafe { stat.assume_init() };
    (stat.stx_mask & libc::STATX_MNT_ID != 0).then_some(stat.stx_mnt_id)
}

#[cfg(all(target_os = "linux", not(any(target_env = "gnu", target_env = "musl"))))]
fn statx_mount_id(_: &File) -> Option<u64> {
    None
}

fn remaining_memory(
    open: impl Fn(&CStr, libc::c_int) -> Result<File, ViewError>,
    hierarchy: Hierarchy,
    v1_unlimited: u64,
) -> Result<Reading, ViewError> {
    let (limit, usage) = match hierarchy {
        Hierarchy::V1 => (c"memory.limit_in_bytes", c"memory.usage_in_bytes"),
        Hierarchy::V2 => (c"memory.max", c"memory.current"),
    };
    let read = |name| -> Result<String, ViewError> {
        let flags = if cfg!(target_os = "linux") {
            libc::O_RDONLY | libc::O_NONBLOCK
        } else {
            libc::O_RDONLY
        };
        read_controller(open(name, flags)?)
    };
    let cap = match read(limit) {
        Ok(cap) => cap,
        Err(ViewError::Read(error))
            if hierarchy == Hierarchy::V2 && error.kind() == io::ErrorKind::NotFound =>
        {
            // A cgroup without memory control has neither memory file.
            let evidence = open(c"cgroup.controllers", evidence_flags())?;
            if !evidence.metadata()?.is_file() {
                return Err(ViewError::Unmapped);
            }
            return match open(usage, evidence_flags()) {
                Err(ViewError::Read(error)) if error.kind() == io::ErrorKind::NotFound => {
                    Ok(Reading::Unlimited)
                }
                Err(error) => Err(error),
                Ok(_) => Err(error.into()),
            };
        }
        Err(error) => return Err(error),
    };
    if hierarchy == Hierarchy::V2 && cap.trim() == "max" {
        return Ok(Reading::Unlimited);
    }
    let cap = parse_bytes(&cap)?;
    if hierarchy == Hierarchy::V1 && cap == v1_unlimited {
        return Ok(Reading::Unlimited);
    }
    let used = parse_bytes(&read(usage)?)?;
    Ok(Reading::Finite { cap, used })
}

fn check_v1_member(
    open: impl Fn(&CStr, libc::c_int) -> Result<File, ViewError>,
    pid: &str,
) -> Result<(), ViewError> {
    let tasks = open(c"tasks", libc::O_RDONLY | libc::O_NONBLOCK)?;
    for tid in BufReader::new(tasks).lines() {
        if tid? == pid {
            return Ok(());
        }
    }
    Err(ViewError::Changed(changed_sample()))
}

fn read_controller(mut file: impl Read) -> Result<String, ViewError> {
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    Ok(raw)
}

fn parse_bytes(raw: &str) -> io::Result<u64> {
    raw.trim()
        .parse()
        .map_err(|_| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        sync::atomic::{AtomicUsize, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    const MEMINFO: &str = "MemAvailable:    8388608 kB\n";
    const V1_UNLIMITED: u64 = 9_223_372_036_854_771_712;

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Self {
            static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "nacre-host-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mount(id: u64, parent: u64, info: &str, root: &str, point: &Path) -> String {
        let point = point.to_str().unwrap().replace(' ', "\\040");
        format!("{id} {parent} 0:27 {root} {point} rw shared:1 - {info}\n")
    }

    fn swap_during_read<'a>(
        parent: &'a Path,
        phase: &'a Cell<u8>,
    ) -> impl Fn(&File) -> io::Result<()> + 'a {
        let tenant = parent.join("tenant");
        let other = parent.join("other");
        let moved = parent.join("moved");
        let parent = directory_identity(&File::open(parent).unwrap()).unwrap();
        let replacement = directory_identity(&File::open(&other).unwrap()).unwrap();
        move |dir| {
            match (phase.get(), directory_identity(dir)?) {
                (0, identity) if identity == parent => {
                    fs::rename(&tenant, &moved)?;
                    fs::rename(&other, &tenant)?;
                    phase.set(1);
                }
                (1, identity) if identity == replacement => {
                    fs::rename(&tenant, &other)?;
                    fs::rename(&moved, &tenant)?;
                    phase.set(2);
                }
                _ => {}
            }
            Ok(())
        }
    }

    #[test]
    fn memory_rejects_a_replacement_directory_after_names_are_restored() {
        let temp = Temp::new();
        for (info, rows, limit, usage, unlimited) in [
            (
                "cgroup2 cgroup rw",
                "0::",
                "memory.max",
                "memory.current",
                "max".into(),
            ),
            (
                "cgroup cgroup rw,cpu,memory",
                "3:cpu,memory:",
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                V1_UNLIMITED.to_string(),
            ),
        ] {
            let root = temp.0.join(limit);
            let tenant = root.join("tenant");
            let other = root.join("other");
            for dir in [&root, &tenant, &other] {
                fs::create_dir_all(dir).unwrap();
            }
            fs::write(root.join(limit), &unlimited).unwrap();
            fs::write(tenant.join(limit), "100").unwrap();
            let group = format!("{rows}/tenant\n");
            let mounts = mount(2, 1, info, "/", &root);
            let control =
                || available_memory(MEMINFO, group.as_bytes(), mounts.as_bytes(), V1_UNLIMITED);
            for replacement_cap in [unlimited.as_str(), "100"] {
                fs::write(other.join(limit), replacement_cap).unwrap();
                fs::write(other.join(usage), "0").unwrap();
                for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
                    fs::write(tenant.join(usage), used.to_string()).unwrap();
                    assert_eq!(control().unwrap(), expected);
                    let phase = Cell::new(0);
                    let swap = swap_during_read(&root, &phase);
                    let error = measure(
                        MEMINFO,
                        group.as_bytes(),
                        mounts.as_bytes(),
                        V1_UNLIMITED,
                        None,
                        &|dir, _| swap(dir),
                        || Ok(()),
                    )
                    .unwrap_err();
                    assert_eq!(phase.get(), 2);
                    assert_eq!(error.to_string(), changed_sample().to_string());
                    assert_eq!(control().unwrap(), expected);
                }
            }
        }
    }

    #[test]
    fn memory_keeps_the_deepest_error_when_a_prefix_and_a_file_fail() {
        let temp = Temp::new();
        let tenant = temp.0.join("root/tenant");
        let alias = temp.0.join("alias");
        fs::create_dir_all(&tenant).unwrap();
        fs::create_dir(&alias).unwrap();
        fs::write(tenant.parent().unwrap().join("memory.max"), "max").unwrap();
        fs::write(tenant.join("memory.max"), "100").unwrap();
        fs::create_dir(tenant.join("memory.current")).unwrap();
        fs::write(alias.join("memory.max"), "max").unwrap();
        let root = mount(2, 1, "cgroup2 cgroup rw", "/", tenant.parent().unwrap());
        let leaf = mount(3, 1, "cgroup2 cgroup rw", "/tenant/leaf", &alias);
        let group = b"0::/tenant/leaf";
        let sample = |mounts: &str| {
            available_memory(MEMINFO, group, mounts.as_bytes(), V1_UNLIMITED).unwrap_err()
        };
        assert_eq!(sample(&root).raw_os_error(), Some(libc::ENOENT));
        assert_eq!(sample(&(root + &leaf)).kind(), io::ErrorKind::IsADirectory);
    }

    #[test]
    fn memory_shares_directory_steps_for_aliases_without_memory_files() {
        let temp = Temp::new();
        let shared = temp.0.join("shared");
        let info = "cgroup2 cgroup rw";
        let mut group = shared.join("view");
        for _ in 0..=128 {
            fs::create_dir_all(&group).unwrap();
            fs::write(group.join("cgroup.controllers"), "cpu").unwrap();
            group.push("d");
        }
        let mut table = String::new();
        for views in 1..=128 {
            let alias = temp.0.join(format!("alias-{views}"));
            std::os::unix::fs::symlink(&shared, &alias).unwrap();
            table += &mount(views as u64, 0, info, "/", &alias.join("view"));
            if [32, 64, 128].contains(&views) {
                let checks = Cell::new(0);
                let group = format!("0::{}\n", "/d".repeat(views));
                let result = measure(
                    MEMINFO,
                    group.as_bytes(),
                    table.as_bytes(),
                    V1_UNLIMITED,
                    None,
                    &|_, _| {
                        checks.set(checks.get() + 1);
                        Ok(())
                    },
                    || Ok(()),
                );
                assert_eq!(result.unwrap(), 8 << 30);
                // One controller-presence check per directory, plus each
                // alias root and the shared descendants on both passes.
                assert_eq!(checks.get(), 5 * views + 1);
            }
        }

        let alias = temp.0.join("alias-1/view");
        let covered = mount(1, 0, info, "/", &alias);
        let file_mount = mount(
            3,
            1,
            info,
            "/cgroup.controllers",
            &alias.join("cgroup.controllers"),
        );
        let plain = mount(2, 0, info, "/", &temp.0.join("alias-2/view"));
        for table in [
            plain.clone() + &covered + &file_mount,
            covered + &file_mount + &plain,
        ] {
            let file_checks = Cell::new(0);
            assert_eq!(
                measure(
                    MEMINFO,
                    b"0::/d",
                    table.as_bytes(),
                    V1_UNLIMITED,
                    None,
                    &|_, id| {
                        if id == 3 {
                            file_checks.set(file_checks.get() + 1);
                        }
                        Ok(())
                    },
                    || Ok(()),
                )
                .unwrap(),
                8 << 30,
            );
            assert_eq!(file_checks.get(), 1);
        }
    }

    #[test]
    fn memory_requires_the_v1_task_in_the_opened_tenant() {
        let temp = Temp::new();
        let tenant = temp.0.join("tenant");
        let mounts = mount(2, 1, "cgroup cgroup rw,memory", "/tenant", &tenant);
        fs::create_dir(&tenant).unwrap();
        fs::write(tenant.join("memory.limit_in_bytes"), "100").unwrap();
        for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
            fs::write(tenant.join("memory.usage_in_bytes"), used.to_string()).unwrap();
            let sample = |tasks| {
                fs::write(tenant.join("tasks"), tasks).unwrap();
                measure(
                    MEMINFO,
                    b"3:memory:/tenant",
                    mounts.as_bytes(),
                    V1_UNLIMITED,
                    Some(42),
                    &|_, _| Ok(()),
                    || Ok(()),
                )
                .map_err(|error| error.kind())
            };
            assert_eq!(sample("41\n42\n43\n"), Ok(expected));
            assert_eq!(sample("41\n43\n142\n"), Err(io::ErrorKind::InvalidData));
        }
    }

    #[test]
    fn memory_rejects_detached_directories_during_the_final_walk() {
        let temp = Temp::new();
        let tenant = temp.0.join("tenant");
        let info = "cgroup2 cgroup rw";
        let mounts = mount(2, 1, info, "/", &temp.0);
        let groups = b"0::/tenant";
        fs::write(temp.0.join("memory.max"), "max").unwrap();
        for used in [99, 100, 101] {
            fs::create_dir(&tenant).unwrap();
            fs::write(tenant.join("memory.max"), "1000").unwrap();
            fs::write(tenant.join("memory.current"), used.to_string()).unwrap();
            let original = directory_identity(&File::open(&tenant).unwrap()).unwrap();
            let rechecking = Cell::new(false);
            let removed = Cell::new(false);
            let error = measure(
                MEMINFO,
                groups,
                mounts.as_bytes(),
                V1_UNLIMITED,
                None,
                &|dir, _| {
                    if rechecking.get() && directory_identity(dir)? == original {
                        fs::remove_dir_all(&tenant)?;
                        removed.set(true);
                    }
                    Ok(())
                },
                || {
                    rechecking.set(true);
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(removed.get());
            assert_eq!(error.to_string(), changed_sample().to_string());
            assert_eq!(
                available_memory(MEMINFO, groups, mounts.as_bytes(), V1_UNLIMITED)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::NotFound
            );
        }
    }

    #[test]
    fn memory_confirms_the_named_chain_after_all_alias_checks() {
        let info = "cgroup2 cgroup rw";
        for alias_changes in [0, 1, 2] {
            let temp = Temp::new();
            let root = temp.0.join("root");
            let parent = root.join("parent");
            let tenant = parent.join("tenant");
            fs::create_dir_all(&tenant).unwrap();
            for dir in [&root, &parent, &tenant] {
                fs::write(dir.join("memory.max"), "max").unwrap();
            }
            let original = directory_identity(&File::open(&tenant).unwrap()).unwrap();
            let mut table = mount(2, 1, info, "/", &root);
            for id in [3, 4] {
                let link = temp.0.join(format!("alias-{id}"));
                std::os::unix::fs::symlink(&temp.0, &link).unwrap();
                table += &mount(id, 1, info, "/", &link.join("root"));
            }
            let final_walk = Cell::new(false);
            let observed_leaf = Cell::new(false);
            let changes = Cell::new(0);
            let error = measure(
                MEMINFO,
                b"0::/parent/tenant",
                table.as_bytes(),
                V1_UNLIMITED,
                None,
                &|file, id| {
                    if final_walk.get() {
                        if id == 2 && directory_identity(file)? == original {
                            observed_leaf.set(true);
                            if alias_changes == 0 {
                                fs::rename(&parent, root.join("moved"))?;
                                fs::create_dir_all(&tenant)?;
                                changes.set(1);
                            }
                        }
                        if (3..3 + alias_changes).contains(&id) {
                            assert!(observed_leaf.get());
                            let old = File::open(&tenant)?;
                            fs::remove_dir_all(&tenant)?;
                            fs::create_dir(&tenant)?;
                            assert_ne!(
                                directory_identity(&old)?,
                                directory_identity(&File::open(&tenant)?)?
                            );
                            changes.set(changes.get() + 1);
                        }
                    }
                    Ok(())
                },
                || {
                    final_walk.set(true);
                    Ok(())
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), changed_sample().to_string());
            assert_eq!(changes.get(), alias_changes.max(1));
        }
    }

    #[test]
    #[allow(unsafe_code)]
    fn memory_opens_descendants_across_the_kernel_path_argument_limit() {
        let limit = libc::PATH_MAX as usize;
        for length in [limit - 1, limit, limit + 1] {
            let temp = Temp::new();
            let root = File::open(&temp.0).unwrap();
            let mut names = Vec::new();
            let mut remaining = length;
            let mut parent = root.try_clone().unwrap();
            while remaining != 0 {
                let size = remaining.min(64);
                let size = if remaining == size + 1 {
                    size - 1
                } else {
                    size
                };
                let name = CString::new(vec![b'd'; size - 1]).unwrap();
                // The descriptor stays open and name is NUL-terminated.
                assert_eq!(
                    unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) },
                    0
                );
                parent = open_directory(Some(&parent), &name).unwrap();
                names.push(name);
                remaining -= size;
            }
            let from_alias = DescendantPath::new(&names)
                .open(&root, 0, names.len())
                .unwrap();
            assert_eq!(
                directory_identity(&from_alias).unwrap(),
                directory_identity(&parent).unwrap()
            );
        }
    }

    #[test]
    fn memory_rejects_a_read_from_a_removed_controller() {
        struct RemovedController;

        impl Read for RemovedController {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(libc::ENODEV))
            }
        }

        let Err(ViewError::Changed(error)) = read_controller(RemovedController) else {
            panic!("expected an inconsistent sample after reading a removed controller");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), changed_sample().to_string());
    }

    #[cfg(target_os = "linux")]
    struct LiveCgroup {
        root: PathBuf,
        process: Option<std::process::Child>,
    }

    #[cfg(target_os = "linux")]
    impl LiveCgroup {
        fn new(root: PathBuf, hierarchy: Hierarchy) -> io::Result<Self> {
            fs::create_dir(&root)?;
            let mut group = Self {
                root,
                process: None,
            };
            if hierarchy == Hierarchy::V2 {
                let controllers = fs::read_to_string(group.root.join("cgroup.controllers"))?;
                if !controllers.split_whitespace().any(|name| name == "memory") {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "memory controller is unavailable to the test subtree",
                    ));
                }
                fs::write(group.root.join("cgroup.subtree_control"), "+memory")?;
            }
            let tenant = group.root.join("tenant");
            fs::create_dir(&tenant)?;
            if hierarchy == Hierarchy::V2 {
                fs::write(tenant.join("memory.max"), "67108864")?;
            }
            fs::create_dir(group.root.join("other"))?;
            group.process = Some(std::process::Command::new("sleep").arg("60").spawn()?);
            group.move_process(&tenant)?;
            Ok(group)
        }

        fn pid(&self) -> u32 {
            self.process.as_ref().unwrap().id()
        }

        fn move_process(&self, destination: &Path) -> io::Result<()> {
            fs::write(destination.join("cgroup.procs"), self.pid().to_string())
        }

        fn snapshot(&self) -> io::Result<(Vec<u8>, Vec<u8>)> {
            Ok((
                fs::read(format!("/proc/{}/cgroup", self.pid()))?,
                fs::read("/proc/self/mountinfo")?,
            ))
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for LiveCgroup {
        fn drop(&mut self) {
            if let Some(process) = &mut self.process {
                let _ = process.kill();
                let _ = process.wait();
            }
            for name in ["tenant", "other", "moved"] {
                let _ = fs::remove_dir(self.root.join(name));
            }
            let _ = fs::remove_dir(&self.root);
        }
    }

    #[cfg(target_os = "linux")]
    fn live_cgroup_parents(hierarchy: Hierarchy) -> Vec<PathBuf> {
        if hierarchy == Hierarchy::V2
            && let Some(parent) = std::env::var_os("NACRE_TEST_CGROUP_V2_PARENT")
        {
            return vec![PathBuf::from(parent)];
        }
        let mounts = fs::read("/proc/self/mountinfo").unwrap();
        let groups = fs::read("/proc/self/cgroup").unwrap();
        let group = proc_lines(&groups).find_map(|line| {
            let mut fields = line.splitn(3, |&byte| byte == b':');
            let (id, controllers, group) = (fields.next()?, fields.next()?, fields.next()?);
            match hierarchy {
                Hierarchy::V1 if has_memory(controllers) => Some(group),
                Hierarchy::V2 if id == b"0" && controllers.is_empty() => Some(group),
                _ => None,
            }
        });
        let Some(group) = group else {
            return Vec::new();
        };
        let group = Path::new(OsStr::from_bytes(group));
        let table = proc_lines(&mounts)
            .map(parse_mount)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        let tree = MountTree::build(&table).unwrap();
        table
            .iter()
            .enumerate()
            .filter_map(|(index, mount)| {
                let (kind, root) = mount.controller.as_ref()?;
                if *kind != hierarchy || tree.paths[tree.points[index]].visible != Some(index) {
                    return None;
                }
                Some(mount.point.join(group.strip_prefix(root).ok()?))
            })
            .collect()
    }

    #[cfg(target_os = "linux")]
    fn live_cgroup(hierarchy: Hierarchy) -> Option<LiveCgroup> {
        let version = match hierarchy {
            Hierarchy::V1 => "v1",
            Hierarchy::V2 => "v2",
        };
        let name = Temp::new();
        let mut reason = "no visible membership mount".to_owned();
        for parent in live_cgroup_parents(hierarchy) {
            match LiveCgroup::new(parent.join(name.0.file_name().unwrap()), hierarchy) {
                Ok(group) => return Some(group),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::PermissionDenied
                            | io::ErrorKind::ReadOnlyFilesystem
                            | io::ErrorKind::Unsupported
                    ) =>
                {
                    reason = error.to_string();
                }
                Err(error) => panic!("could not prepare cgroup {version}: {error}"),
            }
        }
        println!("skipped: no writable cgroup {version} with memory control: {reason}");
        None
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a writable delegated cgroup v2 with memory control"]
    fn memory_rejects_recreated_live_cgroup_v2() {
        let Some(live) = live_cgroup(Hierarchy::V2) else {
            return;
        };
        let tenant = live.root.join("tenant");
        let other = live.root.join("other");
        let snapshot = live.snapshot().unwrap();
        let reread = || live.snapshot();
        let clean_sample =
            || sample_memory(MEMINFO, &snapshot.0, &snapshot.1, V1_UNLIMITED, reread).unwrap();
        clean_sample();

        for (trigger, during_recheck) in [
            (tenant.clone(), false),
            (tenant.join("memory.current"), false),
            (live.root.clone(), true),
            (tenant.clone(), true),
        ] {
            let identity_at = |path| directory_identity(&File::open(path)?);
            let trigger_identity = identity_at(&trigger).unwrap();
            let original = identity_at(&tenant).unwrap();
            let replaced = Cell::new(false);
            let rechecking = Cell::new(false);
            let error = measure(
                MEMINFO,
                &snapshot.0,
                &snapshot.1,
                V1_UNLIMITED,
                None,
                &|file, expected_mount| {
                    check_mount(file, expected_mount)?;
                    if !replaced.get()
                        && rechecking.get() == during_recheck
                        && directory_identity(file)? == trigger_identity
                    {
                        live.move_process(&other)?;
                        assert_ne!(reread()?.0, snapshot.0);
                        fs::remove_dir(&tenant)?;
                        fs::create_dir(&tenant)?;
                        fs::write(tenant.join("memory.max"), "67108864")?;
                        live.move_process(&tenant)?;
                        assert_ne!(identity_at(&tenant)?, original);
                        assert_eq!(reread()?, snapshot);
                        replaced.set(true);
                    }
                    Ok(())
                },
                || {
                    assert_eq!(reread()?, snapshot);
                    rechecking.set(true);
                    Ok(())
                },
            )
            .unwrap_err();
            assert!(replaced.get(), "replacement at {trigger:?} failed: {error}");
            assert_eq!(error.to_string(), changed_sample().to_string());
            clean_sample();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a writable cgroup v1 memory hierarchy"]
    fn memory_rejects_renamed_live_cgroup_v1() {
        let Some(live) = live_cgroup(Hierarchy::V1) else {
            return;
        };
        let (groups, mounts) = live.snapshot().unwrap();
        let snapshot = (groups, mounts);
        let verify_inputs = || {
            assert_eq!(live.snapshot()?, snapshot);
            Ok(())
        };
        for (swap_on_read, swap_on_recheck, early_cycle) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let phase = Cell::new(0);
            let swap = swap_during_read(&live.root, &phase);
            let rechecking = Cell::new(false);
            let result = measure(
                MEMINFO,
                &snapshot.0,
                &snapshot.1,
                V1_UNLIMITED,
                Some(live.pid()),
                &|dir, expected_mount| {
                    check_mount(dir, expected_mount)?;
                    if (swap_on_read && !rechecking.get()) || (swap_on_recheck && rechecking.get())
                    {
                        let before = phase.get();
                        swap(dir)?;
                        if before == 0 && phase.get() == 1 {
                            assert_ne!(live.snapshot()?.0, snapshot.0);
                            if early_cycle && !rechecking.get() {
                                // Restore the name before the first child
                                // open so the second cycle reaches recheck.
                                swap(&File::open(live.root.join("tenant"))?)?;
                                assert_eq!(phase.get(), 2);
                                verify_inputs()?;
                            }
                        }
                    }
                    Ok(())
                },
                || {
                    verify_inputs()?;
                    phase.set(0);
                    rechecking.set(true);
                    Ok(())
                },
            );
            if swap_on_read || swap_on_recheck {
                assert_eq!(rechecking.get(), swap_on_recheck);
                assert_eq!(phase.get(), 2);
                assert_eq!(
                    result.unwrap_err().to_string(),
                    changed_sample().to_string()
                );
            } else {
                result.unwrap();
            }
            measure(
                MEMINFO,
                &snapshot.0,
                &snapshot.1,
                V1_UNLIMITED,
                Some(live.pid()),
                &check_mount,
                verify_inputs,
            )
            .unwrap();
        }
    }

    #[test]
    fn memory_reads_each_membership_once_and_rejects_conflicting_rows() {
        let temp = Temp::new();
        let mut table = String::new();
        for (info, rows, limit, usage, unlimited) in [
            (
                "cgroup2 cgroup rw",
                "0::",
                "memory.max",
                "memory.current",
                "max".into(),
            ),
            (
                "cgroup cgroup rw,cpu,memory",
                "3:cpu,memory:",
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                V1_UNLIMITED.to_string(),
            ),
        ] {
            let root = temp.0.join(limit);
            let a = root.join("a");
            let b = root.join("b");
            for dir in [&a, &b] {
                fs::create_dir_all(dir).unwrap();
            }
            fs::write(root.join(limit), &unlimited).unwrap();
            fs::write(b.join(limit), &unlimited).unwrap();
            fs::write(a.join(limit), "100").unwrap();
            let mounts = mount(2, 1, info, "/", &root);
            let one = format!("{rows}/a\n");
            let two = format!("{rows}/b\n");
            let sample = |groups: &str| {
                let checks = Cell::new(0);
                let result = measure(
                    MEMINFO,
                    groups.as_bytes(),
                    mounts.as_bytes(),
                    V1_UNLIMITED,
                    None,
                    &|_, _| {
                        checks.set(checks.get() + 1);
                        Ok(())
                    },
                    || Ok(()),
                )
                .map_err(|error| error.kind());
                (result, checks.get())
            };
            assert_eq!(sample(""), (Ok(8 << 30), 0));
            for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
                fs::write(a.join(usage), used.to_string()).unwrap();
                let single = sample(&one);
                assert_eq!(single.0, Ok(expected));
                assert_eq!(sample(&one.repeat(2)), single);
                for groups in [one.clone() + &two, two.clone() + &one] {
                    assert_eq!(sample(&groups), (Err(io::ErrorKind::InvalidData), 0));
                }
                if rows == "3:cpu,memory:" {
                    for count in [1, 2, 3, 127, 128, 129] {
                        let groups = (3..3 + count)
                            .map(|id| format!("{id}:cpu,memory:/a\n"))
                            .collect::<String>();
                        assert_eq!(
                            sample(&groups),
                            if count == 1 {
                                single
                            } else {
                                (Err(io::ErrorKind::InvalidData), 0)
                            }
                        );
                    }
                }
            }
            let id = if rows == "0::" { 2 } else { 3 };
            let record = mount(id, 1, info, "/", &root);
            table += &if id == 3 {
                record.replace("0:27", "0:28")
            } else {
                record
            };
        }
        for groups in [
            b"0::/b\n3:cpu,memory:/a\n".as_slice(),
            b"3:cpu,memory:/a\n0::/b\n",
        ] {
            assert_eq!(
                available_memory(MEMINFO, groups, table.as_bytes(), V1_UNLIMITED).unwrap(),
                0
            );
        }
    }

    #[test]
    fn memory_uses_only_the_widest_views_device_for_descendants() {
        let temp = Temp::new();
        let root = temp.0.join("root");
        let child = root.join("tenant");
        fs::create_dir_all(&child).unwrap();
        let alias = temp.0.join("alias");
        std::os::unix::fs::symlink(&temp.0, &alias).unwrap();
        let wide_link = temp.0.join("wide");
        std::os::unix::fs::symlink(&temp.0, &wide_link).unwrap();
        let other_root = temp.0.join("other");
        fs::create_dir(&other_root).unwrap();
        let info = "cgroup2 cgroup rw";
        fs::write(root.join("memory.max"), "max").unwrap();
        fs::write(child.join("memory.max"), "100").unwrap();
        let broad = mount(2, 1, info, "/", &root);
        let overmount = mount(3, 2, info, "/tenant", &child);
        let different = overmount.replace("0:27", "0:28");
        let right = mount(4, 1, info, "/tenant", &alias.join("root/tenant"));
        let other_root = mount(5, 1, info, "/", &other_root).replace("0:27", "0:28");
        let wide_alias = mount(6, 1, info, "/", &wide_link.join("root"));
        let sample = |mounts: &[&str]| {
            available_memory(
                MEMINFO,
                b"0::/tenant",
                mounts.concat().as_bytes(),
                V1_UNLIMITED,
            )
            .map_err(|error| error.kind())
        };
        for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
            fs::write(child.join("memory.current"), used.to_string()).unwrap();
            assert_eq!(sample(&[&broad, &different]), Err(io::ErrorKind::NotFound));
            assert_eq!(
                sample(&[&broad, &different, &right]),
                Err(io::ErrorKind::InvalidData)
            );
            assert_eq!(
                sample(&[&right, &different, &broad, &wide_alias]),
                Ok(expected)
            );
            assert_eq!(
                sample(&[&wide_alias, &broad, &different, &right]),
                Ok(expected)
            );
            assert_eq!(sample(&[&broad, &overmount, &right]), Ok(expected));
            assert_eq!(
                sample(&[&broad, &other_root]),
                Err(io::ErrorKind::InvalidData)
            );
        }
    }

    #[test]
    fn memory_rechecks_membership_and_mounts_even_without_a_memory_controller() {
        let groups = b"2:cpu:/tenant\n";
        let mounts = b"1 1 0:1 / / rw - tmpfs tmpfs rw\n";
        let sample = |current_groups: &[u8], current_mounts: &[u8]| {
            sample_memory(MEMINFO, groups, mounts, V1_UNLIMITED, || {
                Ok((current_groups.to_vec(), current_mounts.to_vec()))
            })
            .map_err(|error| error.kind())
        };
        assert_eq!(sample(groups, mounts), Ok(8 << 30));
        assert_eq!(
            sample(b"0::/tenant\n", mounts),
            Err(io::ErrorKind::InvalidData)
        );
        assert_eq!(sample(groups, b""), Err(io::ErrorKind::InvalidData));
    }

    #[test]
    fn memory_follows_ancestors_in_standard_and_subtree_mounts() {
        let root = Temp::new();
        for (fs_type, options, group, mount_root, mount_point) in [
            ("cgroup2", "rw", "0::/tenant/node", "/", "unified"),
            (
                "cgroup",
                "rw,memory",
                "3:memory:/tenant/node",
                "/",
                "memory",
            ),
            (
                "cgroup",
                "rw,cpu,memory",
                "3:cpu,memory:/tenant/node",
                "/",
                "cpu,memory",
            ),
            (
                "cgroup2",
                "rw",
                "0::/outside scope/tenant/node",
                "/outside\\040scope",
                "subtree mount",
            ),
        ] {
            let mount_point = root.0.join(mount_point);
            let parent = mount_point.join("tenant");
            let leaf = parent.join("node");
            fs::create_dir_all(&leaf).unwrap();
            let mountinfo = mount(
                42,
                35,
                &format!("{fs_type} cgroup {options}"),
                mount_root,
                &mount_point,
            );
            let measure = || {
                available_memory(
                    MEMINFO,
                    group.as_bytes(),
                    mountinfo.as_bytes(),
                    V1_UNLIMITED,
                )
            };
            let (limit, usage, unlimited) = if fs_type == "cgroup2" {
                for dir in [&mount_point, &parent, &leaf] {
                    fs::write(dir.join("cgroup.controllers"), "").unwrap();
                }
                ("memory.max", "memory.current", "max".into())
            } else {
                (
                    "memory.limit_in_bytes",
                    "memory.usage_in_bytes",
                    V1_UNLIMITED.to_string(),
                )
            };
            if fs_type == "cgroup2" {
                assert_eq!(measure().unwrap(), 8 << 30);
            }
            for dir in [&mount_point, &parent, &leaf] {
                fs::write(dir.join(limit), &unlimited).unwrap();
            }
            assert_eq!(measure().unwrap(), 8 << 30);

            let cap = 256u64 << 20;
            fs::write(parent.join(limit), cap.to_string()).unwrap();
            assert_eq!(measure().unwrap_err().kind(), io::ErrorKind::NotFound);
            for (used, expected) in [(192 << 20, 64 << 20), (cap - 1, 1), (cap, 0), (cap + 1, 0)] {
                fs::write(parent.join(usage), used.to_string()).unwrap();
                assert_eq!(measure().unwrap(), expected, "{group}, usage {used}");
            }
            fs::write(parent.join(usage), (192u64 << 20).to_string()).unwrap();
            fs::write(leaf.join(limit), "100").unwrap();
            fs::write(leaf.join(usage), "98").unwrap();
            assert_eq!(measure().unwrap(), 2);

            fs::write(mount_point.join(limit), "100").unwrap();
            fs::write(mount_point.join(usage), "99").unwrap();
            assert_eq!(measure().unwrap(), 1);
            fs::remove_file(leaf.join(limit)).unwrap();
            assert_eq!(measure().unwrap_err().kind(), io::ErrorKind::NotFound);
            fs::remove_dir_all(&leaf).unwrap();
            assert_eq!(measure().unwrap_err().kind(), io::ErrorKind::NotFound);
        }
    }

    #[test]
    fn memory_distinguishes_unlimited_from_unresolved() {
        let dir = Temp::new();
        let mountinfo = mount(42, 35, "cgroup2 cgroup rw", "/tenant", &dir.0);
        fs::write(dir.0.join("cgroup.controllers"), "memory").unwrap();
        let measure =
            |groups| available_memory(MEMINFO, groups, mountinfo.as_bytes(), V1_UNLIMITED);
        assert_eq!(measure(b"0::/tenant\n").unwrap(), 8 << 30);
        assert_eq!(measure(b"2:cpu:/tenant\n").unwrap(), 8 << 30);
        for groups in [b"0::/tenant-other".as_slice(), b"3:memory:/tenant"] {
            assert_eq!(measure(groups).unwrap_err().kind(), io::ErrorKind::NotFound);
        }
        assert_eq!(
            measure(b"0::/tenant/../tenant").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            available_memory("", b"0::/tenant", mountinfo.as_bytes(), V1_UNLIMITED)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn memory_checks_both_wider_mounts_and_limits_near_the_v1_sentinel() {
        let temp = Temp::new();
        let wider = temp.0.join("wider");
        let alias = temp.0.join("alias");
        std::os::unix::fs::symlink(&wider, &alias).unwrap();
        let narrower = alias.join("tenant");
        fs::create_dir_all(wider.join("tenant")).unwrap();
        for dir in [&wider, &wider.join("tenant")] {
            fs::write(dir.join("memory.limit_in_bytes"), V1_UNLIMITED.to_string()).unwrap();
        }
        let cap = V1_UNLIMITED - 4096;
        fs::write(wider.join("memory.limit_in_bytes"), cap.to_string()).unwrap();
        let mounts = mount(42, 35, "cgroup cgroup rw,memory", "/tenant", &narrower)
            + &mount(43, 35, "cgroup cgroup rw,memory", "/", &wider);
        for (used, expected) in [(cap - 1, 1), (cap, 0), (cap + 1, 0)] {
            fs::write(wider.join("memory.usage_in_bytes"), used.to_string()).unwrap();
            assert_eq!(
                available_memory(
                    MEMINFO,
                    b"3:memory:/tenant",
                    mounts.as_bytes(),
                    V1_UNLIMITED
                )
                .unwrap(),
                expected
            );
        }
    }

    #[test]
    fn memory_checks_the_mount_covering_each_ancestor() {
        for (info, group, limit, usage, unlimited) in [
            (
                "cgroup2 cgroup rw",
                "0::/tenant/node",
                "memory.max",
                "memory.current",
                "max".into(),
            ),
            (
                "cgroup cgroup rw,cpu,memory",
                "3:cpu,memory:/tenant/node",
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                V1_UNLIMITED.to_string(),
            ),
        ] {
            let temp = Temp::new();
            let broad = temp.0.join("broad");
            let parent = broad.join("tenant");
            let leaf = parent.join("node");
            let alias = temp.0.join("alias");
            let leaf_alias = temp.0.join("leaf");
            for dir in [
                &broad,
                &parent,
                &leaf,
                &alias,
                &alias.join("node"),
                &leaf_alias,
            ] {
                fs::create_dir_all(dir).unwrap();
                fs::write(dir.join(limit), &unlimited).unwrap();
            }
            let namespace_root = mount(35, 35, "tmpfs tmpfs rw", "/", Path::new("/"));
            let broad_mount = mount(42, 35, info, "/", &broad);
            let unrelated = mount(43, 42, info, "/other", &parent);
            let same = mount(44, 42, info, "/tenant", &parent);
            let parent_view = mount(45, 35, info, "/tenant", &alias);
            let leaf_view = mount(46, 35, info, "/tenant/node", &leaf_alias);
            let link = temp.0.join("link");
            std::os::unix::fs::symlink(&temp.0, &link).unwrap();
            let wide_view = mount(50, 35, info, "/", &link.join("broad"));
            let measure = |records: &[&str]| {
                let mountinfo = namespace_root.clone() + &records.concat();
                available_memory(
                    MEMINFO,
                    group.as_bytes(),
                    mountinfo.as_bytes(),
                    V1_UNLIMITED,
                )
                .map_err(|error| error.kind())
            };

            assert_eq!(
                measure(&[&broad_mount, &unrelated]),
                Err(io::ErrorKind::NotFound)
            );
            assert_eq!(
                measure(&[&broad_mount, &unrelated, &leaf_view]),
                Err(io::ErrorKind::NotFound)
            );
            assert_eq!(measure(&[&broad_mount, &same]), Ok(8 << 30));

            fs::write(alias.join(limit), "100").unwrap();
            fs::write(parent.join(limit), "100").unwrap();
            for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
                fs::write(alias.join(usage), used.to_string()).unwrap();
                fs::write(parent.join(usage), used.to_string()).unwrap();
                assert_eq!(
                    measure(&[&broad_mount, &unrelated, &parent_view]),
                    Err(io::ErrorKind::InvalidData)
                );
                assert_eq!(
                    measure(&[&broad_mount, &unrelated, &wide_view]),
                    Ok(expected)
                );
            }
            fs::write(parent.join(limit), &unlimited).unwrap();

            let stacked = mount(47, 43, info, "/tenant", &parent);
            let hidden_child = mount(48, 43, info, "/other/node", &leaf);
            assert_eq!(
                measure(&[&hidden_child, &stacked, &unrelated, &broad_mount]),
                Ok(8 << 30)
            );

            let other_fs = mount(49, 45, "tmpfs tmpfs rw", "/", &alias.join("node"));
            assert_eq!(
                measure(&[&broad_mount, &unrelated, &parent_view, &other_fs]),
                Err(io::ErrorKind::NotFound)
            );
            assert_eq!(
                measure(&[
                    &broad_mount,
                    &unrelated,
                    &parent_view,
                    &other_fs,
                    &leaf_view
                ]),
                Err(io::ErrorKind::InvalidData)
            );
        }
    }

    #[test]
    fn memory_checks_file_mounts_before_using_a_view() {
        for (info, group, limit, usage, unlimited) in [
            (
                "cgroup2 cgroup rw",
                "0::/tenant/node",
                "memory.max",
                "memory.current",
                "max".into(),
            ),
            (
                "cgroup cgroup rw,cpu,memory",
                "3:cpu,memory:/tenant/node",
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                V1_UNLIMITED.to_string(),
            ),
        ] {
            let temp = Temp::new();
            let view = temp.0.join("view");
            let parent = view.join("tenant");
            let link = temp.0.join("link");
            std::os::unix::fs::symlink(&view, &link).unwrap();
            let alias = link.join("tenant");
            for dir in [&view, &parent, &parent.join("node")] {
                fs::create_dir(dir).unwrap();
                fs::write(dir.join(limit), &unlimited).unwrap();
            }
            fs::write(alias.join(limit), "100").unwrap();
            let broad = mount(42, 35, info, "/", &view);
            let alias_mount = mount(43, 35, info, "/tenant", &alias);
            let measure = |records: &[&str]| {
                available_memory(
                    MEMINFO,
                    group.as_bytes(),
                    records.concat().as_bytes(),
                    V1_UNLIMITED,
                )
                .map_err(|error| error.kind())
            };

            for file in [limit, usage] {
                let path = parent.join(file);
                let shadow = mount(44, 42, info, &format!("/other/{file}"), &path);
                let same = mount(44, 42, info, &format!("/tenant/{file}"), &path);
                for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
                    let used = used.to_string();
                    fs::write(parent.join(limit), "100").unwrap();
                    fs::write(parent.join(usage), used).unwrap();
                    assert_eq!(measure(&[&broad, &same]), Ok(expected));
                    assert_eq!(measure(&[&broad, &shadow]), Err(io::ErrorKind::NotFound));
                    assert_eq!(measure(&[&broad, &shadow, &alias_mount]), Ok(expected));
                    assert_eq!(measure(&[&alias_mount, &broad, &shadow]), Ok(expected));
                }
            }
        }
    }

    #[test]
    fn memory_checks_file_mounts_used_to_confirm_an_absent_v2_limit() {
        let temp = Temp::new();
        let view = temp.0.join("view");
        let alias = temp.0.join("alias");
        fs::create_dir(&view).unwrap();
        fs::create_dir(&alias).unwrap();
        fs::write(view.join("cgroup.controllers"), "memory").unwrap();
        fs::write(alias.join("memory.max"), "100").unwrap();
        let info = "cgroup2 cgroup rw";
        let direct = mount(42, 35, info, "/tenant", &view);
        let alias_mount = mount(43, 35, info, "/tenant", &alias);
        let measure = |records: &[&str]| {
            available_memory(
                MEMINFO,
                b"0::/tenant",
                records.concat().as_bytes(),
                V1_UNLIMITED,
            )
            .map_err(|error| error.kind())
        };
        assert_eq!(measure(&[&direct]), Ok(8 << 30));

        for file in ["memory.max", "cgroup.controllers", "memory.current"] {
            let shadow = mount(44, 42, info, &format!("/other/{file}"), &view.join(file));
            for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
                fs::write(alias.join("memory.current"), used.to_string()).unwrap();
                assert_eq!(measure(&[&direct, &shadow]), Err(io::ErrorKind::NotFound));
                assert_eq!(measure(&[&direct, &shadow, &alias_mount]), Ok(expected));
                assert_eq!(measure(&[&alias_mount, &direct, &shadow]), Ok(expected));
            }
        }
    }

    #[test]
    fn memory_retries_a_correctly_mapped_view_after_a_read_error() {
        for (info, group, limit, usage) in [
            (
                "cgroup2 cgroup rw",
                "0::/tenant",
                "memory.max",
                "memory.current",
            ),
            (
                "cgroup cgroup rw,cpu,memory",
                "3:cpu,memory:/tenant",
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
            ),
        ] {
            let temp = Temp::new();
            let view = temp.0.join("view");
            let alias = temp.0.join("alias");
            for dir in [&view, &alias] {
                fs::create_dir(dir).unwrap();
                fs::write(dir.join(limit), "100").unwrap();
            }
            fs::create_dir(view.join(usage)).unwrap();
            let direct = mount(42, 35, info, "/tenant", &view);
            let alias_mount = mount(43, 35, info, "/tenant", &alias);
            let measure = |records: &[&str]| {
                available_memory(
                    MEMINFO,
                    group.as_bytes(),
                    records.concat().as_bytes(),
                    V1_UNLIMITED,
                )
                .map_err(|error| error.kind())
            };
            for (used, expected) in [(99, 1), (100, 0), (101, 0)] {
                fs::write(alias.join(usage), used.to_string()).unwrap();
                assert_eq!(measure(&[&direct]), Err(io::ErrorKind::IsADirectory));
                assert_eq!(measure(&[&direct, &alias_mount]), Ok(expected));
                assert_eq!(measure(&[&alias_mount, &direct]), Ok(expected));
            }
        }
    }
}
