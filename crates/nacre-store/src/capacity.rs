//! Model-specific space accounting for copy-on-write installation. The node
//! can combine these figures with ledger, history, pools and serving budgets.

use std::path::Path;
#[cfg(unix)]
use std::{io, os::fd::AsFd};

use crate::{Error, Manifest, RELEASE_BYTES, Result, add, mul, zero_hash};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreCapacity {
    /// Total logical canonical fp32 model, including repeated and zero fields.
    pub canonical_bytes: u128,
    /// Unique nonsynthesized content referenced by the target manifest.
    pub distinct_chunk_bytes: u128,
    /// Bytes of unavailable nonzero fields to fetch or reconstruct; all
    /// prior files and version pins are retained during staging.
    pub new_chunk_bytes: u128,
    /// Encoded manifest bytes required in addition to the prior store.
    pub new_manifest_bytes: u128,
    /// Segment index entries written with the new chunks.
    pub segment_index_bytes: u128,
}

impl StoreCapacity {
    /// Maximum additional logical payload while staging the new version.
    /// Includes the new current pointer while the previous pointer exists.
    pub fn peak_extra_bytes(self) -> u128 {
        self.checked_peak_extra_bytes().unwrap_or(u128::MAX)
    }

    pub(crate) fn checked_peak_extra_bytes(self) -> Result<u128> {
        add(
            add(
                add(self.new_chunk_bytes, self.new_manifest_bytes)?,
                self.segment_index_bytes,
            )?,
            RELEASE_BYTES as u128,
        )
    }

    pub fn check_free_bytes(self, available: u128) -> Result<()> {
        check_free_bytes(self.checked_peak_extra_bytes()?, available)
    }
}

/// Canonical distinct raw field bytes, excluding synthesized +0 fields.
pub fn distinct_chunk_bytes(manifest: &Manifest) -> Result<u128> {
    let mut total = 0;
    for (&digest, &length) in manifest.fields() {
        if digest != zero_hash(length)? {
            total = add(total, mul(length as u128, 4)?)?;
        }
    }
    Ok(total)
}

pub fn check_free_bytes(required: u128, available: u128) -> Result<()> {
    if required > available {
        return Err(Error::Capacity {
            required,
            available,
        });
    }
    Ok(())
}

/// Measure the available bytes before a write on Unix.
#[cfg(unix)]
pub fn disk_preflight(path: &Path) -> Result<u128> {
    #[cfg(test)]
    if let Some(sample) = tests::DISK_SAMPLE.get() {
        return sample(path);
    }
    Ok(platform::by_path(path)?.available_bytes)
}

/// Available bytes for an unprivileged user on the filesystem containing an
/// existing path. On Unix this follows symlinks and preserves native errors
/// from the filesystem query. Windows measures the volume of a verified
/// directory handle. Unsupported hosts return no measurement.
pub fn available_disk_bytes(path: &Path) -> Result<Option<u128>> {
    // Read-only mounts have no headroom. Quotas the process cannot measure
    // and unresolved storage pools leave the measurement unresolved.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok(filesystem_capacity(path)?.and_then(|capacity| capacity.effective_headroom().bytes))
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        Ok(Some(platform::by_path(path)?.available_bytes))
    }
    #[cfg(windows)]
    {
        Ok(Some(windows::measure_path(path)?))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(None)
    }
}

/// A capacity constraint can be finite, unlimited, or unresolved. `None`
/// means the measurement is unresolved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Headroom {
    pub bytes: Option<u128>,
    pub files: Option<u128>,
}

impl Headroom {
    pub const UNLIMITED: Self = Self {
        bytes: Some(u128::MAX),
        files: Some(u128::MAX),
    };
    pub const UNKNOWN: Self = Self {
        bytes: None,
        files: None,
    };

    pub fn intersect(self, other: Self) -> Self {
        Self {
            bytes: self.bytes.zip(other.bytes).map(|(a, b)| a.min(b)),
            files: self.files.zip(other.files).map(|(a, b)| a.min(b)),
        }
    }
}

/// All destinations with the same constraint ID consume the same headroom.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedCapacity {
    pub id: String,
    pub available: Headroom,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilesystemCapacity {
    /// Identifies the volume without using a user-supplied path.
    pub volume: String,
    /// Two mounts of one device may still forbid renames between them.
    pub mount: String,
    pub allocation_unit: Option<std::num::NonZeroU64>,
    pub available: Headroom,
    pub quota: Option<SharedCapacity>,
    pub pool: Option<SharedCapacity>,
}

impl FilesystemCapacity {
    pub fn effective_headroom(&self) -> Headroom {
        [&self.quota, &self.pool]
            .into_iter()
            .flatten()
            .fold(self.available, |available, limit| {
                available.intersect(limit.available)
            })
    }

    pub fn rename_compatible(&self, other: &Self) -> bool {
        self.volume == other.volume && self.mount == other.mount
    }
}

pub fn volume_id(metadata: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!("dev-{:x}", metadata.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        "unknown-volume".into()
    }
}

/// Descriptors `filesystem_capacity` holds open at once. Linux opens the path
/// to identify its mount and reads the mount table while it is closed; a
/// kernel without statx mount ids reads `/proc/self/fdinfo` for one more.
/// macOS measures by path without opening descriptors.
pub const DISK_SAMPLE_DESCRIPTORS: usize = if cfg!(target_os = "linux") { 1 } else { 0 };

/// Measure an existing path with its mount, file-slot, quota and pool
/// headroom. Byte, block and inode counts come from statfs. Unsupported
/// platforms return no measurement, which admission callers treat as
/// unknown. Filesystem errors keep their native code.
pub fn filesystem_capacity(path: &Path) -> Result<Option<FilesystemCapacity>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        Ok(Some(host::capacity(path)?))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        Ok(None)
    }
}

/// Filesystem headroom sampled at one path or open handle.
#[cfg(unix)]
#[derive(Debug)]
pub struct FilesystemSpace {
    pub available_bytes: u128,
    pub allocation_block: u128,
    /// A filesystem reporting zero total inodes does not supply an inode count.
    pub free_inodes: Option<u64>,
}

/// Measure the filesystem of an already opened file or directory.
#[cfg(unix)]
pub fn filesystem_space(fd: impl AsFd) -> io::Result<FilesystemSpace> {
    platform::by_handle(fd)
}

#[cfg(unix)]
fn available_bytes(blocks: i128, unit: u128) -> io::Result<u128> {
    (blocks.max(0) as u128)
        .checked_mul(unit)
        .ok_or_else(|| rustix::io::Errno::OVERFLOW.into())
}

#[cfg(all(
    unix,
    not(any(
        target_os = "espidf",
        target_os = "haiku",
        target_os = "horizon",
        target_os = "illumos",
        target_os = "netbsd",
        target_os = "nto",
        target_os = "redox",
        target_os = "solaris",
        target_os = "vita",
    ))
))]
mod platform {
    use super::*;
    use rustix::fs::{StatFs, fstatfs, statfs};

    pub(super) fn by_path(path: &Path) -> io::Result<FilesystemSpace> {
        convert(statfs(path)?)
    }

    pub(super) fn by_handle(fd: impl AsFd) -> io::Result<FilesystemSpace> {
        convert(fstatfs(fd)?)
    }

    #[allow(clippy::unnecessary_cast, reason = "statfs fields vary by target")]
    pub(super) fn convert(fs: StatFs) -> io::Result<FilesystemSpace> {
        let block = fs.f_bsize as u128;
        // Linux accounts these blocks in f_frsize units. Its kernel substitutes
        // f_bsize when the filesystem leaves f_frsize unset (fs/statfs.c).
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "emscripten",
            target_os = "hurd"
        ))]
        let unit = if fs.f_frsize == 0 {
            block
        } else {
            fs.f_frsize as u128
        };
        // Darwin uses the fundamental block size and a 64-bit available count.
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "emscripten",
            target_os = "hurd"
        )))]
        let unit = block;
        Ok(FilesystemSpace {
            // Some ABIs expose the signed available count as an unsigned field.
            available_bytes: available_bytes(i128::from(fs.f_bavail as i64), unit)?,
            allocation_block: block.max(unit),
            free_inodes: (fs.f_files != 0).then_some(fs.f_ffree as u64),
        })
    }
}

// rustix does not expose statfs on these targets.
#[cfg(all(
    unix,
    any(
        target_os = "espidf",
        target_os = "haiku",
        target_os = "horizon",
        target_os = "illumos",
        target_os = "netbsd",
        target_os = "nto",
        target_os = "redox",
        target_os = "solaris",
        target_os = "vita",
    )
))]
mod platform {
    use super::*;
    use rustix::fs::{StatVfs, fstatvfs, statvfs};

    pub(super) fn by_path(path: &Path) -> io::Result<FilesystemSpace> {
        convert(statvfs(path)?)
    }

    pub(super) fn by_handle(fd: impl AsFd) -> io::Result<FilesystemSpace> {
        convert(fstatvfs(fd)?)
    }

    fn convert(fs: StatVfs) -> io::Result<FilesystemSpace> {
        let block = u128::from(fs.f_bsize);
        let unit = if fs.f_frsize == 0 {
            block
        } else {
            u128::from(fs.f_frsize)
        };
        Ok(FilesystemSpace {
            available_bytes: available_bytes(i128::from(fs.f_bavail as i64), unit)?,
            allocation_block: block.max(unit),
            free_inodes: (fs.f_files != 0).then_some(fs.f_favail),
        })
    }
}

#[cfg(target_os = "macos")]
mod host {
    use super::*;
    use std::{ffi::c_char, num::NonZeroU64, process::Command};

    // <sys/mount.h>
    const MNT_RDONLY: u32 = 0x0000_0001;
    const MNT_QUOTA: u32 = 0x0000_2000;

    pub(super) fn capacity(path: &Path) -> Result<FilesystemCapacity> {
        let fs = rustix::fs::statfs(path).map_err(io::Error::from)?;
        let volume = volume_id(&std::fs::metadata(path)?);
        let text = |raw: &[c_char]| -> Result<String> {
            let bytes = raw
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8)
                .collect();
            String::from_utf8(bytes).map_err(|_| Error::CapacityUnknown)
        };
        let kind = text(&fs.f_fstypename)?;
        let device = text(&fs.f_mntfromname)?;
        let mount = text(&fs.f_mntonname)?;
        let read_only = fs.f_flags & MNT_RDONLY != 0;
        let quota = fs.f_flags & MNT_QUOTA != 0;
        let space = super::platform::convert(fs)?;
        let apfs = kind == "apfs";
        // On APFS the minimum hole size is its per-file allocation
        // granularity. POSIX_REC_* and st_blksize report I/O sizes. Never
        // go below the statfs block.
        let hole = apfs
            .then(|| {
                let output = Command::new("/usr/bin/getconf")
                    .arg("MIN_HOLE_SIZE")
                    .arg(path)
                    .env("LC_ALL", "C")
                    .output()
                    .ok()?;
                output.status.success().then_some(())?;
                std::str::from_utf8(output.stdout.trim_ascii())
                    .ok()?
                    .parse::<u128>()
                    .ok()
            })
            .flatten()
            .unwrap_or(0);
        let allocation_unit = u64::try_from(space.allocation_block.max(hole))
            .ok()
            .and_then(NonZeroU64::new);
        let bytes = space.available_bytes;
        let available = if read_only {
            Headroom {
                bytes: Some(0),
                files: Some(0),
            }
        } else {
            Headroom {
                bytes: Some(bytes),
                files: space.free_inodes.map(u128::from),
            }
        };
        let container = apfs.then(|| apfs_container(&device)).flatten();
        Ok(FilesystemCapacity {
            mount,
            allocation_unit,
            available,
            quota: quota.then(|| SharedCapacity {
                id: volume.clone(),
                available: Headroom::UNKNOWN,
            }),
            volume,
            pool: apfs.then(|| SharedCapacity {
                id: container.unwrap_or("unresolved-apfs-container").into(),
                // Reported free blocks already reflect the effects of
                // quotas and reservations on each APFS volume. Use their
                // minimum as a conservative bound for a multivolume write.
                available: Headroom {
                    bytes: container.map(|_| bytes),
                    files: Headroom::UNLIMITED.files,
                },
            }),
        })
    }

    fn apfs_container(source: &str) -> Option<&str> {
        let (disk, slice) = source.strip_prefix("/dev/disk")?.split_once('s')?;
        (!disk.is_empty()
            && disk.bytes().all(|c| c.is_ascii_digit())
            && slice.as_bytes().first().is_some_and(u8::is_ascii_digit))
        .then_some(disk)
    }
}

#[cfg(any(all(test, unix), target_os = "linux"))]
mod linux {
    use super::*;
    use std::num::NonZeroU64;

    #[cfg(target_os = "linux")]
    pub(super) fn capacity(path: &Path) -> Result<FilesystemCapacity> {
        // One open handle identifies the mount, volume and space. The mount
        // table is read before it opens and after it closes, so the sample
        // needs one free descriptor (DISK_SAMPLE_DESCRIPTORS). An unchanged
        // table still holds the record of the mount the handle was on.
        let before = std::fs::read("/proc/self/mountinfo")?;
        let (mount, volume, space) = {
            let file = std::fs::File::open(path)?;
            let volume = volume_id(&file.metadata()?);
            (mount_id(&file)?, volume, super::platform::by_handle(&file)?)
        };
        let mounts = std::fs::read("/proc/self/mountinfo")?;
        if mounts != before {
            return Err(Error::CapacityUnknown);
        }
        let mounts = String::from_utf8_lossy(&mounts);
        parse(&mounts, &mount.to_string(), volume, &space).ok_or(Error::CapacityUnknown)
    }

    #[cfg(target_os = "linux")]
    fn mount_id(file: &std::fs::File) -> Result<u64> {
        use rustix::fs::{AtFlags, StatxFlags, statx};
        use std::os::fd::AsRawFd;

        if let Ok(stat) = statx(file, "", AtFlags::EMPTY_PATH, StatxFlags::MNT_ID)
            && stat.stx_mask & StatxFlags::MNT_ID.bits() != 0
        {
            return Ok(stat.stx_mnt_id);
        }
        // Before Linux 5.8 only the descriptor's fdinfo reports its mount.
        let fd = file.as_raw_fd();
        std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?
            .lines()
            .find_map(|line| line.strip_prefix("mnt_id:\t"))
            .and_then(|id| id.parse().ok())
            .ok_or(Error::CapacityUnknown)
    }

    pub(super) fn parse(
        mounts: &str,
        mount: &str,
        volume: String,
        space: &FilesystemSpace,
    ) -> Option<FilesystemCapacity> {
        let allocation_unit = NonZeroU64::new(u64::try_from(space.allocation_block).ok()?)?;
        let record = mounts
            .lines()
            .find(|line| line.split_whitespace().next() == Some(mount))?;
        let (mount_fields, filesystem) = record.split_once(" - ")?;
        let mount_options = mount_fields.split_whitespace().nth(5)?;
        let mut filesystem = filesystem.split_whitespace();
        let kind = filesystem.next()?;
        let device = filesystem.next()?;
        let options = filesystem.next()?;
        let mut mount_options = mount_options.split(',').chain(options.split(','));
        let available = if mount_options.clone().any(|option| option == "ro") {
            Headroom {
                bytes: Some(0),
                files: Some(0),
            }
        } else {
            Headroom {
                bytes: Some(space.available_bytes),
                files: match space.free_inodes {
                    Some(free) => Some(u128::from(free)),
                    // Btrfs uses dynamic inodes subject to metadata space.
                    None if kind == "btrfs" => Headroom::UNLIMITED.files,
                    None => None,
                },
            }
        };
        // statfs already applies filesystem-wide limits. A quota requiring
        // a principal or project lookup is unknown until it can be measured.
        let quota = mount_options.any(|option| {
            matches!(
                option.split('=').next(),
                Some(
                    "quota"
                        | "usrquota"
                        | "grpquota"
                        | "prjquota"
                        | "pquota"
                        | "uquota"
                        | "gquota"
                        | "usrjquota"
                        | "grpjquota"
                )
            )
        });
        let pool = match kind {
            "btrfs" => Some(format!("btrfs-{device}")),
            "zfs" => Some(format!("zfs-{}", device.split('/').next()?)),
            _ => None,
        }
        .map(|id| SharedCapacity { id, available });
        Some(FilesystemCapacity {
            mount: mount.to_owned(),
            allocation_unit: Some(allocation_unit),
            available,
            quota: quota.then(|| SharedCapacity {
                id: volume.clone(),
                available: Headroom::UNKNOWN,
            }),
            volume,
            pool,
        })
    }

    #[cfg(test)]
    #[test]
    fn linux_mount_capacity_uses_fundamental_blocks_and_inode_headroom() {
        let mounts = concat!(
            "21 1 8:1 / /store rw - ext4 /dev/example rw\n",
            "34 21 8:1 /nested /store/sub rw - ext4 /dev/example rw,prjquota\n",
            "35 21 8:2 / /outside ro - ext4 /dev/other rw\n",
            "36 21 0:27 /a /first rw - btrfs /dev/pool rw\n",
            "37 21 0:29 /b /second rw - btrfs /dev/pool rw\n",
        );
        let space = |allocation_block, available_bytes, free_inodes| FilesystemSpace {
            available_bytes,
            allocation_block,
            free_inodes,
        };
        let parse =
            |mount, volume: &str, space| parse(mounts, mount, volume.into(), &space).unwrap();
        let base = parse("21", "dev-1", space(1024, 8192, Some(17)));
        assert_eq!(base.allocation_unit.unwrap().get(), 1024);
        assert_eq!(
            base.available,
            Headroom {
                bytes: Some(8192),
                files: Some(17)
            }
        );
        let nested = parse("34", "dev-1", space(1024, 8192, Some(17)));
        assert!(!base.rename_compatible(&nested));
        assert_eq!(nested.effective_headroom(), Headroom::UNKNOWN);
        let outside = parse("35", "dev-2", space(1024, 8192, Some(17)));
        assert_eq!(
            outside.available,
            Headroom {
                bytes: Some(0),
                files: Some(0)
            }
        );
        let first = parse("36", "dev-3", space(4096, 61440, None));
        let second = parse("37", "dev-4", space(4096, 49152, None));
        assert_eq!(first.available.files, Headroom::UNLIMITED.files);
        assert_eq!(first.pool.unwrap().id, second.pool.unwrap().id);
        // A filesystem without an inode count leaves file slots unresolved.
        let unknown = super::linux::parse(
            "21 1 8:1 / /store rw - vfat /dev/example rw\n",
            "21",
            "dev-5".into(),
            &space(512, 512, None),
        )
        .unwrap();
        assert_eq!(unknown.available.files, None);
        assert!(
            super::linux::parse(mounts, "42", "dev-1".into(), &space(1024, 8192, Some(17)))
                .is_none()
        );
        assert!(
            super::linux::parse(mounts, "21", "dev-1".into(), &space(0, 8192, Some(17))).is_none()
        );
    }
}

#[cfg(target_os = "linux")]
use linux as host;

#[cfg(windows)]
pub(crate) mod windows {
    use std::{
        io,
        path::{Component, PathBuf},
    };

    use nacre_host::windows::{
        capacity::{DiskBudget, DiskCapacity, DiskGrowth, DiskReservation},
        files::{Directory, Name},
    };

    use super::*;

    pub(crate) fn absolute_path(path: &Path) -> io::Result<PathBuf> {
        if path.is_absolute() {
            return Ok(path.to_owned());
        }
        if path.has_root() || matches!(path.components().next(), None | Some(Component::Prefix(_)))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(std::env::current_dir()?.join(path))
    }

    pub(super) fn measure_path(path: &Path) -> Result<u128> {
        let path = absolute_path(path)?;
        let (directory, leaf) = match Directory::open(&path) {
            Ok(directory) => (directory, None),
            Err(e) if e.kind() == io::ErrorKind::NotADirectory => {
                let directory =
                    Directory::open(path.parent().ok_or(Error::Invalid("store path"))?)?;
                let name = Name::native(path.file_name().ok_or(Error::Invalid("store path"))?)?;
                let stamp = directory
                    .probe(&name)?
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                (directory, Some((name, stamp.identity)))
            }
            Err(e) => return Err(e.into()),
        };
        let measured = DiskBudget::new(directory.handle().try_clone_to_owned()?)?.measure()?;
        if let Some((name, identity)) = leaf {
            directory.verify_name(&name, identity)?;
        }
        directory.revalidate()?;
        Ok(u128::from(measured.available_bytes))
    }

    pub(crate) fn reserve(disk: &DiskBudget, files: &[u64]) -> Result<DiskReservation> {
        let capacity = disk.measure()?;
        let required = capacity.allocation_bytes(files.iter().copied())?;
        let stream = files
            .iter()
            .map(|&size| u128::from(size))
            .try_fold(0, add)?;
        check_free_bytes(u128::from(required), u128::from(capacity.volume_free_bytes))?;
        check_free_bytes(stream, u128::from(capacity.available_bytes))?;
        disk.try_reserve(files)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::StorageFull).into())
    }

    // Header, checksum and completion, plus the UTF-16 name and, for
    // repair, the exact predecessor length.
    fn redo_bytes(bytes: u64, name_units: u64, repair: bool) -> Result<u64> {
        name_units
            .checked_mul(2)
            .and_then(|name| name.checked_add(95 + if repair { 8 } else { 0 }))
            .and_then(|overhead| bytes.checked_add(overhead))
            .ok_or(Error::Limit("redo size"))
    }

    fn install_peak(
        disk: DiskCapacity,
        segment: Option<u64>,
        manifest: Option<(u64, bool)>,
        pointer_redo: u64,
    ) -> Result<DiskGrowth> {
        let unit = disk.allocation_unit.get();
        let mut retained = 0_u64;
        let mut retained_stream = 0_u64;
        let mut physical_bytes = 0;
        let mut stream_bytes = 0;
        let artifacts = segment
            .map(|length| (length, 81, false))
            .into_iter()
            .chain(manifest.map(|(length, repair)| (length, 64, repair)))
            .map(|(length, units, repair)| {
                redo_bytes(length, units, repair).map(|log| (length, log))
            })
            .chain([Ok((RELEASE_BYTES as u64, pointer_redo))]);
        for artifact in artifacts {
            let (length, log) = artifact?;
            let growth = disk.allocation_bytes([length, log, unit])?;
            let stream = length
                .checked_add(log)
                .ok_or(Error::Limit("install stream growth"))?;
            retained = retained
                .checked_add(growth)
                .ok_or(Error::Limit("install allocation"))?;
            retained_stream = retained_stream
                .checked_add(stream)
                .ok_or(Error::Limit("install stream growth"))?;
            // The stage becomes the destination. The input scratch is
            // released before the next artifact starts.
            physical_bytes = physical_bytes.max(
                retained
                    .checked_add(disk.allocation_bytes([length])?)
                    .ok_or(Error::Limit("install allocation"))?,
            );
            stream_bytes = stream_bytes.max(
                retained_stream
                    .checked_add(length)
                    .ok_or(Error::Limit("install stream growth"))?,
            );
        }
        Ok(DiskGrowth {
            physical_bytes,
            stream_bytes,
        })
    }

    pub(crate) fn check_install(
        disk: &DiskBudget,
        segment: Option<u64>,
        manifest: Option<(u64, bool)>,
        pointer_redo: u64,
    ) -> Result<()> {
        let measured = disk.measure()?;
        let peak = install_peak(measured, segment, manifest, pointer_redo)?;
        check_supply(measured, peak)?;
        let reservation = disk
            .try_reserve_growth(&[peak])?
            .ok_or_else(|| io::Error::from(io::ErrorKind::StorageFull))?;
        drop(reservation);
        Ok(())
    }

    fn check_supply(disk: DiskCapacity, peak: DiskGrowth) -> Result<()> {
        check_free_bytes(
            u128::from(peak.physical_bytes),
            u128::from(disk.volume_free_bytes),
        )?;
        check_free_bytes(
            u128::from(peak.stream_bytes),
            u128::from(disk.available_bytes),
        )
    }

    #[cfg(test)]
    mod tests {
        use std::num::NonZeroU64;

        use super::*;

        #[test]
        fn win_install_capacity_includes_stage_and_redo() {
            let disk = DiskCapacity {
                allocation_unit: NonZeroU64::new(4096).unwrap(),
                volume_free_bytes: u64::MAX,
                available_bytes: u64::MAX,
            };
            // First phase, 8 KiB scratch + 8 KiB stage + 12 KiB redo
            // + 4 KiB namespace. Later phases add their retained bytes.
            let pointer = install_peak(disk, None, None, 191).unwrap();
            let adopted = install_peak(disk, None, None, 199).unwrap();
            let fresh = install_peak(disk, Some(8192), Some((4096, false)), 191).unwrap();
            let repair = install_peak(disk, Some(8192), Some((4096, true)), 191).unwrap();
            for (peak, physical_bytes, stream_bytes) in [
                (pointer, 16_384, 355),
                (adopted, 16_384, 363),
                (fresh, 57_344, 29_152),
                (repair, 57_344, 29_160),
            ] {
                assert_eq!(peak.physical_bytes, physical_bytes);
                assert_eq!(peak.stream_bytes, stream_bytes);
                for (physical, demand) in [(true, physical_bytes), (false, stream_bytes)] {
                    for (supply, expected) in
                        [(demand - 1, false), (demand, true), (demand + 1, true)]
                    {
                        let mut sample = disk;
                        if physical {
                            sample.volume_free_bytes = supply;
                        } else {
                            sample.available_bytes = supply;
                        }
                        let observed = check_supply(sample, peak).is_ok();
                        println!(
                            "physical={physical} demand={demand} supply={supply} bytes expected={expected} observed={observed}"
                        );
                        assert_eq!(observed, expected);
                    }
                }
            }
            assert!(install_peak(disk, Some(u64::MAX), None, 191).is_err());
            for (length, allocation) in [(3864, 4096), (3865, 4096), (3866, 8192)] {
                let redo = redo_bytes(length, 64, true).unwrap();
                let observed = disk.allocation_bytes([redo]).unwrap();
                println!("repair payload={length} redo={redo} allocated={observed} bytes");
                assert_eq!(observed, allocation);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn logical_peak_space_boundaries() {
    let capacity = StoreCapacity {
        new_chunk_bytes: 4096,
        new_manifest_bytes: 512,
        ..StoreCapacity::default()
    };
    let required = 4096 + 512 + RELEASE_BYTES as u128;
    assert_eq!(capacity.peak_extra_bytes(), required);
    for (available, expected) in [
        (required - 1, false),
        (required, true),
        (required + 1, true),
    ] {
        let observed = capacity.check_free_bytes(available).is_ok();
        println!(
            "required={required} available={available} bytes expected={expected} observed={observed}"
        );
        assert_eq!(observed, expected);
    }
    let mut enormous = StoreCapacity {
        new_chunk_bytes: u128::MAX - RELEASE_BYTES as u128,
        ..StoreCapacity::default()
    };
    for (extra, expected) in [(0, true), (1, false)] {
        enormous.new_manifest_bytes = extra;
        let observed = enormous.check_free_bytes(u128::MAX).is_ok();
        println!(
            "extra manifest bytes={extra} at u128 peak expected={expected} observed={observed}"
        );
        assert_eq!(observed, expected);
    }
}

#[cfg(all(test, unix))]
pub(crate) use tests::with_disk_sample;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{cell::Cell, fs, os::unix::fs::PermissionsExt, process::Command};

    type Sampler = fn(&Path) -> Result<u128>;

    thread_local! {
        pub(super) static DISK_SAMPLE: Cell<Option<Sampler>> = const { Cell::new(None) };
    }

    pub(crate) fn with_disk_sample<T>(sample: Sampler, test: impl FnOnce() -> T) -> T {
        struct Reset(Option<Sampler>);
        impl Drop for Reset {
            fn drop(&mut self) {
                DISK_SAMPLE.set(self.0);
            }
        }
        let _reset = Reset(DISK_SAMPLE.replace(Some(sample)));
        test()
    }

    #[test]
    fn converts_available_blocks_with_checked_arithmetic() {
        assert_eq!(available_bytes(0, 4096).unwrap(), 0);
        assert_eq!(available_bytes(-1, 4096).unwrap(), 0);
        for blocks in [1, 2, 3, (1 << 32) + 1] {
            assert_eq!(
                available_bytes(blocks, 4096).unwrap(),
                blocks as u128 * 4096
            );
        }
        assert_eq!(available_bytes(i128::MAX, 2).unwrap(), u128::MAX - 1);
        assert!(available_bytes(i128::MAX, 3).is_err());
    }

    #[test]
    fn store_capacity_accepts_exact_headroom() {
        let capacity = StoreCapacity {
            new_chunk_bytes: 262_144,
            new_manifest_bytes: 24_000,
            ..StoreCapacity::default()
        };
        let required = capacity.peak_extra_bytes();
        assert!(capacity.check_free_bytes(required).is_ok());
        assert!(matches!(
            capacity.check_free_bytes(required - 1),
            Err(Error::Capacity { .. })
        ));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn statfs_measures_the_volume_and_preserves_path_errors_with_empty_path() {
        const CHILD: &str = "NACRE_STORE_TEST_STATFS_PATHS";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "capacity::tests::statfs_measures_the_volume_and_preserves_path_errors_with_empty_path"])
                .env(CHILD, "1")
                .env("PATH", "")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let dir = std::env::temp_dir().join(format!("nacre-statfs-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        let sample = || {
            let fs = rustix::fs::statfs(&dir).unwrap();
            #[cfg(target_os = "linux")]
            let unit = if fs.f_frsize == 0 {
                fs.f_bsize
            } else {
                fs.f_frsize
            };
            #[cfg(target_os = "macos")]
            let unit = fs.f_bsize;
            (fs.f_bavail as i64).max(0) as u128 * unit as u128
        };
        let before = sample();
        let measured = available_disk_bytes(&link).unwrap().unwrap();
        let opened = fs::File::open(&dir).unwrap();
        let handle = filesystem_space(&opened).unwrap();
        let after = sample();
        assert!(
            (before.min(after)..=before.max(after)).contains(&measured),
            "statfs samples: {before}, {measured}, {after}"
        );
        assert!(
            (before.min(after)..=before.max(after)).contains(&handle.available_bytes),
            "fstatfs sample: {before}, {handle:?}, {after}"
        );
        assert_ne!(handle.allocation_block, 0);
        fs::create_dir(dir.join("private")).unwrap();
        fs::write(dir.join("private/file"), []).unwrap();
        let err = |path| match available_disk_bytes(path) {
            Err(Error::Io(error)) => error.raw_os_error(),
            result => panic!("expected filesystem error: {result:?}"),
        };
        assert_eq!(err(&dir.join("absent")), Some(2));
        let private = dir.join("private");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
        let inaccessible = private.join("file");
        let denied = available_disk_bytes(&inaccessible);
        let reference = fs::metadata(inaccessible);
        fs::set_permissions(private, fs::Permissions::from_mode(0o700)).unwrap();
        match (reference, denied) {
            (Err(reference), Err(Error::Io(error))) => {
                assert_eq!(reference.raw_os_error(), Some(13));
                assert_eq!(error.raw_os_error(), Some(13));
            }
            // A privileged test process can still traverse mode 000.
            (Ok(_), Ok(Some(_))) => {}
            result => panic!("unexpected denied path result: {result:?}"),
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
