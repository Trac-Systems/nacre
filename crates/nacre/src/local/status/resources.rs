//! Bounded snapshots of current process and data-volume usage.

use super::super::{codec::Value, daemon::object, roots::Root};

#[derive(Default)]
pub(super) struct Live {
    resident: Option<u64>,
    disk: Option<u64>,
    graphics: Option<u64>,
}

impl Live {
    pub(super) fn sample(data: &Root) -> Self {
        #[cfg(target_os = "macos")]
        let graphics = nacre_scorer_metal::allocated_bytes();
        #[cfg(not(target_os = "macos"))]
        let graphics = None;
        Self {
            resident: nacre_host::resident_bytes(),
            disk: disk_used(data),
            graphics,
        }
    }

    pub(super) fn value(&self) -> Value {
        let bytes = |sample: Option<u64>| sample.map_or(Value::Null, super::number);
        object([
            ("resident_bytes", bytes(self.resident)),
            ("disk_used_bytes", bytes(self.disk)),
            ("graphics_bytes", bytes(self.graphics)),
        ])
    }
}

#[cfg(unix)]
fn disk_used(data: &Root) -> Option<u64> {
    let stats = rustix::fs::fstatvfs(data.launcher_dir()).ok()?;
    let unit = if stats.f_frsize == 0 {
        stats.f_bsize
    } else {
        stats.f_frsize
    };
    stats.f_blocks.checked_sub(stats.f_bfree)?.checked_mul(unit)
}

#[cfg(windows)]
fn disk_used(data: &Root) -> Option<u64> {
    let directory = data.directory();
    directory.revalidate().ok()?;
    let used = nacre_host::windows::capacity::volume_used_bytes(directory.handle()).ok()?;
    directory.revalidate().ok()?;
    Some(used)
}
