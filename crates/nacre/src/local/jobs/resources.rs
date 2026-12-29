use super::*;

#[derive(Clone, Copy)]
pub(in crate::local) struct Allowance {
    pub(super) work: u64,
    pub(in crate::local) memory: u64,
}

impl Allowance {
    pub(in crate::local) fn measure() -> Result<Self> {
        Self::measure_checked().map_err(Failure::request_code)
    }

    pub(in crate::local) fn measure_checked() -> std::result::Result<Self, Failure> {
        let available = nacre_host::available_memory().map_err(measurement_failure)?;
        // Use the same share of measured headroom as local policy loading.
        // Work counts bytes processed, including repeated passes for a request.
        Ok(Self::from_available(available))
    }

    fn from_available(available: u64) -> Self {
        Self {
            work: available,
            memory: available / 8,
        }
    }

    pub(super) fn check(self, work: u64, memory: u64) -> Result<()> {
        if work > self.work || memory > self.memory {
            return Err(Code::LimitExceeded);
        }
        Ok(())
    }

    pub(in crate::local) fn charge(&mut self, work: u64, memory: u64) -> Result<()> {
        self.check(work, memory)?;
        self.work -= work;
        Ok(())
    }
}

pub(super) fn buffer(len: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| Code::LimitExceeded)?;
    bytes.resize(len, 0);
    Ok(bytes)
}

pub(super) fn reserve_disk(dir: &Directory, lengths: &[u64]) -> Result<()> {
    reserve_disk_checked(dir, lengths).map_err(Failure::request_code)
}

pub(super) fn reserve_disk_checked(
    dir: &Directory,
    lengths: &[u64],
) -> std::result::Result<(), Failure> {
    #[cfg(test)]
    if let Some((blocks, inodes)) = TEST_DISK.get() {
        return check_disk(lengths, 4096, u128::from(blocks) * 4096, Some(inodes));
    }
    let disk = super::super::journal::storage::disk_space(dir).map_err(measurement_failure)?;
    check_disk(
        lengths,
        disk.allocation_block,
        disk.available_bytes,
        disk.free_inodes,
    )
}

fn measurement_failure(error: io::Error) -> Failure {
    Failure::startup_io(
        error,
        Failure::Refused(RefusalReason::MeasurementUnavailable),
    )
}

fn check_disk(
    lengths: &[u64],
    block: u128,
    available_bytes: u128,
    free_inodes: Option<u64>,
) -> std::result::Result<(), Failure> {
    if block == 0 {
        return Err(Failure::Refused(RefusalReason::MeasurementUnavailable));
    }
    // Reserve rounded data and one block of filesystem metadata per file.
    // The writer lock holds through the last publication. Existing files are
    // already included in the filesystem's used space.
    let files = lengths.iter().copied().filter(|len| *len != 0);
    let blocks = files.clone().try_fold(0u128, |total, len| {
        total.checked_add(u128::from(len).div_ceil(block) + 1)
    });
    if blocks.is_none_or(|blocks| blocks > available_bytes / block)
        || free_inodes.is_some_and(|free| files.count() as u64 > free)
    {
        return Err(Failure::StorageShort);
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static TEST_DISK: Cell<Option<(u64, u64)>> = const { Cell::new(None) };
}

#[cfg(test)]
#[test]
fn measured_work_memory_and_disk_check_both_neighbors() {
    let required = 4096_u64;
    for available in [8 * required - 1, 8 * required, 8 * required + 1] {
        let mut allowance = Allowance::from_available(available);
        assert_eq!(
            allowance.check(0, required),
            if available / 8 >= required {
                Ok(())
            } else {
                Err(Code::LimitExceeded)
            }
        );
        assert_eq!(allowance.charge(available + 1, 0), Err(Code::LimitExceeded));
        assert_eq!(allowance.charge(available, 0), Ok(()));
        assert_eq!(allowance.charge(1, 0), Err(Code::LimitExceeded));
    }
    for available in [3 * required - 1, 3 * required, 3 * required + 1] {
        let result = check_disk(&[required + 1], required.into(), available.into(), Some(1));
        assert_eq!(
            result.map_err(Failure::request_code),
            if available < 3 * required {
                Err(Code::LimitExceeded)
            } else {
                Ok(())
            }
        );
    }
    assert!(matches!(
        check_disk(&[1], 0, u128::MAX, None),
        Err(Failure::Refused(RefusalReason::MeasurementUnavailable))
    ));
}
