//! Page-locked host staging owned by the worker's transfer guard.
use std::{ffi::c_void, ptr::NonNull};

use super::*;

struct Allocation {
    ptr: NonNull<c_void>,
    bytes: usize,
    context: Arc<CudaContext>,
}

// SAFETY: Only the submitting worker accesses the allocation. Moving its
// owner between CPU threads does not move the page-locked memory.
unsafe impl Send for Allocation {}

impl Drop for Allocation {
    fn drop(&mut self) {
        let _ = self.context.bind_to_thread();
        // SAFETY: A completed or quarantined submission owns the allocation.
        let _ = unsafe { cudarc::driver::result::free_host(self.ptr.as_ptr()) };
    }
}

#[derive(Default)]
pub(super) struct Copies {
    allocated: Option<Allocation>,
    used: usize,
}

pub(super) struct Readback {
    offset: usize,
    words: usize,
}

fn extent(used: usize, align: usize, bytes: usize, capacity: usize) -> Result<(usize, usize)> {
    let error = || Error::Allocation("CUDA pinned staging extent");
    let offset = used.checked_next_multiple_of(align).ok_or_else(error)?;
    let end = offset
        .checked_add(bytes)
        .filter(|&end| end <= capacity)
        .ok_or_else(error)?;
    Ok((offset, end))
}

impl Copies {
    pub(super) fn allocate(stream: &CudaStream, bytes: usize) -> Result<Self> {
        let context = stream.context();
        driver("CUDA pinned copy context", context.bind_to_thread())?;
        // SAFETY: The guard holds the allocation until this stream has
        // completed. Each use initializes the active extent.
        let ptr = driver("CUDA pinned host allocation", unsafe {
            cudarc::driver::result::malloc_host(bytes, 0)
        })?;
        Ok(Self {
            allocated: Some(Allocation {
                ptr: NonNull::new(ptr).ok_or(Error::Allocation("CUDA pinned host allocation"))?,
                bytes,
                context: context.clone(),
            }),
            used: 0,
        })
    }

    pub(super) fn is_allocated(&self) -> bool {
        self.allocated.is_some()
    }

    #[cfg(test)]
    pub(super) fn capacity(&self) -> usize {
        self.allocated
            .as_ref()
            .map_or(0, |allocation| allocation.bytes)
    }

    pub(super) fn admit_head(
        &self,
        rows: usize,
        resident: bool,
        summary_words: usize,
    ) -> Result<()> {
        let capacity = self
            .allocated
            .as_ref()
            .ok_or(Error::Projection("missing CUDA pinned staging"))?
            .bytes;
        head_extent(rows, resident, summary_words, capacity).map(|_| ())
    }

    fn reserve<T>(&mut self, bytes: usize) -> Result<(usize, *mut T)> {
        let allocated = self
            .allocated
            .as_ref()
            .ok_or(Error::Projection("missing CUDA pinned staging"))?;
        let (offset, end) = extent(self.used, align_of::<T>(), bytes, allocated.bytes)?;
        self.used = end;
        // SAFETY: This aligned range belongs to the allocation and is
        // disjoint from all earlier copies in the guarded submission.
        let ptr = unsafe { allocated.ptr.cast::<u8>().as_ptr().add(offset) };
        Ok((offset, ptr.cast()))
    }

    pub(super) fn upload<T: DeviceRepr + Copy>(
        &mut self,
        counts: &mut TransferCounts,
        stream: &Arc<CudaStream>,
        src: &[T],
        dst: &mut impl DevicePtrMut<T>,
    ) -> Result<()> {
        let bytes = size_of_val(src);
        if src.len() > dst.len() {
            return Err(Error::Shape("CUDA pinned upload extent").into());
        }
        driver(
            "CUDA pinned upload context",
            stream.context().bind_to_thread(),
        )?;
        let (_, ptr) = self.reserve::<T>(bytes)?;
        let (dst, _record) = dst.device_ptr_mut(stream);
        // SAFETY: The source is copied into its own pinned range,
        // retained by the guard and untouched until completion.
        budget::call(DeviceCall::Upload(bytes as u128), || {
            driver("CUDA pinned upload", unsafe {
                ptr.copy_from_nonoverlapping(src.as_ptr(), src.len());
                cudarc::driver::result::memcpy_htod_async(
                    dst,
                    std::slice::from_raw_parts(ptr, src.len()),
                    stream.cu_stream(),
                )
            })
        })?;
        counts.uploads += 1;
        counts.upload_bytes += bytes;
        Ok(())
    }

    pub(super) fn download(
        &mut self,
        counts: &mut TransferCounts,
        stream: &Arc<CudaStream>,
        src: &impl DevicePtr<u64>,
    ) -> Result<Readback> {
        driver(
            "CUDA pinned download context",
            stream.context().bind_to_thread(),
        )?;
        let (offset, ptr) = self.reserve::<u64>(src.num_bytes())?;
        let (address, _record) = src.device_ptr(stream);
        // SAFETY: The guard retains this allocation and the CPU only reads
        // it after completion. Initialize the active extent before borrowing.
        budget::call(DeviceCall::Download(src.num_bytes() as u128), || {
            driver("CUDA pinned download", unsafe {
                ptr.write_bytes(0xff, src.len());
                cudarc::driver::result::memcpy_dtoh_async(
                    std::slice::from_raw_parts_mut(ptr, src.len()),
                    address,
                    stream.cu_stream(),
                )
            })
        })?;
        counts.downloads += 1;
        counts.download_bytes += src.num_bytes();
        Ok(Readback {
            offset,
            words: src.len(),
        })
    }

    pub(super) fn read(&self, copy: Readback) -> &[u64] {
        let allocated = self.allocated.as_ref().unwrap();
        // SAFETY: Only called after a successful transfer guard wait. The
        // active extent was reserved and initialized by download.
        unsafe {
            let ptr = allocated
                .ptr
                .cast::<u8>()
                .as_ptr()
                .add(copy.offset)
                .cast::<u64>();
            std::slice::from_raw_parts(ptr, copy.words)
        }
    }

    pub(super) fn recycle(mut self) -> Self {
        self.used = 0;
        self
    }
}

fn head_extent(rows: usize, resident: bool, words: usize, capacity: usize) -> Result<usize> {
    let bytes = |count: usize, size| {
        count
            .checked_mul(size)
            .ok_or(Error::Allocation("CUDA pinned staging extent"))
    };
    let ids = bytes(rows, size_of::<u32>())?;
    let (_, indices) = extent(
        0,
        align_of::<u32>(),
        if resident { ids } else { 0 },
        capacity,
    )?;
    let (_, inputs) = extent(indices, align_of::<u32>(), ids, capacity)?;
    let (_, end) = extent(
        inputs,
        align_of::<u64>(),
        bytes(words, size_of::<u64>())?,
        capacity,
    )?;
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_extent_checks_alignment_capacity_and_overflow() {
        let extent_error = Error::Allocation("CUDA pinned staging extent");
        let measure = |capacity, rows| head_extent(rows, true, rows * 3, capacity);
        assert_eq!(measure(0, 0).unwrap(), 0);
        for rows in [1, 2, 63, 64, 65, 255, 256, 257] {
            let demand = rows * (2 * size_of::<u32>() + 3 * size_of::<u64>());
            assert_eq!(measure(demand - 1, rows).unwrap_err().error, extent_error);
            assert_eq!(
                measure(demand, rows).unwrap(),
                measure(demand + 1, rows).unwrap()
            );
        }
        assert_eq!(extent(5, 8, 8, 16).unwrap(), (8, 16));
        assert_eq!(
            extent(usize::MAX, 8, 0, usize::MAX).unwrap_err().error,
            extent_error
        );
        assert_eq!(
            extent(8, 8, usize::MAX, usize::MAX).unwrap_err().error,
            extent_error
        );
    }
}
