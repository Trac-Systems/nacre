use std::{
    collections::VecDeque,
    ops::{Deref, DerefMut},
    sync::Mutex,
};

use super::*;

const MIB: usize = 1024 * 1024;
const MAX_IDLE_BUFFERS: usize = 128;

#[derive(Clone, Copy, Default)]
pub(super) struct Activity {
    pub(super) allocations: usize,
    pub(super) allocated_bytes: usize,
    pub(super) reuses: usize,
}

impl std::ops::AddAssign for Activity {
    fn add_assign(&mut self, other: Self) {
        self.allocations += other.allocations;
        self.allocated_bytes += other.allocated_bytes;
        self.reuses += other.reuses;
    }
}

pub(in crate::ffi) struct Scratch {
    pub(super) words: Pool<i32>,
    pub(super) codes: Pool<u32>,
    pub(super) wide: Pool<i64>,
    pub(super) flags: Pool<u8>,
    pub(super) counts: Pool<u64>,
}

impl Default for Scratch {
    fn default() -> Self {
        Self {
            words: Pool::new(32 * MIB),
            codes: Pool::new(16 * MIB),
            wide: Pool::new(16 * MIB),
            flags: Pool::new(8 * MIB),
            counts: Pool::new(MIB),
        }
    }
}

impl Scratch {
    pub(in crate::ffi) const IDLE_BYTE_LIMIT: usize = 73 * MIB;

    pub(in crate::ffi) fn bytes(&self) -> usize {
        self.words.bytes()
            + self.codes.bytes()
            + self.wide.bytes()
            + self.flags.bytes()
            + self.counts.bytes()
    }

    #[cfg(test)]
    pub(in crate::ffi) fn begin_peak_sample(&self) {
        self.words.begin_peak_sample();
        self.codes.begin_peak_sample();
        self.wide.begin_peak_sample();
        self.flags.begin_peak_sample();
        self.counts.begin_peak_sample();
    }

    #[cfg(test)]
    pub(in crate::ffi) fn peak_bytes(&self) -> usize {
        self.words.peak_bytes()
            + self.codes.peak_bytes()
            + self.wide.peak_bytes()
            + self.flags.peak_bytes()
            + self.counts.peak_bytes()
    }

    pub(super) fn take_activity(&self) -> Activity {
        let mut activity = self.words.take_activity();
        activity += self.codes.take_activity();
        activity += self.wide.take_activity();
        activity += self.flags.take_activity();
        activity += self.counts.take_activity();
        activity
    }
}

pub(super) struct Pool<T> {
    idle: Arc<Mutex<Idle<T>>>,
    limit: usize,
}

struct Idle<T> {
    entries: VecDeque<CudaSlice<T>>,
    bytes: usize,
    activity: Activity,
    #[cfg(test)]
    allocated_bytes: usize,
    #[cfg(test)]
    peak_bytes: usize,
}

impl<T: DeviceRepr> Pool<T> {
    fn new(limit: usize) -> Self {
        Self {
            idle: Arc::new(Mutex::new(Idle {
                entries: VecDeque::new(),
                bytes: 0,
                activity: Activity::default(),
                #[cfg(test)]
                allocated_bytes: 0,
                #[cfg(test)]
                peak_bytes: 0,
            })),
            limit,
        }
    }

    fn bytes(&self) -> usize {
        self.idle.lock().unwrap().bytes
    }

    #[cfg(test)]
    fn begin_peak_sample(&self) {
        let mut idle = self.idle.lock().unwrap();
        idle.peak_bytes = idle.allocated_bytes;
    }

    #[cfg(test)]
    fn peak_bytes(&self) -> usize {
        self.idle.lock().unwrap().peak_bytes
    }

    fn take_activity(&self) -> Activity {
        std::mem::take(&mut self.idle.lock().unwrap().activity)
    }

    pub(super) fn get(&self, stream: &Arc<CudaStream>, count: usize) -> Result<Buffer<T>> {
        let mut idle = self.idle.lock().unwrap();
        let buffer = if let Some(position) = idle.entries.iter().rposition(|buf| buf.len() == count)
        {
            let buffer = idle.entries.swap_remove_back(position).unwrap();
            idle.bytes -= buffer.num_bytes();
            idle.activity.reuses += 1;
            buffer
        } else {
            // Keep the mutex out of CUDA calls. Each pool belongs to one
            // worker and all of its allocations and users use that stream.
            drop(idle);
            let buffer = write_buffer(stream, count)?;
            let mut idle = self.idle.lock().unwrap();
            idle.activity.allocations += 1;
            idle.activity.allocated_bytes += buffer.num_bytes();
            #[cfg(test)]
            {
                idle.allocated_bytes += buffer.num_bytes();
                idle.peak_bytes = idle.peak_bytes.max(idle.allocated_bytes);
            }
            buffer
        };
        Ok(Buffer {
            slice: Some(buffer),
            idle: self.idle.clone(),
            limit: self.limit,
        })
    }

    pub(super) fn zeros(&self, stream: &Arc<CudaStream>, count: usize) -> Result<Buffer<T>>
    where
        T: ValidAsZeroBits,
    {
        let mut buffer = self.get(stream, count)?;
        stream.memset_zeros(&mut *buffer)?;
        Ok(buffer)
    }
}

pub(crate) struct Buffer<T> {
    slice: Option<CudaSlice<T>>,
    idle: Arc<Mutex<Idle<T>>>,
    limit: usize,
}

impl<T> Deref for Buffer<T> {
    type Target = CudaSlice<T>;

    fn deref(&self) -> &Self::Target {
        self.slice.as_ref().unwrap()
    }
}

impl<T> DerefMut for Buffer<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.slice.as_mut().unwrap()
    }
}

impl<T> Drop for Buffer<T> {
    fn drop(&mut self) {
        let buffer = self.slice.take().unwrap();
        let bytes = buffer.num_bytes();
        if bytes > self.limit {
            #[cfg(test)]
            if let Ok(mut idle) = self.idle.lock() {
                idle.allocated_bytes -= bytes;
            }
            return;
        }
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        // Same-stream enqueues are ordered even when this buffer returns to
        // the pool before completion. A failed wait quarantines the device.
        while idle.bytes + bytes > self.limit || idle.entries.len() >= MAX_IDLE_BUFFERS {
            let old = idle.entries.pop_front().unwrap();
            idle.bytes -= old.num_bytes();
            #[cfg(test)]
            {
                idle.allocated_bytes -= old.num_bytes();
            }
            drop(idle);
            drop(old);
            idle = self.idle.lock().unwrap();
        }
        idle.bytes += bytes;
        idle.entries.push_back(buffer);
    }
}

type LaunchArgs<'a> = cudarc::driver::LaunchArgs<'a>;

// SAFETY: The delegated argument borrows the same initialized allocation
// on the same stream and has exactly cudarc's device-pointer representation.
unsafe impl<'a, 'b: 'a, T> PushKernelArg<&'b Buffer<T>> for LaunchArgs<'a> {
    fn arg(&mut self, arg: &'b Buffer<T>) -> &mut Self {
        self.arg(&**arg)
    }
}

// SAFETY: This preserves the exclusive borrow and device-pointer argument.
unsafe impl<'a, 'b: 'a, T> PushKernelArg<&'b mut Buffer<T>> for LaunchArgs<'a> {
    fn arg(&mut self, arg: &'b mut Buffer<T>) -> &mut Self {
        self.arg(&mut **arg)
    }
}
