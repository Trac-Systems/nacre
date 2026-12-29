use std::{
    ops::{Deref, DerefMut},
    sync::{Condvar, Mutex},
};

use nacre_scorer::{Error, Result};

use crate::ffi::Device;

/// Own one stream's mutable state. A lease releases the mutex before
/// calls into CUDA, including completion and teardown.
pub(crate) struct WorkerDevice {
    slot: Mutex<Option<Box<Device>>>,
    ready: Condvar,
}

impl WorkerDevice {
    pub(crate) fn new(device: Device) -> Self {
        Self {
            slot: Mutex::new(Some(Box::new(device))),
            ready: Condvar::new(),
        }
    }

    pub(crate) fn lock(&self) -> Result<DeviceLease<'_>> {
        let lock_error = |_| Error::Projection("CUDA worker device lock");
        let slot = self.slot.lock().map_err(lock_error)?;
        let mut slot = self
            .ready
            .wait_while(slot, |slot| slot.is_none())
            .map_err(lock_error)?;
        Ok(DeviceLease {
            worker: self,
            device: slot.take(),
        })
    }
}

pub(crate) struct DeviceLease<'a> {
    worker: &'a WorkerDevice,
    device: Option<Box<Device>>,
}

impl Deref for DeviceLease<'_> {
    type Target = Device;

    fn deref(&self) -> &Device {
        self.device.as_deref().unwrap()
    }
}

impl DerefMut for DeviceLease<'_> {
    fn deref_mut(&mut self) -> &mut Device {
        self.device.as_deref_mut().unwrap()
    }
}

impl Drop for DeviceLease<'_> {
    fn drop(&mut self) {
        *self.worker.slot.lock().unwrap() = self.device.take();
        self.worker.ready.notify_all();
    }
}
