//! Admission for the strict CUDA projection worker.

use std::{
    mem::size_of,
    sync::{Arc, Mutex},
};

use cudarc::driver::{CudaSlice, CudaStream, DeviceRepr, ValidAsZeroBits};
use nacre_scorer::Error;
use nacre_scorer::allowance::{
    Amounts, Attempt, Cancellation, DeviceCall, Hold, Meter, Outcome, Phase, Placement,
    ResourceKind::{
        DeviceBytes, DownloadBytes, DownloadCalls, HostBytes, ScratchBytes, SetupCalls,
        Submissions, UploadBytes, UploadCalls, Waits, Work,
    },
};

use super::{HostStaging, Result, device_capacity, ensure_capacity, transfer::Completion};

#[derive(Clone, Copy)]
pub(super) enum Slot {
    Raw,
    Indices,
    InputCodes,
    InputScales,
    Values,
    Clamped,
    Intermediate,
    Flags,
    ChainCodes,
    ChainScales,
    ChainCounts,
}

const SLOTS: usize = Slot::ChainCounts as usize + 1;
const INITIAL_SLOTS: [u128; SLOTS] = [4, 4, 4, 4, 4, 1, 4, 1, 4, 4, 4];
pub(super) const INITIAL_BYTES: u128 = (9 * size_of::<u32>() + 2 * size_of::<u8>()) as u128;

type SlotAllocations = [Option<Arc<Allocation>>; SLOTS];

pub(super) struct Allocation {
    allowance: Mutex<Hold>,
    demand: Amounts,
    host: Option<Mutex<Hold>>,
    _capacity: Hold,
}

impl Allocation {
    pub(super) fn record(&self, bytes: u128) -> Result<()> {
        let mut actual = Amounts::default().with(DeviceBytes, bytes);
        for kind in [HostBytes, ScratchBytes] {
            if self.demand.get(kind) != 0 {
                actual = actual.with(kind, bytes);
            }
        }
        self.allowance
            .lock()
            .expect("CUDA device allocation")
            .record_allocation(actual)?;
        if let Some(host) = &self.host {
            host.lock()
                .expect("CUDA shared allocation")
                .record_allocation(Amounts::default().with(HostBytes, bytes))?;
        }
        Ok(())
    }

    fn quarantine(&self) {
        self.allowance
            .lock()
            .expect("CUDA device allocation")
            .quarantine();
        if let Some(host) = &self.host {
            host.lock().expect("CUDA shared allocation").quarantine();
        }
    }
}

type SharedHold = Arc<Mutex<Hold>>;

pub(super) struct DeviceBudget {
    meter: Meter,
    capacity: Meter,
    placement: Placement,
    integrated: bool,
    resident: Arc<Allocation>,
    scratch: SlotAllocations,
    setup: Option<SharedHold>,
}

impl DeviceBudget {
    pub(super) fn new(
        meter: &Meter,
        placement: Placement,
        ordinal: usize,
        matrix_bytes: u128,
        matrices: u128,
    ) -> Result<Self> {
        Self::with_capacity(meter, placement, matrix_bytes, matrices, || {
            device_capacity(ordinal)
        })
    }

    fn with_capacity(
        meter: &Meter,
        placement: Placement,
        matrix_bytes: u128,
        matrices: u128,
        discover: impl FnOnce() -> Result<crate::DeviceCapacity>,
    ) -> Result<Self> {
        let bytes = INITIAL_BYTES
            .checked_add(matrix_bytes)
            .ok_or(Error::Overflow("CUDA resident device bytes"))?;
        let mut allowance = meter.reserve(
            Amounts::default()
                .with(DeviceBytes, bytes)
                .with(ScratchBytes, INITIAL_BYTES),
            Phase::Setup,
            placement,
        )?;
        let mut setup = meter.reserve(
            Amounts::default()
                .with(SetupCalls, 1)
                .with(UploadCalls, 2 * matrices)
                .with(UploadBytes, matrix_bytes)
                .with(Submissions, matrices)
                // One startup wait, one wait per upload group, and a recovery wait.
                .with(Waits, matrices + 2),
            Phase::Setup,
            placement,
        )?;
        let attempt = setup.issue(DeviceCall::Setup)?;
        let result = discover();
        attempt.finish(if result.is_ok() {
            Outcome::Completed
        } else {
            Outcome::Failed
        });
        let measured = result?;
        // Reserve host backing only after discovery establishes the memory type.
        let mut host = meter.reserve(
            Amounts::default().with(HostBytes, if measured.integrated { bytes } else { 0 }),
            Phase::Setup,
            placement,
        )?;
        let capacity = Meter::new(
            Amounts::default().with(DeviceBytes, measured.free_bytes as u128),
            Cancellation::default(),
        );
        let mut physical = capacity.reserve(
            Amounts::default().with(DeviceBytes, bytes),
            Phase::Setup,
            placement,
        )?;
        let mut scratch = SlotAllocations::default();
        for (i, bytes) in INITIAL_SLOTS.into_iter().enumerate() {
            let demand = Self::demand(false, bytes, true);
            let shared = if measured.integrated {
                Some(Mutex::new(
                    host.split_storage(Amounts::default().with(HostBytes, bytes))?,
                ))
            } else {
                None
            };
            scratch[i] = Some(Arc::new(Allocation {
                allowance: Mutex::new(allowance.split_storage(demand)?),
                demand,
                host: shared,
                _capacity: physical.split_storage(Amounts::default().with(DeviceBytes, bytes))?,
            }));
        }
        Ok(Self {
            meter: meter.clone(),
            capacity,
            placement,
            integrated: measured.integrated,
            resident: Arc::new(Allocation {
                allowance: Mutex::new(allowance),
                demand: Self::demand(false, matrix_bytes, false),
                host: measured.integrated.then(|| Mutex::new(host)),
                _capacity: physical,
            }),
            scratch,
            setup: Some(Arc::new(Mutex::new(setup))),
        })
    }

    fn demand(integrated: bool, bytes: u128, scratch: bool) -> Amounts {
        Amounts::default()
            .with(DeviceBytes, bytes)
            .with(HostBytes, if integrated { bytes } else { 0 })
            .with(ScratchBytes, if scratch { bytes } else { 0 })
    }

    pub(super) fn resident(&self) -> Arc<Allocation> {
        Arc::clone(&self.resident)
    }

    pub(super) fn record_resident(&self, bytes: u128) -> Result<()> {
        self.resident.record(bytes)
    }

    pub(super) fn record_initial(&self) -> Result<()> {
        for (slot, bytes) in self.scratch.iter().zip(INITIAL_SLOTS) {
            slot.as_ref().unwrap().record(bytes)?;
        }
        Ok(())
    }

    pub(super) fn pending_setup(&self) -> Pending {
        self.pending(Arc::clone(self.setup.as_ref().expect("CUDA setup hold")))
    }

    pub(super) fn bind_complete(&mut self) {
        self.setup.take().expect("CUDA setup hold");
    }

    pub(super) fn meter(&self) -> (&Meter, Placement) {
        (&self.meter, self.placement)
    }

    pub(super) fn host_scratch(&self, bytes: u128) -> Result<Hold> {
        Ok(self
            .meter
            .reserve(host_scratch_bytes(bytes), Phase::Forward, self.placement)?)
    }

    pub(super) fn allocate(&self, bytes: u128) -> Result<Arc<Allocation>> {
        let demand = Self::demand(self.integrated, bytes, true);
        let allowance = self.meter.reserve(demand, Phase::Forward, self.placement)?;
        let capacity = self.capacity.reserve(
            Amounts::default().with(DeviceBytes, bytes),
            Phase::Forward,
            self.placement,
        )?;
        Ok(Arc::new(Allocation {
            allowance: Mutex::new(allowance),
            demand,
            host: None,
            _capacity: capacity,
        }))
    }

    pub(super) fn grow<T: DeviceRepr + ValidAsZeroBits>(
        budget: Option<&mut Self>,
        pending: &mut Option<Pending>,
        slot: Slot,
        stream: &Arc<CudaStream>,
        buffer: &mut CudaSlice<T>,
        len: usize,
    ) -> Result<()> {
        if buffer.len() >= len {
            return Ok(());
        }
        let Some(budget) = budget else {
            return ensure_capacity(stream, buffer, len);
        };
        let pending = pending.as_mut().expect("admitted CUDA projection");
        let bytes = len as u128 * size_of::<T>() as u128;
        let allocation = budget.allocate(bytes)?;
        let slot = slot as usize;
        pending.current[slot] = Some(Arc::clone(&allocation));
        let next = stream.alloc_zeros(len)?;
        allocation.record(bytes)?;
        *buffer = next;
        budget.scratch[slot] = Some(allocation);
        Ok(())
    }

    pub(super) fn forward(
        &self,
        upload: Option<usize>,
        download: &[usize],
        work: u128,
    ) -> Result<Pending> {
        let traffic = Amounts::default()
            .with(UploadCalls, u128::from(upload.is_some()))
            .with(UploadBytes, upload.unwrap_or_default() as u128)
            .with(DownloadCalls, download.len() as u128)
            .with(
                DownloadBytes,
                download.iter().map(|&bytes| bytes as u128).sum(),
            )
            .with(Work, work)
            .with(Submissions, 1)
            .with(Waits, 2);
        let hold = self
            .meter
            .reserve(traffic, Phase::Forward, self.placement)?;
        Ok(self.pending(Arc::new(Mutex::new(hold))))
    }

    fn pending(&self, hold: SharedHold) -> Pending {
        Pending {
            hold,
            resident: Arc::clone(&self.resident),
            previous: self.scratch.clone(),
            current: Default::default(),
            issued: None,
        }
    }
}

pub(super) fn host_scratch_bytes(bytes: u128) -> Amounts {
    Amounts::default()
        .with(HostBytes, bytes)
        .with(ScratchBytes, bytes)
}

pub(super) fn host_vector<T>(count: usize) -> Result<u128> {
    nacre_host::alloc::collection_bytes::<T>(count)
        .ok_or_else(|| Error::Overflow("CUDA host buffer backing size").into())
}

pub(super) struct Pending {
    hold: SharedHold,
    resident: Arc<Allocation>,
    // Replacements queue frees on this stream. Both generations are covered
    // until the wait establishes that the queued commands have completed.
    previous: SlotAllocations,
    current: SlotAllocations,
    issued: Option<Attempt>,
}

impl Pending {
    pub(super) fn issue(&self, call: DeviceCall) -> Result<Attempt> {
        Ok(self.hold.lock().expect("CUDA traffic hold").issue(call)?)
    }

    fn remember(&mut self, attempt: Attempt) {
        if let Some(issued) = &mut self.issued {
            issued.merge(attempt);
        } else {
            self.issued = Some(attempt);
        }
    }

    pub(super) fn begin(pending: &mut Option<Self>) -> Result<()> {
        if let Some(pending) = pending {
            let attempt = pending.issue(DeviceCall::Submit)?;
            pending.remember(attempt);
        }
        Ok(())
    }

    pub(super) fn call<T>(
        pending: &mut Option<Self>,
        call: DeviceCall,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let Some(pending) = pending else {
            return run();
        };
        let attempt = pending.issue(call)?;
        match run() {
            Ok(value) => {
                pending.remember(attempt);
                Ok(value)
            }
            Err(error) => {
                attempt.finish(Outcome::Failed);
                Err(error)
            }
        }
    }

    pub(super) fn complete(pending: &mut Option<Self>, completed: bool) {
        let Some(pending) = pending else {
            return;
        };
        if completed {
            if let Some(issued) = pending.issued.take() {
                issued.finish(Outcome::Completed);
            }
            pending.previous = Default::default();
            pending.current = Default::default();
        } else {
            pending.resident.quarantine();
            for buffer in pending.previous.iter().chain(&pending.current).flatten() {
                buffer.quarantine();
            }
        }
    }
}

pub(super) fn completion(pending: &Option<Pending>) -> Option<Completion<HostStaging>> {
    pending.as_ref().map(|_| Completion {
        issue: |host: &mut HostStaging| host.strict.as_ref().unwrap().issue(DeviceCall::Wait),
        finish: |host, completed| {
            Pending::complete(&mut host.strict, completed);
            if !completed {
                host.readback.quarantine();
                if let Some(allocation) = &host._activation_storage {
                    allocation.quarantine();
                }
                if let Some(hold) = &mut host._packed_storage {
                    hold.quarantine();
                }
            }
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nacre_scorer::allowance::{
        Cause,
        ResourceKind::{HostBytes, ScratchBytes, Work},
    };

    pub(super) const PLACEMENT: Placement = Placement::Cuda {
        ordinal: 0,
        stream: 0,
    };

    fn limits() -> Amounts {
        Amounts::default()
            .with(HostBytes, u128::MAX)
            .with(DeviceBytes, u128::MAX)
            .with(ScratchBytes, u128::MAX)
            .with(SetupCalls, 1)
            .with(Waits, 8)
            .with(Submissions, 2)
            .with(DownloadCalls, 2)
            .with(DownloadBytes, u128::MAX)
            .with(Work, u128::MAX)
    }

    fn budget(meter: &Meter, integrated: bool) -> Result<DeviceBudget> {
        DeviceBudget::with_capacity(meter, PLACEMENT, 0, 0, || {
            Ok(crate::DeviceCapacity {
                integrated,
                free_bytes: usize::MAX,
                total_bytes: usize::MAX,
                multiprocessors: 1,
            })
        })
    }

    fn assert_limit<T>(result: Result<T>, kind: nacre_scorer::allowance::ResourceKind) {
        let error = result.err().expect("expected an allowance refusal");
        assert!(
            matches!(error.error, Error::Resource(r) if r.kind == kind && r.cause == Cause::Limit),
            "{error:?}"
        );
    }

    #[test]
    fn forward_requires_work_before_submission() {
        let meter = Meter::new(limits().with(Work, 0), Cancellation::default());
        let budget = budget(&meter, false).unwrap();
        assert_limit(budget.forward(None, &[4, 1], 16), Work);
        assert_eq!(meter.usage().attempted.get(Submissions), 0);
    }

    #[test]
    fn readback_admits_native_storage_before_preparing_rows() {
        let meter = Meter::new(
            limits().with(ScratchBytes, 1_263_012),
            Cancellation::default(),
        );
        let budget = budget(&meter, false).unwrap();
        let mut readback = super::super::transfer::Readback::default();
        assert_limit(
            readback.prepare_activation(
                nacre_scorer::V,
                0,
                host_vector::<i32>(nacre_scorer::V).unwrap(),
                Some(&budget),
            ),
            ScratchBytes,
        );
        assert_eq!(readback.values.capacity(), 0);
        assert_eq!(readback.clamped.capacity(), 0);
    }

    #[test]
    fn failed_discovery_consumes_setup_credit() {
        let meter = Meter::new(limits(), Cancellation::default());
        let result = DeviceBudget::with_capacity(&meter, PLACEMENT, 0, 0, || {
            Err(Error::Projection("injected driver discovery failure").into())
        });
        assert!(matches!(result, Err(error) if matches!(error.error, Error::Projection(_))));
        assert_eq!(meter.usage().failed.get(SetupCalls), 1);
        assert_limit(
            DeviceBudget::with_capacity(&meter, PLACEMENT, 0, 0, || {
                panic!("discovery after exhausting setup allowance")
            }),
            SetupCalls,
        );
        assert_eq!(meter.usage().live, Amounts::default());
        assert_eq!(meter.usage().held, Amounts::default());
    }

    #[test]
    fn integrated_storage_and_discrete_scratch() {
        let meter = Meter::new(
            limits().with(HostBytes, INITIAL_BYTES - 1),
            Cancellation::default(),
        );
        let integrated = budget(&meter, true);
        assert_limit(integrated, HostBytes);
    }

    #[test]
    fn discrete_scratch_growth_checks_allowance() {
        let meter = Meter::new(
            limits().with(ScratchBytes, INITIAL_BYTES),
            Cancellation::default(),
        );
        let budget = budget(&meter, false).unwrap();
        assert_limit(budget.allocate(4), ScratchBytes);
    }

    #[test]
    fn initial_slots_are_released_on_replacement() {
        let meter = Meter::new(limits().with(DeviceBytes, 114), Cancellation::default());
        let mut budget = budget(&meter, false).unwrap();
        budget.record_initial().unwrap();
        let raw = budget.allocate(64).unwrap();
        raw.record(64).unwrap();
        budget.scratch[Slot::Raw as usize] = Some(raw);
        assert_eq!(meter.usage().live.get(DeviceBytes), 98);
        let codes = budget.allocate(16).unwrap();
        codes.record(16).unwrap();
        budget.scratch[Slot::InputCodes as usize] = Some(codes);
        assert_eq!(meter.usage().live.get(DeviceBytes), 110);
        assert_eq!(meter.usage().peak_held.get(DeviceBytes), 114);
    }
}
