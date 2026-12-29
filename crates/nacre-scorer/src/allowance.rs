//! Local scoring resources. These counters do not participate in score encoding.
use std::alloc::Layout;
use std::cell::{Cell, RefCell};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Instant;

use crate::{Error, Result};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Placement {
    #[default]
    Cpu,
    Cuda {
        ordinal: u32,
        stream: u32,
    },
    Metal {
        registry_id: u64,
        queue: u32,
    },
    Simulated {
        worker: u32,
    },
}

impl Placement {
    const KINDS: usize = 4;

    fn kind(self) -> usize {
        match self {
            Self::Cpu => 0,
            Self::Cuda { .. } => 1,
            Self::Metal { .. } => 2,
            Self::Simulated { .. } => 3,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Bind,
    Setup,
    Forward,
    Replay,
    Completion,
}

impl Phase {
    const COUNT: usize = Self::Completion as usize + 1;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Limit,
    Measurement,
    Contention,
    SizeOverflow,
    Allocation,
    Device,
    StaleBinding,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource {
    pub kind: ResourceKind,
    pub phase: Phase,
    pub placement: Placement,
    pub cause: Cause,
    pub requested: u128,
    pub available: u128,
    pub used: u128,
}

impl From<Resource> for Error {
    fn from(resource: Resource) -> Self {
        Self::Resource(resource)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceKind {
    Workers,
    HostBytes,
    PinnedBytes,
    DeviceBytes,
    ScratchBytes,
    StorageBytes,
    Work,
    UploadCalls,
    UploadBytes,
    DownloadCalls,
    DownloadBytes,
    DeviceCopyCalls,
    DeviceCopyBytes,
    SetupCalls,
    Submissions,
    Waits,
}

use ResourceKind::*;

impl ResourceKind {
    pub const ALL: [Self; 16] = [
        Workers,
        HostBytes,
        PinnedBytes,
        DeviceBytes,
        ScratchBytes,
        StorageBytes,
        Work,
        UploadCalls,
        UploadBytes,
        DownloadCalls,
        DownloadBytes,
        DeviceCopyCalls,
        DeviceCopyBytes,
        SetupCalls,
        Submissions,
        Waits,
    ];

    pub fn reusable(self) -> bool {
        matches!(
            self,
            Workers | HostBytes | PinnedBytes | DeviceBytes | ScratchBytes | StorageBytes
        )
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Amounts([u128; ResourceKind::ALL.len()]);

impl Amounts {
    pub fn with(mut self, kind: ResourceKind, amount: u128) -> Self {
        self.0[kind as usize] = amount;
        self
    }

    pub fn get(&self, kind: ResourceKind) -> u128 {
        self.0[kind as usize]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub held: Amounts,
    pub peak_held: Amounts,
    /// Largest simultaneous reservation and spend for each resource.
    /// Reusable resources only count outstanding reservations.
    pub peak_demand: Amounts,
    pub live: Amounts,
    pub peak_live: Amounts,
    pub allocated: Amounts,
    pub released: Amounts,
    pub reused: Amounts,
    pub quarantined: Amounts,
    pub attempted: Amounts,
    pub completed: Amounts,
    pub failed: Amounts,
    pub uncertain: Amounts,
    allocation_phases: [AllocationUsage; Phase::COUNT],
    work_by_placement: [WorkUsage; Placement::KINDS],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkUsage {
    pub attempted: u128,
    pub completed: u128,
    pub failed: u128,
    pub uncertain: u128,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationUsage {
    pub live: Amounts,
    pub peak_live: Amounts,
    pub allocated: Amounts,
    pub released: Amounts,
    pub reused: Amounts,
}

impl Usage {
    /// Work spent on the requested backend kind across its devices and queues.
    pub fn work_by_placement(&self, placement: Placement) -> WorkUsage {
        self.work_by_placement[placement.kind()]
    }

    /// Attribute live storage and high water by the phase that owns the hold.
    /// The operation-wide peak also includes overlap between phases.
    pub fn allocations(&self, phase: Phase) -> &AllocationUsage {
        &self.allocation_phases[phase as usize]
    }
}

#[derive(Clone, Default)]
pub struct Cancellation {
    cancelled: Arc<AtomicBool>,
    deadline: Option<Instant>,
}

impl Cancellation {
    pub fn with_deadline(deadline: Instant) -> Self {
        Self {
            deadline: Some(deadline),
            ..Self::default()
        }
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn check(&self, phase: Phase, placement: Placement) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire)
            || self
                .deadline
                .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(Resource {
                kind: Work,
                phase,
                placement,
                cause: Cause::Cancelled,
                requested: 0,
                available: 0,
                used: 0,
            }
            .into());
        }
        Ok(())
    }
}

struct Account {
    limit: Amounts,
    usage: Mutex<Usage>,
    cancellation: Cancellation,
}

/// A single operation's local credits, shared across threads and retries.
#[derive(Clone)]
pub struct Meter(Arc<Account>);

type ReservedSupply = Arc<Mutex<Option<Hold>>>;

thread_local! {
    static RESERVED: RefCell<Vec<(Meter, ReservedSupply)>> = const { RefCell::new(Vec::new()) };
}

/// Run a synchronous backend against the reservation on its existing meter.
/// Child holds can outlive the call when an allocation needs them for cleanup.
pub(crate) fn with_reservation<T>(hold: Hold, run: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Restore;
    impl Drop for Restore {
        fn drop(&mut self) {
            let (_, supply) = RESERVED.with_borrow_mut(|stack| stack.pop().unwrap());
            let remaining = supply.lock().unwrap().take();
            drop(remaining);
        }
    }

    RESERVED.with_borrow_mut(|stack| -> Result<()> {
        stack
            .try_reserve(1)
            .map_err(|_| Error::Allocation("scoring reservation scope"))?;
        stack.push((hold.meter.clone(), Arc::new(Mutex::new(Some(hold)))));
        Ok(())
    })?;
    let _restore = Restore;
    run()
}

impl Meter {
    pub fn new(limit: Amounts, cancellation: Cancellation) -> Self {
        Self(Arc::new(Account {
            limit,
            usage: Mutex::default(),
            cancellation,
        }))
    }

    pub fn usage(&self) -> Usage {
        *self.0.usage.lock().expect("scoring meter")
    }

    pub fn cancellation(&self) -> &Cancellation {
        &self.0.cancellation
    }

    pub fn remaining(&self, kind: ResourceKind) -> u128 {
        if let Some(supply) = self.reserved_supply() {
            return supply.lock().unwrap().as_ref().unwrap().available(kind);
        }
        self.available(&self.0.usage.lock().expect("scoring meter"), kind)
    }

    fn reserved_supply(&self) -> Option<ReservedSupply> {
        RESERVED.with_borrow(|stack| {
            stack
                .iter()
                .rev()
                .find_map(|(meter, supply)| self.same_account(meter).then(|| supply.clone()))
        })
    }

    pub fn same_account(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn available(&self, usage: &Usage, kind: ResourceKind) -> u128 {
        let spent = if kind.reusable() {
            0
        } else {
            usage.attempted.get(kind)
        };
        self.0.limit.get(kind) - usage.held.get(kind) - spent
    }

    fn add_held(&self, usage: &mut Usage, kind: ResourceKind, bytes: u128) {
        let at = kind as usize;
        usage.held.0[at] += bytes;
        usage.peak_held.0[at] = usage.peak_held.0[at].max(usage.held.0[at]);
        // Issuing a call moves credits from held to attempted without
        // changing demand. Only a new reservation can raise this peak.
        let committed = self.0.limit.get(kind) - self.available(usage, kind);
        usage.peak_demand.0[at] = usage.peak_demand.0[at].max(committed);
    }

    /// Hold a complete plan before issuing calls or allocating live storage.
    /// For consumables, outstanding holds reduce availability. A limit
    /// refusal reports the attempts already charged to the account as `used`.
    pub fn reserve(&self, demand: Amounts, phase: Phase, placement: Placement) -> Result<Hold> {
        self.cancellation().check(phase, placement)?;
        let mut usage = self.0.usage.lock().expect("scoring meter");
        let parent = self.reserved_supply();
        if let Some(parent) = &parent {
            let mut slot = parent.lock().unwrap();
            let supply = slot.as_mut().unwrap();
            self.check_demand(demand, phase, placement, &usage, |kind| {
                supply.available(kind)
            })?;
            for kind in ResourceKind::ALL {
                supply.unissued.0[kind as usize] -= demand.get(kind);
            }
        } else {
            self.check_demand(demand, phase, placement, &usage, |kind| {
                self.available(&usage, kind)
            })?;
            for kind in ResourceKind::ALL {
                let at = kind as usize;
                usage.held.0[at] += demand.get(kind);
                usage.peak_held.0[at] = usage.peak_held.0[at].max(usage.held.0[at]);
                // Issuing a call moves credits from held to attempted without
                // changing demand. Only a new reservation can raise this peak.
                let committed = self.0.limit.get(kind) - self.available(&usage, kind);
                usage.peak_demand.0[at] = usage.peak_demand.0[at].max(committed);
            }
        }
        Ok(Hold {
            meter: self.clone(),
            unissued: demand,
            phase,
            placement,
            live: Amounts::default(),
            quarantined: false,
            parent,
        })
    }

    /// Check supply at this instant. Operations still need a reservation
    /// before issuing calls or allocating storage.
    pub fn check_available(
        &self,
        demand: Amounts,
        phase: Phase,
        placement: Placement,
    ) -> Result<()> {
        self.cancellation().check(phase, placement)?;
        let usage = self.0.usage.lock().expect("scoring meter");
        let parent = self.reserved_supply();
        let supply = parent.as_ref().map(|parent| parent.lock().unwrap());
        self.check_demand(demand, phase, placement, &usage, |kind| {
            supply.as_ref().map_or_else(
                || self.available(&usage, kind),
                |slot| slot.as_ref().unwrap().available(kind),
            )
        })
    }

    fn check_demand(
        &self,
        demand: Amounts,
        phase: Phase,
        placement: Placement,
        usage: &Usage,
        available: impl Fn(ResourceKind) -> u128,
    ) -> Result<()> {
        for kind in ResourceKind::ALL {
            let requested = demand.get(kind);
            let available = available(kind);
            if requested > available {
                return Err(Resource {
                    kind,
                    phase,
                    placement,
                    cause: Cause::Limit,
                    requested,
                    available,
                    used: if kind.reusable() {
                        usage.held.get(kind)
                    } else {
                        usage.attempted.get(kind)
                    },
                }
                .into());
            }
        }
        Ok(())
    }
}

/// A live buffer may own its hold through completion or quarantine. Dropping
/// a hold releases its live storage and unissued consumable credits.
pub struct Hold {
    meter: Meter,
    unissued: Amounts,
    live: Amounts,
    quarantined: bool,
    phase: Phase,
    placement: Placement,
    parent: Option<ReservedSupply>,
}

impl Hold {
    /// Transfer part of a storage grant to an independently owned allocation.
    /// The meter keeps the same total reserved across both owners.
    pub fn split_storage(&mut self, demand: Amounts) -> Result<Self> {
        self.allocation_limit(demand)?;
        for kind in ResourceKind::ALL {
            self.unissued.0[kind as usize] -= demand.get(kind);
        }
        Ok(Self {
            meter: self.meter.clone(),
            unissued: demand,
            phase: self.phase,
            placement: self.placement,
            live: Amounts::default(),
            quarantined: false,
            parent: self.parent.clone(),
        })
    }

    /// Grow the storage reservation to cover a measured allocation. A refusal
    /// reports the full file size and leaves the existing reservation held.
    /// Inside a scoped reservation the growth comes from the parent's supply.
    pub fn grow_storage(&mut self, measured: u128) -> Result<()> {
        let planned = self.unissued.get(StorageBytes);
        let additional = measured.saturating_sub(planned);
        if additional == 0 {
            return Ok(());
        }
        self.meter
            .cancellation()
            .check(self.phase, self.placement)?;
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        let mut parent = self.parent.as_ref().map(|parent| parent.lock().unwrap());
        let supply = parent.as_mut().and_then(|slot| slot.as_mut());
        let available = supply.as_ref().map_or_else(
            || self.meter.available(&usage, StorageBytes),
            |supply| supply.available(StorageBytes),
        );
        if additional > available {
            return Err(Resource {
                kind: StorageBytes,
                phase: self.phase,
                placement: self.placement,
                cause: Cause::Limit,
                requested: measured,
                available: available + planned,
                used: usage.held.get(StorageBytes).saturating_sub(planned),
            }
            .into());
        }
        if let Some(supply) = supply {
            supply.unissued.0[StorageBytes as usize] -= additional;
        } else {
            self.meter.add_held(&mut usage, StorageBytes, additional);
        }
        self.unissued = self.unissued.with(StorageBytes, measured);
        Ok(())
    }

    fn available(&self, kind: ResourceKind) -> u128 {
        if self.quarantined {
            0
        } else {
            self.unissued.get(kind) - self.live.get(kind)
        }
    }

    fn allocation_limit(&self, demand: Amounts) -> Result<()> {
        for kind in ResourceKind::ALL {
            let requested = demand.get(kind);
            let available = if kind.reusable() && !self.quarantined {
                self.unissued.get(kind) - self.live.get(kind)
            } else {
                0
            };
            if requested > available {
                return Err(Resource {
                    kind,
                    phase: self.phase,
                    placement: self.placement,
                    cause: Cause::Limit,
                    requested,
                    available,
                    used: self.live.get(kind),
                }
                .into());
            }
        }
        Ok(())
    }

    /// Reconcile actual allocation capacity with this already admitted
    /// reservation. Report each distinct allocation when it is materialized.
    /// For unified device storage include the shared physical charge and
    /// the device working-set charge for the same buffer.
    pub fn record_allocation(&mut self, capacity: Amounts) -> Result<()> {
        self.record_capacity(capacity, None)
    }

    /// Attribute reuse of existing storage without crediting its bytes again.
    pub fn record_reuse(&mut self, capacity: Amounts) -> Result<()> {
        self.record_repeated_reuse(capacity, 1)
    }

    pub fn record_repeated_reuse(&mut self, capacity: Amounts, times: u128) -> Result<()> {
        if times == 0 {
            return Ok(());
        }
        self.record_capacity(capacity, Some(times))
    }

    fn release_allocation(&mut self, capacity: Amounts) {
        assert!(!self.quarantined);
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        for kind in ResourceKind::ALL {
            let at = kind as usize;
            self.live.0[at] -= capacity.0[at];
            usage.live.0[at] -= capacity.0[at];
            usage.released.0[at] += capacity.0[at];
            let phase = &mut usage.allocation_phases[self.phase as usize];
            phase.live.0[at] -= capacity.0[at];
            phase.released.0[at] += capacity.0[at];
        }
    }

    fn record_capacity(&mut self, capacity: Amounts, reuse: Option<u128>) -> Result<()> {
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        for kind in ResourceKind::ALL {
            let requested = capacity.get(kind);
            if requested == 0 {
                continue;
            }
            let available = if !kind.reusable() || self.quarantined {
                0
            } else if reuse.is_some() {
                self.live.get(kind)
            } else {
                self.unissued.get(kind) - self.live.get(kind)
            };
            let total = if reuse.is_some() {
                usage.reused.get(kind)
            } else {
                usage.allocated.get(kind)
            };
            let cause = if requested > available {
                Some(Cause::Limit)
            } else if requested
                .checked_mul(reuse.unwrap_or(1))
                .and_then(|bytes| total.checked_add(bytes))
                .is_none()
            {
                Some(Cause::SizeOverflow)
            } else {
                None
            };
            if let Some(cause) = cause {
                return Err(Resource {
                    kind,
                    phase: self.phase,
                    placement: self.placement,
                    cause,
                    requested,
                    available,
                    used: self.live.get(kind),
                }
                .into());
            }
        }
        for kind in ResourceKind::ALL {
            let at = kind as usize;
            if let Some(times) = reuse {
                let bytes = capacity.0[at] * times;
                usage.reused.0[at] += bytes;
                usage.allocation_phases[self.phase as usize].reused.0[at] += bytes;
            } else {
                self.live.0[at] += capacity.0[at];
                usage.allocated.0[at] += capacity.0[at];
                usage.live.0[at] += capacity.0[at];
                usage.peak_live.0[at] = usage.peak_live.0[at].max(usage.live.0[at]);
                let phase = &mut usage.allocation_phases[self.phase as usize];
                phase.allocated.0[at] += capacity.0[at];
                phase.live.0[at] += capacity.0[at];
                phase.peak_live.0[at] = phase.peak_live.0[at].max(phase.live.0[at]);
            }
        }
        Ok(())
    }

    /// Keep a reservation with the outstanding allocation until recovery
    /// can prove the device has finished using it.
    pub fn quarantine(&mut self) {
        if self.quarantined {
            return;
        }
        self.quarantined = true;
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        for kind in ResourceKind::ALL {
            usage.quarantined.0[kind as usize] += self.live.get(kind);
        }
    }

    pub fn issue(&mut self, work: DeviceCall) -> Result<Attempt> {
        let demand = work.demand();
        // A wait may drain an already issued submission after cancellation.
        if work != DeviceCall::Wait {
            self.meter
                .cancellation()
                .check(self.phase, self.placement)?;
        }
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        for kind in ResourceKind::ALL {
            if demand.get(kind) > self.unissued.get(kind) {
                return Err(Resource {
                    kind,
                    phase: self.phase,
                    placement: self.placement,
                    cause: Cause::Limit,
                    requested: demand.get(kind),
                    available: self.unissued.get(kind),
                    used: usage.attempted.get(kind),
                }
                .into());
            }
        }
        for kind in ResourceKind::ALL {
            let at = kind as usize;
            self.unissued.0[at] -= demand.0[at];
            usage.held.0[at] -= demand.0[at];
            usage.attempted.0[at] += demand.0[at];
        }
        usage.work_by_placement[self.placement.kind()].attempted += demand.get(Work);
        Ok(Attempt {
            meter: self.meter.clone(),
            demand,
            placement: self.placement,
            outcome: Outcome::Uncertain,
        })
    }
}

impl Drop for Hold {
    fn drop(&mut self) {
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        let mut parent = self.parent.as_ref().map(|parent| parent.lock().unwrap());
        let mut supply = parent.as_mut().and_then(|slot| slot.as_mut());
        for kind in ResourceKind::ALL {
            if let Some(supply) = &mut supply {
                supply.unissued.0[kind as usize] += self.unissued.get(kind);
            } else {
                usage.held.0[kind as usize] -= self.unissued.get(kind);
            }
            usage.live.0[kind as usize] -= self.live.get(kind);
            usage.released.0[kind as usize] += self.live.get(kind);
            let phase = &mut usage.allocation_phases[self.phase as usize];
            phase.live.0[kind as usize] -= self.live.get(kind);
            phase.released.0[kind as usize] += self.live.get(kind);
            if self.quarantined {
                usage.quarantined.0[kind as usize] -= self.live.get(kind);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn scoped_storage_growth_and_split_use_the_parent_supply() -> Result<()> {
    let storage = |bytes| Amounts::default().with(StorageBytes, bytes);
    let meter = Meter::new(storage(32), Cancellation::default());
    let at = Placement::Simulated { worker: 0 };
    let reserve = |bytes| meter.reserve(storage(bytes), Phase::Forward, at);
    let split = with_reservation(reserve(24)?, || {
        let mut owner = reserve(8)?;
        owner.grow_storage(16)?;
        assert_eq!(meter.remaining(StorageBytes), 8);
        assert!(
            matches!(owner.grow_storage(25), Err(Error::Resource(resource))
            if resource.kind == StorageBytes && resource.requested == 25 && resource.available == 24)
        );

        let split = owner.split_storage(storage(8))?;
        drop(split);
        assert_eq!(meter.remaining(StorageBytes), 16);
        assert_eq!(meter.usage().held.get(StorageBytes), 24);

        let mut split = owner.split_storage(storage(8))?;
        split.record_allocation(storage(8))?;
        Ok(split)
    })?;
    assert_eq!(meter.usage().held.get(StorageBytes), 8);
    assert_eq!(meter.usage().live.get(StorageBytes), 8);
    assert_eq!(meter.usage().peak_demand.get(StorageBytes), 24);
    drop(split);
    assert_eq!(meter.remaining(StorageBytes), 32);
    Ok(())
}

#[cfg(test)]
#[test]
fn scoped_reservation_reuses_memory_and_keeps_outstanding_allocations_charged() {
    let plan = Amounts::default().with(HostBytes, 24).with(Work, 6);
    let meter = Meter::new(plan, Cancellation::default());
    let at = Placement::Simulated { worker: 0 };
    let reserve = |demand| meter.reserve(demand, Phase::Forward, at);
    let hold = reserve(plan).unwrap();
    let pending = with_reservation(hold, || {
        std::thread::scope(|scope| {
            let competing = scope.spawn(|| reserve(Amounts::default().with(Work, 1)));
            assert!(
                matches!(competing.join().unwrap(), Err(Error::Resource(resource))
                if resource.kind == Work && resource.cause == Cause::Limit)
            );
        });

        let memory = Amounts::default().with(HostBytes, 16);
        let temp = reserve(memory)?;
        assert_eq!(meter.remaining(HostBytes), 8);
        assert!(matches!(reserve(memory), Err(Error::Resource(resource))
            if resource.kind == HostBytes && resource.cause == Cause::Limit));
        drop(temp);
        assert_eq!(meter.remaining(HostBytes), 24);

        let mut pending = reserve(memory.with(Work, 6))?;
        pending.record_allocation(memory)?;
        pending.issue(DeviceCall::Work(3))?.finish(Outcome::Failed);
        pending.quarantine();
        Ok(pending)
    })
    .unwrap();

    assert_eq!(meter.remaining(HostBytes), 8);
    assert_eq!(meter.remaining(Work), 0);
    assert_eq!(meter.usage().quarantined.get(HostBytes), 16);
    assert_eq!(meter.usage().failed.get(Work), 3);
    drop(pending);
    assert_eq!(meter.usage().held, Amounts::default());
    assert_eq!(meter.remaining(HostBytes), 24);
    assert_eq!(meter.remaining(Work), 3);
}

/// Capacity of a host collection, independent of the number of initialized elements.
pub fn capacity_bytes<T>(capacity: usize) -> u128 {
    capacity as u128 * size_of::<T>() as u128
}

/// Host-side admission for scorer buffers. The caller supplies the heap
/// account shared by the threads participating in the operation.
pub trait HeapAdmission: Send + Sync {
    fn reserve(
        &self,
        bytes: usize,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()>;

    fn reserve_layout(
        &self,
        layout: Layout,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()> {
        self.reserve(layout.size(), phase, placement, allocate)
    }

    /// Admit storage that the process keeps after the current operation and
    /// shares with later callers, such as the exact nonlinear tables. The
    /// implementation charges a process-level account, not the operation's.
    fn reserve_persistent(
        &self,
        bytes: usize,
        phase: Phase,
        placement: Placement,
        allocate: &mut HeapAllocation<'_>,
    ) -> Result<()>;
}

/// Allocate and run the supplied reconciliation while the new buffer is
/// private. If reconciliation fails, discard the buffer before returning.
pub type HeapAllocation<'a> = dyn FnMut(&dyn Fn() -> Result<()>) -> Result<()> + 'a;

thread_local! {
    static HEAP: RefCell<Option<Arc<dyn HeapAdmission>>> = const { RefCell::new(None) };
}

pub fn with_heap_admission<T>(heap: Arc<dyn HeapAdmission>, work: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<dyn HeapAdmission>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            HEAP.set(self.0.take());
        }
    }

    let _restore = Restore(HEAP.replace(Some(heap)));
    work()
}

#[derive(Clone, Copy)]
enum HeapRequest {
    Operation,
    Layout(Layout),
    Persistent,
}

fn reserve_heap(
    bytes: u128,
    request: HeapRequest,
    allocate: &mut HeapAllocation<'_>,
) -> Result<()> {
    if bytes > isize::MAX as u128 {
        return Err(local_resource(HostBytes, Cause::SizeOverflow, bytes));
    }
    HEAP.with_borrow(|heap| match heap {
        Some(heap) => {
            let (phase, placement) = current_execution();
            match request {
                HeapRequest::Operation => heap.reserve(bytes as usize, phase, placement, allocate),
                HeapRequest::Layout(layout) => {
                    heap.reserve_layout(layout, phase, placement, allocate)
                }
                HeapRequest::Persistent => {
                    heap.reserve_persistent(bytes as usize, phase, placement, allocate)
                }
            }
        }
        None => allocate(&|| Ok(())),
    })
}

/// Check the requested bytes before a backend call that owns the allocation.
pub fn check_heap(bytes: u128) -> Result<()> {
    reserve_heap(bytes, HeapRequest::Operation, &mut |_| Ok(()))
}

pub(crate) fn allocate_buffer<T>(bytes: u128, work: impl FnOnce() -> Result<T>) -> Result<T> {
    allocate_buffer_with_layout(bytes, HeapRequest::Operation, work)
}

fn allocate_buffer_with_layout<T>(
    bytes: u128,
    request: HeapRequest,
    work: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let mut work = Some(work);
    let mut output = None;
    reserve_heap(bytes, request, &mut |reconcile| {
        let value = work.take().expect("single allocation callback")()?;
        reconcile()?;
        output = Some(value);
        Ok(())
    })?;
    Ok(output.expect("successful allocation callback"))
}

/// Transfer one buffer to shared storage, retaining the source until the
/// replacement has been admitted. The pinned Rust Arc layout has two
/// reference counters followed by the value, padded to the combined alignment.
pub(crate) fn share_buffer<T>(values: Vec<T>) -> Result<Arc<[T]>> {
    let data = Layout::array::<T>(values.len()).map_err(|_| {
        local_resource(
            HostBytes,
            Cause::SizeOverflow,
            capacity_bytes::<T>(values.len()),
        )
    })?;
    allocate_arc(data, || values.into())
}

pub fn shared<T>(value: T) -> Result<Arc<T>> {
    allocate_arc(Layout::new::<T>(), || Arc::new(value))
}

fn allocate_arc<T>(data: Layout, work: impl FnOnce() -> T) -> Result<T> {
    let layout = Layout::new::<[AtomicUsize; 2]>()
        .extend(data)
        .map_err(|_| local_resource(HostBytes, Cause::SizeOverflow, data.size() as u128))?
        .0
        .pad_to_align();
    allocate_buffer_with_layout(layout.size() as u128, HeapRequest::Layout(layout), || {
        Ok(work())
    })
}

fn reserve_vector<T>(requested: usize) -> Result<Vec<T>> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(requested)
        .map_err(|_| Error::Allocation("buffer"))?;
    Ok(values)
}

pub fn buffer<T>(requested: usize) -> Result<Vec<T>> {
    allocate_buffer(capacity_bytes::<T>(requested), || reserve_vector(requested))
}

/// Allocate a buffer that the process keeps for later callers. The heap
/// admission charges it once at process level, so the current operation
/// recovers its allowance when it completes.
pub fn persistent_buffer<T>(requested: usize) -> Result<Vec<T>> {
    allocate_buffer_with_layout(
        capacity_bytes::<T>(requested),
        HeapRequest::Persistent,
        || reserve_vector(requested),
    )
}

pub(crate) fn collect_buffer<T>(values: impl ExactSizeIterator<Item = T>) -> Result<Vec<T>> {
    let mut output = buffer(values.len())?;
    output.extend(values);
    Ok(output)
}

pub(crate) fn try_collect_buffer<T>(
    values: impl ExactSizeIterator<Item = Result<T>>,
) -> Result<Vec<T>> {
    let mut output = buffer(values.len())?;
    for value in values {
        output.push(value?);
    }
    Ok(output)
}

/// Grow the buffer geometrically. Keep the original contents and accounting
/// intact until the replacement has been admitted.
pub fn grow_buffer<T>(values: &mut Vec<T>, additional: usize) -> Result<()> {
    let needed = values
        .len()
        .checked_add(additional)
        .ok_or_else(|| local_resource(HostBytes, Cause::SizeOverflow, u128::MAX))?;
    if needed > values.capacity() {
        let grown = values.capacity().saturating_mul(2);
        let count = if capacity_bytes::<T>(grown) <= isize::MAX as u128 {
            needed.max(grown)
        } else {
            needed
        };
        let mut next = buffer(count)?;
        next.append(values);
        *values = next;
    }
    Ok(())
}

/// Account buffers against an already reserved plan. The same account can
/// serve simultaneous workers, including temporary buffers that overlap.
#[derive(Clone, Copy, Default)]
pub struct HostAllocations<'a> {
    hold: Option<&'a Mutex<Hold>>,
    scratch: bool,
}

impl<'a> HostAllocations<'a> {
    pub fn new(hold: &'a Mutex<Hold>, scratch: bool) -> Self {
        Self {
            hold: Some(hold),
            scratch,
        }
    }

    pub fn track(self, bytes: u128) -> Result<LiveCapacity<'a>> {
        let mut capacity = LiveCapacity {
            account: self,
            bytes: 0,
        };
        capacity.resize(bytes)?;
        Ok(capacity)
    }

    pub fn enabled(self) -> bool {
        self.hold.is_some()
    }

    /// Validate the requested capacity before asking the allocator for it.
    /// Reconcile the allocator's actual capacity before initializing values.
    pub fn vector<T>(self, requested: usize) -> Result<(Vec<T>, LiveCapacity<'a>)> {
        let demand = capacity_bytes::<T>(requested);
        if demand > isize::MAX as u128 {
            return Err(local_resource(HostBytes, Cause::SizeOverflow, demand));
        }
        let mut live = LiveCapacity {
            account: self,
            bytes: 0,
        };
        let values = if let Some(hold) = self.hold {
            let mut hold = hold.lock().expect("host allocation hold");
            hold.allocation_limit(self.amount(demand))?;
            let values = buffer(requested).map_err(|error| match error {
                Error::Resource(resource) => Error::Resource(Resource {
                    phase: hold.phase,
                    placement: hold.placement,
                    ..resource
                }),
                _ => Error::Resource(Resource {
                    kind: HostBytes,
                    phase: hold.phase,
                    placement: hold.placement,
                    cause: Cause::Allocation,
                    requested: demand,
                    available: hold.unissued.get(HostBytes) - hold.live.get(HostBytes),
                    used: hold.live.get(HostBytes),
                }),
            })?;
            let bytes = capacity_bytes::<T>(values.capacity());
            hold.record_allocation(self.amount(bytes))?;
            live.bytes = bytes;
            values
        } else {
            buffer(requested)?
        };
        Ok((values, live))
    }

    /// Grow a tracked buffer without releasing its old charge until the new
    /// capacity has been admitted and initialized.
    pub(crate) fn grow<T>(
        self,
        values: &mut Vec<T>,
        live: &mut LiveCapacity<'a>,
        capacity: usize,
    ) -> Result<()> {
        if capacity > values.capacity() {
            let (mut next, next_live) = self.vector(capacity)?;
            next.append(values);
            *values = next;
            *live = next_live;
        }
        Ok(())
    }

    /// Retain the charge until the reservation itself is released.
    pub fn retain(self, bytes: u128) -> Result<()> {
        if let Some(hold) = self.hold {
            hold.lock()
                .expect("host allocation hold")
                .record_allocation(self.amount(bytes))?;
        }
        Ok(())
    }

    fn amount(self, bytes: u128) -> Amounts {
        Amounts::default()
            .with(HostBytes, bytes)
            .with(ScratchBytes, if self.scratch { bytes } else { 0 })
    }
}

/// Owns the live charge for a buffer through reuse, growth and early exits.
#[must_use]
pub struct LiveCapacity<'a> {
    account: HostAllocations<'a>,
    bytes: u128,
}

impl LiveCapacity<'_> {
    /// Keep the live charge with its enclosing reservation.
    pub fn retain(mut self) {
        self.bytes = 0;
    }

    pub fn resize(&mut self, observed: u128) -> Result<()> {
        if observed == self.bytes {
            return Ok(());
        }
        if let Some(hold) = self.account.hold {
            let mut hold = hold.lock().expect("host allocation hold");
            if observed > self.bytes {
                hold.record_allocation(self.account.amount(observed - self.bytes))?;
            } else {
                hold.release_allocation(self.account.amount(self.bytes - observed));
            }
        }
        self.bytes = observed;
        Ok(())
    }
}

impl Drop for LiveCapacity<'_> {
    fn drop(&mut self) {
        let result = self.resize(0);
        debug_assert!(result.is_ok());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceCall {
    Work(u128),
    Upload(u128),
    Download(u128),
    Copy(u128),
    Setup,
    Submit,
    Wait,
}

impl DeviceCall {
    pub fn demand(self) -> Amounts {
        let demand = Amounts::default();
        match self {
            Self::Work(units) => demand.with(Work, units),
            Self::Upload(bytes) => demand.with(UploadCalls, 1).with(UploadBytes, bytes),
            Self::Download(bytes) => demand.with(DownloadCalls, 1).with(DownloadBytes, bytes),
            Self::Copy(bytes) => demand.with(DeviceCopyCalls, 1).with(DeviceCopyBytes, bytes),
            Self::Setup => demand.with(SetupCalls, 1),
            Self::Submit => demand.with(Submissions, 1),
            Self::Wait => demand.with(Waits, 1),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Failed,
    Uncertain,
}

#[must_use = "finish the call with its outcome; an unfinished call remains uncertain"]
pub struct Attempt {
    meter: Meter,
    demand: Amounts,
    placement: Placement,
    outcome: Outcome,
}

impl Attempt {
    /// Complete several issued calls together when a shared wait establishes
    /// completion for the whole group.
    pub fn merge(&mut self, other: Self) {
        assert!(Arc::ptr_eq(&self.meter.0, &other.meter.0));
        assert_eq!(self.outcome, Outcome::Uncertain);
        assert_eq!(other.outcome, Outcome::Uncertain);
        let mut other = other;
        for kind in ResourceKind::ALL {
            let at = kind as usize;
            self.demand.0[at] += std::mem::take(&mut other.demand.0[at]);
        }
    }

    pub fn finish(mut self, outcome: Outcome) {
        self.outcome = outcome;
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        let mut usage = self.meter.0.usage.lock().expect("scoring meter");
        let totals = match self.outcome {
            Outcome::Completed => &mut usage.completed,
            Outcome::Failed => &mut usage.failed,
            Outcome::Uncertain => &mut usage.uncertain,
        };
        for kind in ResourceKind::ALL {
            totals.0[kind as usize] += self.demand.get(kind);
        }
        let placed = &mut usage.work_by_placement[self.placement.kind()];
        let classified = match self.outcome {
            Outcome::Completed => &mut placed.completed,
            Outcome::Failed => &mut placed.failed,
            Outcome::Uncertain => &mut placed.uncertain,
        };
        *classified += self.demand.get(Work);
    }
}

struct Execution {
    cancellation: Cancellation,
    phase: Phase,
    placement: Placement,
}

thread_local! {
    static STRICT: Cell<Option<Execution>> = const { Cell::new(None) };
}

/// Run one synchronous scorer attempt on this worker. Checked projection
/// calls propagate misses without launching the CPU reference.
pub fn strict_attempt<T>(
    cancellation: &Cancellation,
    phase: Phase,
    placement: Placement,
    run: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<Execution>);
    impl Drop for Restore {
        fn drop(&mut self) {
            STRICT.set(self.0.take());
        }
    }
    let _restore = Restore(STRICT.replace(Some(Execution {
        cancellation: cancellation.clone(),
        phase,
        placement,
    })));
    run()
}

pub(crate) fn checkpoint() -> Result<()> {
    let execution = STRICT.take();
    let result = execution.as_ref().map_or(Ok(()), |execution| {
        execution
            .cancellation
            .check(execution.phase, execution.placement)
    });
    STRICT.set(execution);
    result
}

fn current_execution() -> (Phase, Placement) {
    let execution = STRICT.take();
    let (phase, placement) = execution
        .as_ref()
        .map_or((Phase::Forward, Placement::Cpu), |e| (e.phase, e.placement));
    STRICT.set(execution);
    (phase, placement)
}

pub(crate) fn local_resource(kind: ResourceKind, cause: Cause, requested: u128) -> Error {
    let (phase, placement) = current_execution();
    Resource {
        kind,
        phase,
        placement,
        cause,
        requested,
        available: 0,
        used: 0,
    }
    .into()
}

pub(crate) fn retry_projection(error: Error) -> Result<Error> {
    let execution = STRICT.take();
    let strict = execution.is_some();
    STRICT.set(execution);
    if strict || matches!(error, Error::Allocation(_) | Error::Resource(_)) {
        Err(error)
    } else {
        Ok(error)
    }
}

/// Limits derived by the caller from the admitted scratch and state plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefillGrant {
    pub rows: usize,
    pub logit_bytes: usize,
    pub state_ids: usize,
    pub state_bytes: u128,
}

#[cfg(test)]
#[test]
fn setup_upload_limits_report_charged_usage() -> Result<()> {
    let placement = Placement::Simulated { worker: 0 };
    let copies = [16, 8, 4];
    let demand = Amounts::default()
        .with(UploadCalls, copies.len() as u128)
        .with(UploadBytes, copies.iter().sum());
    let prior = Amounts::default().with(UploadCalls, 1).with(UploadBytes, 8);
    for kind in [UploadCalls, UploadBytes] {
        let required = demand.get(kind);
        for available in [required - 1, required, required + 1] {
            let meter = Meter::new(
                Amounts::default()
                    .with(UploadCalls, u128::MAX)
                    .with(UploadBytes, u128::MAX),
                Cancellation::default(),
            );
            meter
                .reserve(prior, Phase::Setup, placement)?
                .issue(DeviceCall::Upload(8))?
                .finish(Outcome::Failed);
            let competing = meter.reserve(
                Amounts::default().with(kind, meter.remaining(kind) - available),
                Phase::Setup,
                placement,
            )?;
            let setup = meter.reserve(demand, Phase::Setup, placement);
            if available < required {
                let Err(Error::Resource(refusal)) = setup else {
                    panic!("expected a setup resource refusal for {kind:?}");
                };
                assert_eq!(
                    refusal,
                    Resource {
                        kind,
                        phase: Phase::Setup,
                        placement,
                        cause: Cause::Limit,
                        requested: required,
                        available,
                        used: prior.get(kind),
                    }
                );
                assert_eq!(meter.usage().attempted, prior);
                assert_eq!(meter.usage().completed, Amounts::default());
            } else {
                let mut setup = setup?;
                for bytes in copies {
                    setup
                        .issue(DeviceCall::Upload(bytes))?
                        .finish(Outcome::Completed);
                }
                assert_eq!(meter.usage().completed, demand);
                assert_eq!(meter.remaining(kind), available - required);
            }
            drop(competing);
            assert_eq!(meter.usage().held, Amounts::default());
        }
    }
    Ok(())
}

#[test]
fn nested_forward_work_budget() -> Result<()> {
    let placement = Placement::Simulated { worker: 0 };
    let reserve = |meter: &Meter, units| {
        meter.reserve(
            Amounts::default().with(Work, units),
            Phase::Forward,
            placement,
        )
    };
    // Replay the short Metal guard's accounting through its first head.
    // The guard issues three causal positions and the body projections spend
    // 846,976 units before the head submits its own work.
    let run = |meter: &Meter| -> Result<()> {
        let mut guard = reserve(meter, 320)?;
        for _ in 0..3 {
            guard.issue(DeviceCall::Work(1))?.finish(Outcome::Completed);
        }
        reserve(meter, 846_976)?
            .issue(DeviceCall::Work(846_976))?
            .finish(Outcome::Completed);
        reserve(meter, 4_956_160)?
            .issue(DeviceCall::Work(4_956_160))?
            .finish(Outcome::Completed);
        Ok(())
    };

    let measured = Meter::new(
        Amounts::default().with(Work, u128::MAX),
        Cancellation::default(),
    );
    run(&measured)?;
    let usage = measured.usage();
    let need = usage.peak_demand.get(Work);
    let spent = usage.attempted.get(Work);
    assert_eq!(usage.peak_held.get(Work), 4_956_477);
    assert_eq!(need, 5_803_456);
    assert_eq!(spent, 5_803_139);
    for prior in [0, spent] {
        for limit in [need - 1, need, need + 1] {
            let meter = Meter::new(
                Amounts::default().with(Work, prior + limit),
                Cancellation::default(),
            );
            if prior != 0 {
                run(&meter)?;
            }
            if limit < need {
                assert!(matches!(run(&meter), Err(Error::Resource(r))
                    if r.kind == Work && r.cause == Cause::Limit && r.requested == 4_956_160
                        && r.used == prior + 846_979 && r.available == r.requested - 1));
            } else {
                run(&meter)?;
                assert_eq!(meter.usage().completed.get(Work), prior + spent);
            }
            assert_eq!(meter.usage().held, Amounts::default());
        }
    }
    Ok(())
}
