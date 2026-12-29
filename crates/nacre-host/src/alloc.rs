//! Live heap accounting for operations using the process global allocator.
#![allow(unsafe_code)]

use std::{
    alloc::{GlobalAlloc, Layout},
    cell::{Cell, RefCell},
    collections::TryReserveError,
    ptr::{self, null},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::Relaxed},
    },
};

thread_local! {
    static ATTACHED: RefCell<Option<Arc<Frame>>> = const { RefCell::new(None) };
    static FALLIBLE: Cell<bool> = const { Cell::new(false) };
    static REFUSAL: Cell<Option<LimitRefusal>> = const { Cell::new(None) };
    static PREPARED: Cell<Option<Prepared>> = const { Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    static NATIVE_ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

/// Native backing bytes to plan for a naturally aligned collection. Include
/// the ownership prefix used by the counting allocator even when the process
/// uses the system allocator directly.
pub fn collection_bytes<T>(capacity: usize) -> Option<u128> {
    layout_bytes(Layout::array::<T>(capacity).ok()?)
}

/// Account for a single allocation with the supplied payload layout.
pub fn layout_bytes(layout: Layout) -> Option<u128> {
    if layout.size() == 0 {
        return Some(0);
    }
    let (block, _) = backing(layout)?;
    Some(native::usable_bound(block).map_or_else(|| chunk_bound(block), |size| size as u128))
}

/// Usable bytes to plan for one backing block on hosts whose native API only
/// exposes the usable size of an allocated block.
fn chunk_bound(block: Layout) -> u128 {
    // Allow for the allocator's natural alignment and a minimum split chunk
    // in addition to the ownership prefix.
    let alignment = (2 * size_of::<usize>()).max(block.align()) as u128;
    let padded = block.size() as u128 + 3 * alignment - 1;
    // Large allocations can have their own mapping. Include the native
    // page rounding as well as the chunk header and alignment padding.
    let page = allocation_page_size();
    if padded >= page {
        padded.div_ceil(page) * page
    } else {
        padded
    }
}

fn allocation_page_size() -> u128 {
    static PAGE: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        #[cfg(unix)]
        {
            unsafe extern "C" {
                fn getpagesize() -> std::ffi::c_int;
            }
            // SAFETY: this query takes no arguments and accesses no caller memory.
            u128::try_from(unsafe { getpagesize() })
                .ok()
                .filter(|size| *size > 0)
                .unwrap_or(1)
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
            let mut info = SYSTEM_INFO::default();
            // SAFETY: the initialized value has the layout required by GetSystemInfo.
            unsafe { GetSystemInfo(&mut info) };
            u128::from(info.dwPageSize.max(1))
        }
        #[cfg(not(any(unix, windows)))]
        {
            1
        }
    })
}

/// Whether the native allocator exposes usable sizes on this host.
pub const SUPPORTED: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows,
));

/// Whether `CountingAllocator` is the process global allocator. Scopes only
/// observe and enforce allocations made through it. A library linked into a
/// binary with another global allocator sees `false` and its fallible scope
/// calls return `AllocationError::Unmeasured`.
pub fn installed() -> bool {
    const UNKNOWN: u8 = 0;
    const PRESENT: u8 = 1;
    const ABSENT: u8 = 2;
    static STATE: AtomicU8 = AtomicU8::new(UNKNOWN);
    match STATE.load(Relaxed) {
        PRESENT => return true,
        ABSENT => return false,
        _ => {}
    }
    // Observe one ordinary allocation in a private scope. Allocations made
    // here are never refused, including inside an enclosing fallible call.
    let present = allocation_mode(false, || {
        let probe = Scope::new(usize::MAX);
        {
            let _attachment = probe.attach();
            drop(std::hint::black_box(Box::new(0_u8)));
        }
        probe.peak() != 0
    });
    STATE.store(if present { PRESENT } else { ABSENT }, Relaxed);
    present
}

/// Run work with no scope attached to the current thread. Use this for
/// storage owned by the process rather than by the attached operation.
pub fn unattributed<T>(work: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<Frame>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            let _ = ATTACHED.try_with(|slot| drop(slot.replace(previous)));
        }
    }

    let _restore = Restore(ATTACHED.take());
    allocation_mode(false, work)
}

/// A separately measured operation. Clone and enter this scope at worker entry
/// to charge all participating threads to the same counters.
#[derive(Clone)]
pub struct Scope(Arc<Counters>);

impl Scope {
    pub fn new(limit: usize) -> Self {
        Self(Arc::new(Counters {
            limit,
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        }))
    }

    /// Attribute allocations on the current thread for the call's duration.
    /// Ownership follows an allocation if it is freed on a different thread
    /// or after this call returns.
    pub fn run<T>(&self, work: impl FnOnce() -> T) -> T {
        let _attachment = self.attach();
        work()
    }

    /// Run a fallible allocation against this scope. The callback must use
    /// allocation APIs that can handle an allocator refusal, such as
    /// `Vec::try_reserve_exact`. Infallible allocation APIs can abort.
    /// Without `CountingAllocator` as the global allocator the callback does
    /// not run and the result is `AllocationError::Unmeasured`.
    pub fn try_allocate<T, E>(
        &self,
        work: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, AllocationError<E>> {
        if !installed() {
            return Err(AllocationError::Unmeasured);
        }
        struct Restore(Option<LimitRefusal>);
        impl Drop for Restore {
            fn drop(&mut self) {
                REFUSAL.set(self.0);
            }
        }

        let _attachment =
            (current() != Arc::as_ptr(&self.0)).then(|| allocation_mode(false, || self.attach()));
        let _restore = Restore(REFUSAL.take());
        let result = allocation_mode(true, work);
        match REFUSAL.take() {
            Some(limit) => Err(AllocationError::Limit(limit)),
            None => result.map_err(AllocationError::Failed),
        }
    }

    /// Admit one block for a callback whose allocation API is infallible
    /// and requests the specified nonempty layout from the global allocator.
    /// The callback owns the block once it makes that request. A callback
    /// that requests a different layout, or never takes the admitted block,
    /// returns `AllocationError::LayoutMismatch` and its output is dropped.
    pub fn try_allocate_layout<T, E>(
        &self,
        layout: Layout,
        work: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, AllocationError<E>> {
        if !installed() {
            return Err(AllocationError::Unmeasured);
        }
        if layout.size() == 0 {
            return Err(AllocationError::LayoutMismatch);
        }
        let _attachment =
            (current() != Arc::as_ptr(&self.0)).then(|| allocation_mode(false, || self.attach()));
        let base = self.try_allocate(|| {
            let pointer = unsafe { allocate(layout, current(), false) };
            ptr::NonNull::new(pointer)
                .map(ptr::NonNull::as_ptr)
                .ok_or(())
        });
        let pointer = match base {
            Ok(pointer) => pointer,
            Err(AllocationError::Limit(limit)) => return Err(AllocationError::Limit(limit)),
            Err(_) => return Err(AllocationError::Unavailable),
        };
        struct Restore(Option<Prepared>);
        impl Drop for Restore {
            fn drop(&mut self) {
                if let Some(prepared) = PREPARED.replace(self.0)
                    && !prepared.pointer.is_null()
                {
                    unsafe { CountingAllocator.dealloc(prepared.pointer, prepared.layout) };
                }
            }
        }

        let _restore = Restore(PREPARED.replace(Some(Prepared {
            pointer,
            layout,
            mismatch: false,
        })));
        let output = allocation_mode(false, work);
        // The admitted block must have become the callback's allocation.
        // An untouched block is still private and is released by `Restore`.
        if PREPARED
            .get()
            .is_some_and(|prepared| prepared.mismatch || !prepared.pointer.is_null())
        {
            drop(output);
            return Err(AllocationError::LayoutMismatch);
        }
        output.map_err(AllocationError::Failed)
    }

    /// Attach to the current thread until the returned guard is dropped.
    /// Use this when an existing reservation owns the measurement lifetime.
    /// A guard dropped on a different thread also closes the attachment.
    pub fn attach(&self) -> Attachment {
        let previous = ATTACHED.with_borrow(|slot| Frame::active(slot.as_ref()).cloned());
        let frame = Arc::new(Frame {
            scope: self.clone(),
            active: AtomicBool::new(true),
            previous,
        });
        ATTACHED.replace(Some(Arc::clone(&frame)));
        Attachment(frame)
    }

    pub fn live(&self) -> usize {
        self.0.live.load(Relaxed)
    }

    pub fn peak(&self) -> usize {
        self.0.peak.load(Relaxed)
    }

    pub fn limit(&self) -> usize {
        self.0.limit
    }
}

struct Frame {
    scope: Scope,
    active: AtomicBool,
    previous: Option<Arc<Self>>,
}

impl Frame {
    fn active(mut frame: Option<&Arc<Self>>) -> Option<&Arc<Self>> {
        while let Some(current) = frame {
            if current.active.load(Relaxed) {
                return frame;
            }
            frame = current.previous.as_ref();
        }
        None
    }
}

/// Keeps a scope attached to the thread that opened it.
#[must_use]
pub struct Attachment(Arc<Frame>);

impl Drop for Attachment {
    fn drop(&mut self) {
        self.0.active.store(false, Relaxed);
        let _ = ATTACHED.try_with(|slot| {
            let previous = Frame::active(slot.borrow().as_ref()).cloned();
            drop(slot.replace(previous));
        });
    }
}

/// Reserve a vector buffer under the current scope's limit. The allocator
/// checks the minimum demand up front and reconciles the native usable size
/// before the buffer is returned. Outside a scope this behaves like Vec's
/// ordinary fallible reservation.
pub fn try_reserve_exact<T>(values: &mut Vec<T>, additional: usize) -> Result<(), TryReserveError> {
    allocation_mode(true, || values.try_reserve_exact(additional))
}

fn allocation_mode<T>(fallible: bool, work: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            FALLIBLE.set(self.0);
        }
    }

    let _restore = Restore(FALLIBLE.replace(fallible));
    work()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LimitRefusal {
    pub requested: usize,
    pub available: usize,
    pub used: usize,
}

#[derive(Debug)]
pub enum AllocationError<E> {
    Limit(LimitRefusal),
    Failed(E),
    Unavailable,
    LayoutMismatch,
    /// `CountingAllocator` is not the process global allocator, so this
    /// scope can neither measure nor enforce the allocation.
    Unmeasured,
}

#[derive(Clone, Copy)]
struct Prepared {
    pointer: *mut u8,
    layout: Layout,
    mismatch: bool,
}

struct Counters {
    limit: usize,
    live: AtomicUsize,
    peak: AtomicUsize,
}

impl Counters {
    fn next(&self, live: usize, bytes: usize, enforce: bool) -> Option<usize> {
        live.checked_add(bytes)
            .filter(|&total| !enforce || total <= self.limit)
    }

    fn reserve(&self, bytes: usize, enforce: bool) -> Result<usize, usize> {
        self.live
            .try_update(Relaxed, Relaxed, |live| self.next(live, bytes, enforce))
    }

    fn record_peak(&self, live: usize) {
        if live > self.peak.load(Relaxed) {
            self.peak.fetch_max(live, Relaxed);
        }
    }

    fn charge(&self, bytes: usize, enforce: bool) -> bool {
        self.reserve(bytes, enforce).is_ok_and(|previous| {
            self.record_peak(previous + bytes);
            true
        })
    }

    fn release(&self, bytes: usize) {
        if self
            .live
            .try_update(Relaxed, Relaxed, |live| live.checked_sub(bytes))
            .is_err()
        {
            std::process::abort();
        }
    }

    fn refuse(&self, requested: usize, used: usize) {
        let _ = REFUSAL.try_with(|refusal| {
            refusal.set(Some(LimitRefusal {
                requested,
                available: self.limit.saturating_sub(used),
                used,
            }));
        });
    }
}

/// A global allocator that measures at least the full usable size of each
/// backing block in an active scope. Ordinary allocations are observed even if they exceed
/// the scope limit, since refusal at an infallible Rust caller aborts the
/// process. Fallible reservations can opt in to enforcement.
pub struct CountingAllocator;

fn backing(layout: Layout) -> Option<(Layout, usize)> {
    Layout::new::<*const Counters>().extend(layout).ok()
}

fn current() -> *const Counters {
    ATTACHED
        .try_with(|slot| {
            Frame::active(slot.borrow().as_ref())
                .map_or(null(), |frame| Arc::as_ptr(&frame.scope.0))
        })
        .unwrap_or(null())
}

unsafe fn allocate(layout: Layout, owner: *const Counters, zeroed: bool) -> *mut u8 {
    let Some((block, offset)) = backing(layout) else {
        return ptr::null_mut();
    };
    // A non-null owner is kept alive by the current Scope or the old block
    // during reallocation. The new block acquires its own strong reference.
    let counter = unsafe { owner.as_ref() };
    let enforce = FALLIBLE.try_with(Cell::get).unwrap_or_default() && current() == owner;
    let base = match counter {
        Some(counter) if enforce => unsafe { allocate_reserved(counter, block, zeroed) },
        _ => unsafe { native::allocate(block, None, zeroed) },
    };
    if !base.is_null() {
        if let Some(counter) = counter {
            if !enforce && !counter.charge(unsafe { native::usable(base, block) }, false) {
                unsafe { native::free(base, block) };
                return ptr::null_mut();
            }
            unsafe { Arc::increment_strong_count(owner) };
        }
        unsafe {
            base.cast::<*const Counters>().write(owner);
            return base.add(offset);
        }
    }
    base
}

fn take_prepared(layout: Layout, zeroed: bool) -> Option<*mut u8> {
    PREPARED
        .try_with(|slot| {
            let mut prepared = slot.get()?;
            if prepared.pointer.is_null() || prepared.layout != layout {
                prepared.mismatch = true;
                slot.set(Some(prepared));
                return None;
            }
            let pointer = std::mem::replace(&mut prepared.pointer, ptr::null_mut());
            slot.set(Some(prepared));
            if zeroed {
                unsafe { pointer.write_bytes(0, layout.size()) };
            }
            Some(pointer)
        })
        .unwrap_or(None)
}

unsafe fn allocate_reserved(counter: &Counters, block: Layout, zeroed: bool) -> *mut u8 {
    let bound = native::usable_bound(block);
    let held = bound.unwrap_or(block.size());
    let previous = match counter.reserve(held, true) {
        Ok(previous) => previous,
        Err(used) => {
            counter.refuse(held, used);
            return ptr::null_mut();
        }
    };
    #[cfg(test)]
    NATIVE_ALLOCATIONS.with(|count| count.set(count.get().wrapping_add(1)));
    let base = unsafe { native::allocate(block, bound, zeroed) };
    if base.is_null() {
        counter.release(held);
        return base;
    }
    let bytes = unsafe { native::usable(base, block) };
    let live = if bytes <= held {
        counter.release(held - bytes);
        previous + bytes
    } else {
        // Without a native bound, the block stays private until its actual
        // usable bytes have been admitted.
        match counter.reserve(bytes - held, true) {
            Ok(used) => used + (bytes - held),
            Err(used) => {
                unsafe { native::free(base, block) };
                counter.release(held);
                counter.refuse(bytes, used - held);
                return ptr::null_mut();
            }
        }
    };
    counter.record_peak(live);
    base
}

// The base pointer and backing layout are recovered using the same prefix
// layout on every path. All user storage has the requested alignment.
//
// Each entry point stays out of line. The compiler treats the global
// allocator's calls as allocation functions that return a fresh object of
// exactly the requested size. Inlined into a caller by link-time
// optimization, the owner prefix below the returned pointer lies outside
// that object, and a release build read a wrong owner and aborted.
unsafe impl GlobalAlloc for CountingAllocator {
    #[inline(never)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        take_prepared(layout, false)
            .unwrap_or_else(|| unsafe { allocate(layout, current(), false) })
    }

    #[inline(never)]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        take_prepared(layout, true).unwrap_or_else(|| unsafe { allocate(layout, current(), true) })
    }

    #[inline(never)]
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        let Some((block, offset)) = backing(layout) else {
            // A successful allocation always has a valid backing layout.
            std::process::abort();
        };
        let base = unsafe { pointer.sub(offset) };
        let owner = unsafe { base.cast::<*const Counters>().read() };
        if let Some(counter) = unsafe { owner.as_ref() } {
            let bytes = unsafe { native::usable(base, block) };
            unsafe { native::free(base, block) };
            counter.release(bytes);
            unsafe { Arc::decrement_strong_count(owner) };
        } else {
            unsafe { native::free(base, block) };
        }
    }

    #[inline(never)]
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let Some((block, offset)) = backing(layout) else {
            std::process::abort();
        };
        let Ok(next) = Layout::from_size_align(size, layout.align()) else {
            return ptr::null_mut();
        };
        let base = unsafe { pointer.sub(offset) };
        let original_owner = unsafe { base.cast::<*const Counters>().read() };
        let active = current();
        let owner = if active.is_null() {
            original_owner
        } else {
            active
        };
        if owner.is_null() {
            let Some((next_block, _)) = backing(next) else {
                return ptr::null_mut();
            };
            let next_base = unsafe { native::reallocate(base, block, next_block.size()) };
            return if next_base.is_null() {
                next_base
            } else {
                unsafe { next_base.add(offset) }
            };
        }

        // Charge the replacement where it is allocated. The old block and
        // its charge remain live until the replacement succeeds.
        let next_pointer = unsafe { allocate(next, owner, false) };
        if !next_pointer.is_null() {
            unsafe {
                ptr::copy_nonoverlapping(pointer, next_pointer, layout.size().min(size));
                self.dealloc(pointer, layout);
            }
        }
        next_pointer
    }
}

#[cfg(not(windows))]
mod native {
    use super::*;
    use std::alloc::System;

    #[cfg(target_os = "macos")]
    pub(super) fn usable_bound(layout: Layout) -> Option<usize> {
        // Darwin's System uses malloc/calloc for naturally aligned layouts.
        // Aligned allocations use posix_memalign, outside that size query.
        if layout.align() <= 16 && layout.align() <= layout.size() {
            let size = unsafe { libc::malloc_good_size(layout.size()) };
            return (size >= layout.size()).then_some(size);
        }
        None
    }

    /// The most usable bytes 64-bit glibc gives one block of this layout.
    /// These hosts only report the usable size of an allocated block, so
    /// this bound is admitted and charged instead and equal layouts cost the
    /// same whatever the heap held before (see `usable`).
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    pub(super) fn usable_bound(layout: Layout) -> Option<usize> {
        const WORD: usize = size_of::<usize>();
        const ALIGN: usize = 2 * WORD;
        const MINIMUM: usize = 4 * WORD;
        // glibc's initial M_MMAP_THRESHOLD; its dynamic threshold only rises.
        const MMAP_THRESHOLD: usize = 128 * 1024;
        let chunk = |bytes: usize| {
            bytes
                .checked_add(WORD + ALIGN - 1)
                .map(|bytes| (bytes & !(ALIGN - 1)).max(MINIMUM))
        };
        let request = chunk(layout.size())?;
        let aligned = layout.align() > ALIGN;
        // A reused heap chunk keeps a remainder too small to split. An aligned
        // chunk is trimmed to at most a minimum chunk past the request.
        let slack = if aligned { MINIMUM } else { MINIMUM - ALIGN };
        let heap = request.checked_add(slack - WORD)?;
        // An aligned request is served from an over-allocation that can find
        // an aligned start.
        let served = if aligned {
            chunk(request.checked_add(layout.align())?.checked_add(MINIMUM)?)?
        } else {
            request
        };
        if served < MMAP_THRESHOLD {
            return Some(heap);
        }
        // From the threshold up a block can get its own pages, untrimmed.
        let page = usize::try_from(super::allocation_page_size()).ok()?;
        let mapped = served.checked_add(WORD)?.checked_next_multiple_of(page)? - 2 * WORD;
        Some(heap.max(mapped))
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
    )))]
    pub(super) fn usable_bound(_: Layout) -> Option<usize> {
        None
    }

    pub(super) unsafe fn allocate(layout: Layout, bound: Option<usize>, zeroed: bool) -> *mut u8 {
        // Request the whole admitted class. Darwin can sometimes fit the raw
        // request in a smaller block, which would otherwise let subsequent
        // admissions depend on the zone's allocation history.
        #[cfg(target_os = "macos")]
        if let Some(size) = bound {
            return if zeroed {
                unsafe { libc::calloc(1, size) }.cast()
            } else {
                unsafe { libc::malloc(size) }.cast()
            };
        }
        let _ = bound;
        if zeroed {
            unsafe { System.alloc_zeroed(layout) }
        } else {
            unsafe { System.alloc(layout) }
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) unsafe fn free(base: *mut u8, _: Layout) {
        // Darwin's System and the class-sized path both use the same libc
        // malloc family, including posix_memalign for aligned allocations.
        unsafe { libc::free(base.cast()) };
    }

    #[cfg(not(target_os = "macos"))]
    pub(super) unsafe fn free(base: *mut u8, layout: Layout) {
        unsafe { System.dealloc(base, layout) };
    }

    pub(super) unsafe fn reallocate(base: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        unsafe { System.realloc(base, layout, size) }
    }

    #[cfg(target_os = "macos")]
    pub(super) unsafe fn usable(base: *mut u8, _: Layout) -> usize {
        unsafe { libc::malloc_size(base.cast()) }
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    pub(super) unsafe fn usable(base: *mut u8, layout: Layout) -> usize {
        unsafe extern "C" {
            fn malloc_usable_size(base: *mut std::ffi::c_void) -> usize;
        }
        // glibc reports the chunk that served the request, which depends on
        // the heap's history: a reused chunk can keep an unsplit remainder,
        // aligned requests keep varying slack, and the dynamic mmap threshold
        // decides whether a large block gets its own pages. Charge the
        // layout's bound, and the reported size only where it is larger (a
        // fallback mapping, a lowered mmap threshold or another allocator),
        // so a block is never charged less than it holds.
        let reported = unsafe { malloc_usable_size(base.cast()) };
        usable_bound(layout).map_or(reported, |bound| bound.max(reported))
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
    )))]
    pub(super) unsafe fn usable(_: *mut u8, layout: Layout) -> usize {
        layout.size()
    }
}

#[cfg(windows)]
mod native {
    use super::*;
    use std::ffi::c_void;

    // Use the system CRT's allocator with its matching size and free calls.
    // Microsoft's CRT guarantees 16-byte alignment on 64-bit Windows and
    // 8-byte alignment on 32-bit Windows for malloc/calloc/realloc.
    const CRT_ALIGN: usize = 2 * size_of::<usize>();

    pub(super) fn usable_bound(_: Layout) -> Option<usize> {
        // The CRT reports usable size only for an allocated pointer.
        None
    }

    unsafe extern "C" {
        fn malloc(bytes: usize) -> *mut c_void;
        fn calloc(count: usize, bytes: usize) -> *mut c_void;
        #[link_name = "free"]
        fn crt_free(base: *mut c_void);
        fn realloc(base: *mut c_void, bytes: usize) -> *mut c_void;
        fn _msize(base: *mut c_void) -> usize;
        fn _aligned_malloc(bytes: usize, alignment: usize) -> *mut c_void;
        fn _aligned_realloc(base: *mut c_void, bytes: usize, alignment: usize) -> *mut c_void;
        fn _aligned_free(base: *mut c_void);
        fn _aligned_msize(base: *mut c_void, alignment: usize, offset: usize) -> usize;
    }

    pub(super) unsafe fn allocate(layout: Layout, _: Option<usize>, zeroed: bool) -> *mut u8 {
        if layout.align() > CRT_ALIGN {
            let base: *mut u8 = unsafe { _aligned_malloc(layout.size(), layout.align()) }.cast();
            if zeroed && !base.is_null() {
                unsafe { base.write_bytes(0, layout.size()) };
            }
            base
        } else if zeroed {
            unsafe { calloc(1, layout.size()) }.cast()
        } else {
            unsafe { malloc(layout.size()) }.cast()
        }
    }

    pub(super) unsafe fn free(base: *mut u8, layout: Layout) {
        if layout.align() > CRT_ALIGN {
            unsafe { _aligned_free(base.cast()) };
        } else {
            unsafe { crt_free(base.cast()) };
        }
    }

    pub(super) unsafe fn reallocate(base: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if layout.align() > CRT_ALIGN {
            unsafe { _aligned_realloc(base.cast(), size, layout.align()) }.cast()
        } else {
            unsafe { realloc(base.cast(), size) }.cast()
        }
    }

    pub(super) unsafe fn usable(base: *mut u8, layout: Layout) -> usize {
        if layout.align() > CRT_ALIGN {
            unsafe { _aligned_msize(base.cast(), layout.align(), 0) }
        } else {
            unsafe { _msize(base.cast()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{alloc::System, hint::black_box, sync::Barrier, thread, time::Instant};

    #[global_allocator]
    static ALLOCATOR: CountingAllocator = CountingAllocator;

    #[test]
    fn pilot_measured_allocation_callback() {
        let layout = Layout::array::<u32>(113).unwrap();
        let (block, _) = backing(layout).unwrap();
        let allocate = || {
            let mut values = Vec::<u32>::new();
            values.try_reserve_exact(113)?;
            values.resize(113, 9);
            Ok::<_, TryReserveError>(values)
        };
        let meter = Scope::new(usize::MAX);
        assert_eq!(meter.try_allocate(allocate).unwrap(), [9; 113]);
        let native = meter.peak();
        let minimum = native::usable_bound(block).unwrap_or(block.size());
        assert_eq!(meter.live(), 0);
        let short = Scope::new(minimum - 1);
        let native_allocations = NATIVE_ALLOCATIONS.get();
        assert!(matches!(
            short.try_allocate(allocate),
            Err(AllocationError::Limit(LimitRefusal {
                requested,
                available,
                used: 0,
            })) if requested == minimum && available == minimum - 1
        ));
        assert_eq!(NATIVE_ALLOCATIONS.get(), native_allocations);
        assert_eq!((short.live(), short.peak()), (0, 0));
        if native::usable_bound(block).is_some() {
            assert_eq!(native, minimum);
            for limit in [native, native + 1] {
                let scope = Scope::new(limit);
                let values = scope.try_allocate(allocate).unwrap();
                assert_eq!(values, [9; 113]);
                assert_eq!(scope.live(), native);
                drop(values);
                assert_eq!(scope.live(), 0);
            }
        }

        let run = |scope: &Scope| {
            scope.try_allocate_layout(Layout::new::<[u32; 113]>(), || {
                Ok::<_, ()>(Box::new(black_box([9; 113])))
            })
        };
        assert!(matches!(run(&short), Err(AllocationError::Limit(_))));
        let owned = run(&meter).unwrap();
        assert_eq!(*owned, [9; 113]);
        assert!(meter.live() >= block.size());
        drop(owned);
        assert_eq!(meter.live(), 0);
        assert!(matches!(
            meter.try_allocate_layout(layout, || Ok::<_, ()>(black_box(Box::new(3_u8)))),
            Err(AllocationError::LayoutMismatch)
        ));
        assert_eq!(meter.live(), 0);
        assert!(matches!(
            short.try_allocate(|| {
                meter.try_allocate(allocate).unwrap();
                Err::<(), _>("caller refused")
            }),
            Err(AllocationError::Failed("caller refused"))
        ));
        assert_eq!(short.live(), 0);
        assert_eq!(meter.live(), 0);
        println!(
            "Allocation callback used {native} backing bytes for {} requested bytes",
            layout.size()
        );
    }

    #[test]
    fn pilot_measured_live_allocation() {
        let slab = Layout::from_size_align(4 * 154_880, 64).unwrap();
        let scope = Scope::new(usize::MAX);
        scope.run(|| unsafe {
            let buffer = ALLOCATOR.alloc_zeroed(slab);
            assert!(!buffer.is_null());
            assert!(buffer.addr().is_multiple_of(slab.align()));
            assert_eq!(buffer.read(), 0);
            assert_eq!(buffer.add(slab.size() - 1).read(), 0);
            let (block, offset) = backing(slab).unwrap();
            let usable = native::usable(buffer.sub(offset), block);
            assert!(usable >= block.size());
            assert_eq!(scope.live(), usable);
            assert_eq!(scope.peak(), usable);
            ALLOCATOR.dealloc(buffer, slab);
        });
        assert_eq!(scope.live(), 0);

        let allocate = || -> Result<_, TryReserveError> {
            let mut rows = Vec::<u32>::new();
            for count in [21, 33, 65, 123] {
                try_reserve_exact(&mut rows, count)?;
                rows.resize(count, count as u32);
            }
            Ok(rows)
        };
        let meter = Scope::new(usize::MAX);
        let expected = meter.run(allocate).unwrap();
        let demand = meter.peak();
        assert!(demand > meter.live());
        for limit in [demand - 1, demand, demand + 1] {
            let scope = Scope::new(limit);
            let result = scope.run(allocate);
            if limit < demand {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap(), expected);
                assert_eq!(scope.peak(), demand);
            }
            assert!(scope.peak() <= limit);
            assert_eq!(scope.live(), 0);
        }
        let tiny = Scope::new(0);
        tiny.run(|| {
            let mut values = Vec::<u8>::new();
            try_reserve_exact(&mut values, 0).unwrap();
            assert!(try_reserve_exact(&mut values, 1).is_err());
        });
        assert_eq!(tiny.peak(), 0);

        // A failed growth leaves the old allocation and its contents live.
        let scope = Scope::new(demand);
        scope.run(|| {
            let mut values = allocate().unwrap();
            assert!(try_reserve_exact(&mut values, demand).is_err());
            assert_eq!(values, expected);
        });
        assert_eq!(scope.live(), 0);
        drop(expected);
        assert_eq!(meter.live(), 0);

        let scope = Scope::new(usize::MAX);
        let barrier = Barrier::new(3);
        thread::scope(|threads| {
            let mut handles = Vec::new();
            for _ in 0..2 {
                handles.push(threads.spawn(|| {
                    let mut bytes = scope.run(|| {
                        let mut bytes = Vec::<u8>::new();
                        try_reserve_exact(&mut bytes, 79).unwrap();
                        bytes
                    });
                    let (layout, offset) =
                        backing(Layout::array::<u8>(bytes.capacity()).unwrap()).unwrap();
                    // This test uses CountingAllocator as the global allocator.
                    let usable = unsafe { native::usable(bytes.as_mut_ptr().sub(offset), layout) };
                    barrier.wait();
                    barrier.wait();
                    (bytes, usable)
                }));
            }
            barrier.wait();
            let live = scope.live();
            barrier.wait();
            assert!(live >= 2 * 79);
            assert_eq!(scope.peak(), live);
            let (first, first_charge) = handles.pop().unwrap().join().unwrap();
            drop(first);
            let (second, second_charge) = handles.pop().unwrap().join().unwrap();
            assert_eq!(live, first_charge + second_charge);
            assert_eq!(scope.live(), second_charge);
            drop(second);
            assert_eq!(scope.live(), 0);
        });

        let mut transferred = meter.run(allocate).unwrap();
        let old_charge = meter.live();
        tiny.run(|| assert!(try_reserve_exact(&mut transferred, demand).is_err()));
        assert_eq!(meter.live(), old_charge);
        scope.run(|| try_reserve_exact(&mut transferred, demand).unwrap());
        assert_eq!(meter.live(), 0);
        assert!(scope.live() >= demand);
        drop(transferred);
        assert_eq!(scope.live(), 0);

        let nested = Scope::new(usize::MAX);
        scope.run(|| {
            let outer = black_box(Box::new(1_u8));
            let inner = nested.attach();
            let live = scope.live();
            let transferred = black_box(Box::new(2_u8));
            assert_eq!(scope.live(), live);
            assert!(nested.live() > 0);
            drop(transferred);
            assert_eq!(nested.live(), 0);
            drop(inner);
            drop(outer);
        });
        assert_eq!(scope.live(), 0);

        let barrier = Barrier::new(2);
        thread::scope(|children| {
            let outer = scope.attach();
            let inner = nested.attach();
            drop(outer);
            let block = black_box(Box::new(3_u8));
            let handle = children.spawn(|| {
                barrier.wait();
                drop(inner);
            });
            barrier.wait();
            handle.join().unwrap();
            let before = nested.live();
            let outside = black_box(Box::new(4_u8));
            assert_eq!(nested.live(), before);
            drop(outside);
            drop(block);
        });
        let artificial = Counters {
            limit: usize::MAX,
            live: AtomicUsize::new(usize::MAX - 1),
            peak: AtomicUsize::new(0),
        };
        assert!(artificial.charge(0, true));
        assert!(artificial.charge(1, true));
        assert!(!artificial.charge(2, false));
        assert_eq!(artificial.peak.load(Relaxed), usize::MAX);

        fn time(allocator: &impl GlobalAlloc, slab: Layout) -> u128 {
            let start = Instant::now();
            for _ in 0..10_000 {
                unsafe {
                    let buffer = black_box(allocator.alloc(slab));
                    assert!(!buffer.is_null());
                    buffer.write_volatile(1);
                    buffer.add(slab.size() - 1).write_volatile(2);
                    allocator.dealloc(black_box(buffer), slab);
                }
            }
            start.elapsed().as_nanos()
        }

        // Alternate the order after warming both sizes. Timing is evidence
        // about this host and is intentionally independent of pass/fail.
        let _ = time(&System, slab);
        let _ = scope.run(|| time(&ALLOCATOR, slab));
        let mut baseline = [0; 5];
        let mut unscoped = [0; 5];
        let mut measured = [0; 5];
        for i in 0..5 {
            if i % 2 == 0 {
                baseline[i] = time(&System, slab);
                unscoped[i] = time(&ALLOCATOR, slab);
                measured[i] = scope.run(|| time(&ALLOCATOR, slab));
            } else {
                measured[i] = scope.run(|| time(&ALLOCATOR, slab));
                unscoped[i] = time(&ALLOCATOR, slab);
                baseline[i] = time(&System, slab);
            }
        }
        baseline.sort_unstable();
        unscoped.sort_unstable();
        measured.sort_unstable();
        assert_eq!(scope.live(), 0);
        println!(
            "{}-byte logit slab, {} usable bytes, 10000 allocations median ns: System {}, unscoped {}, measured {}; grow peak {demand}",
            slab.size(),
            scope.peak(),
            baseline[2],
            unscoped[2],
            measured[2],
        );
    }
}
