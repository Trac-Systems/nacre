//! Count the backing buffers released when a fixture drops its node.
//! This observes live BlockInput values, including clones in any owned cache.
use crate::node::BlockInput;
use std::cell::Cell;

thread_local! {
    static RELEASED: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn released_by(drop_inputs: impl FnOnce()) -> usize {
    assert!(RELEASED.replace(Some(0)).is_none());
    drop_inputs();
    RELEASED.take().expect("active input measurement")
}

impl Drop for BlockInput {
    fn drop(&mut self) {
        let _ = RELEASED.try_with(|count| {
            if let Some(released) = count.get() {
                let bytes = self.header.capacity()
                    + self.body.capacity()
                    + self.payloads.values().map(Vec::capacity).sum::<usize>();
                count.set(Some(released + bytes));
            }
        });
    }
}

use std::alloc::{GlobalAlloc, Layout};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Default)]
pub(super) struct HeapUsage {
    pub live: i128,
    pub peak: u128,
    pub input_peak: u128,
    pub work_peak: u128,
    input_live: u128,
}

thread_local! {
    static HEAP_USAGE: Cell<Option<HeapUsage>> = const { Cell::new(None) };
    static INPUT_BUFFERS: RefCell<BTreeMap<usize, usize>> = const { RefCell::new(BTreeMap::new()) };
    static RAW_BUFFER: Cell<bool> = const { Cell::new(false) };
}

pub(in crate::node) fn raw_buffer<T>(make: impl FnOnce() -> T) -> T {
    struct Clear(bool);
    impl Drop for Clear {
        fn drop(&mut self) {
            RAW_BUFFER.set(self.0);
        }
    }

    let _clear = Clear(RAW_BUFFER.replace(true));
    make()
}

impl Clone for BlockInput {
    fn clone(&self) -> Self {
        Self {
            header: raw_buffer(|| self.header.clone()),
            body: raw_buffer(|| self.body.clone()),
            payloads: self
                .payloads
                .iter()
                .map(|(&digest, raw)| (digest, raw_buffer(|| raw.clone())))
                .collect(),
        }
    }
}

struct MeasuredAllocator;

impl MeasuredAllocator {
    fn record(before: (*mut u8, usize), after: (*mut u8, usize)) {
        let _ = HEAP_USAGE.try_with(|cell| {
            let Some(mut usage) = cell.take() else {
                return;
            };
            // Disable observation while updating the observer's own map.
            let (before_pointer, before_size) = before;
            let (after_pointer, after_size) = after;
            let _ = INPUT_BUFFERS.try_with(|buffers| {
                let mut buffers = buffers.borrow_mut();
                let previous = buffers.remove(&(before_pointer as usize));
                if let Some(size) = previous {
                    usage.input_live -= size as u128;
                }
                if !after_pointer.is_null()
                    && (previous.is_some() || RAW_BUFFER.try_with(Cell::get).unwrap_or(false))
                {
                    buffers.insert(after_pointer as usize, after_size);
                    usage.input_live += after_size as u128;
                }
            });
            usage.live += after_size as i128 - before_size as i128;
            usage.peak = usage.peak.max(usage.live.max(0) as u128);
            usage.input_peak = usage.input_peak.max(usage.input_live);
            let work = usage.live - usage.input_live as i128;
            usage.work_peak = usage.work_peak.max(work.max(0) as u128);
            cell.set(Some(usage));
        });
    }
}

// One instrumented allocator per test executable. Forward the original
// Layout and pointer to the scoring allowance's counting allocator, which
// keeps its own accounting. The observer disables itself for its own map
// operations.
static COUNTING: nacre_host::alloc::CountingAllocator = nacre_host::alloc::CountingAllocator;

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for MeasuredAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { COUNTING.alloc(layout) };
        if !pointer.is_null() {
            Self::record((std::ptr::null_mut(), 0), (pointer, layout.size()));
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { COUNTING.alloc_zeroed(layout) };
        if !pointer.is_null() {
            Self::record((std::ptr::null_mut(), 0), (pointer, layout.size()));
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        Self::record((pointer, layout.size()), (std::ptr::null_mut(), 0));
        unsafe { COUNTING.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, bytes: usize) -> *mut u8 {
        let result = unsafe { COUNTING.realloc(pointer, layout, bytes) };
        if !result.is_null() {
            Self::record((pointer, layout.size()), (result, bytes));
        }
        result
    }
}

#[global_allocator]
static ALLOCATOR: MeasuredAllocator = MeasuredAllocator;

pub(super) fn observed_peak() -> u128 {
    HEAP_USAGE.get().map_or(0, |usage| usage.peak)
}

pub(super) fn measure_heap<T>(run: impl FnOnce() -> T) -> (T, HeapUsage) {
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            HEAP_USAGE.set(None);
            INPUT_BUFFERS.with(|buffers| buffers.borrow_mut().clear());
        }
    }

    assert!(HEAP_USAGE.replace(Some(HeapUsage::default())).is_none());
    let _clear = Clear;
    let result = run();
    (
        result,
        HEAP_USAGE.get().expect("active allocation measurement"),
    )
}
