use std::{
    alloc::{GlobalAlloc, Layout},
    cell::Cell,
};

use nacre_host::alloc::CountingAllocator;

struct Probe;

#[global_allocator]
static ALLOCATOR: Probe = Probe;

#[derive(Clone, Copy, Default)]
struct Usage {
    live: usize,
    peak: usize,
    invalid: bool,
}

thread_local! {
    static USAGE: Cell<Option<Usage>> = const { Cell::new(None) };
}

fn resize(old: usize, new: usize) {
    let _ = USAGE.try_with(|usage| {
        if let Some(mut current) = usage.get() {
            if let Some(live) = current
                .live
                .checked_sub(old)
                .and_then(|bytes| bytes.checked_add(new))
            {
                current.live = live;
                current.peak = current.peak.max(live);
            } else {
                current.invalid = true;
            }
            usage.set(Some(current));
        }
    });
}

// SAFETY: Each operation delegates to the counting allocator with the caller's
// original pointer and layout. The thread-local counter records requested sizes
// for evaluator estimates while leaving live heap accounting in place.
#[allow(
    unsafe_code,
    reason = "test-only instrumentation of the system allocator"
)]
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller satisfies GlobalAlloc's layout contract.
        let ptr = unsafe { CountingAllocator.alloc(layout) };
        if !ptr.is_null() {
            resize(0, layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller satisfies GlobalAlloc's layout contract.
        let ptr = unsafe { CountingAllocator.alloc_zeroed(layout) };
        if !ptr.is_null() {
            resize(0, layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        resize(layout.size(), 0);
        // SAFETY: The caller supplies the original allocation and layout.
        unsafe { CountingAllocator.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: The caller supplies a matching allocation and valid new size.
        let ptr = unsafe { CountingAllocator.realloc(ptr, layout, size) };
        if !ptr.is_null() {
            resize(layout.size(), size);
        }
        ptr
    }
}

struct Scope;

impl Drop for Scope {
    fn drop(&mut self) {
        USAGE.set(None);
    }
}

pub(super) fn peak(run: impl FnOnce()) -> u128 {
    assert!(USAGE.replace(Some(Usage::default())).is_none());
    let _scope = Scope;
    run();
    let usage = USAGE.take().unwrap();
    assert!(
        !usage.invalid,
        "probe encountered an allocation outside its scope"
    );
    assert_eq!(usage.live, 0, "probe must own all measured buffers");
    usage.peak as u128
}
