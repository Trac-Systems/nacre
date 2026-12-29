use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

use nacre_model::{Config, TensorSpec};
use nacre_scorer::{Error, cost::packed_bytes};

struct TestAllocator;

thread_local! {
    static FAIL_TABLE: Cell<bool> = const { Cell::new(false) };
}

// Test-only allocation fault. All other requests retain the system allocator contract.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for TestAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // The tensor table starts with one try_reserve, which grows to four entries.
        if layout == Layout::array::<TensorSpec>(4).unwrap()
            && FAIL_TABLE.with(|fail| fail.replace(false))
        {
            return ptr::null_mut();
        }
        // SAFETY: the unmodified layout came from the allocator caller.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        // SAFETY: successful allocations always came from System with this layout.
        unsafe { System.dealloc(memory, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: TestAllocator = TestAllocator;

#[test]
fn packed_table_allocation_is_local() {
    let config = Config::nacre();
    assert_eq!(packed_bytes(&config).unwrap(), 607_627_264);

    FAIL_TABLE.with(|fail| fail.set(true));
    let table = config.tensor_table().unwrap_err();
    assert!(matches!(
        table,
        nacre_model::Error::Allocation("tensor table")
    ));

    FAIL_TABLE.with(|fail| fail.set(true));
    let error = packed_bytes(&config).unwrap_err();
    assert!(error.is_local_failure());
    assert!(matches!(error, Error::Allocation("tensor table")));
}
