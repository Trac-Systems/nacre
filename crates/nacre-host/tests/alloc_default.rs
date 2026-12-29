//! Scope calls in a binary that keeps Rust's default global allocator.
use std::{alloc::Layout, collections::TryReserveError, hint::black_box, sync::Arc};

use nacre_host::alloc::{self, AllocationError, Scope};

fn reserve(bytes: usize) -> Result<Vec<u8>, TryReserveError> {
    let mut values = Vec::new();
    values.try_reserve_exact(bytes)?;
    Ok(values)
}

#[test]
fn pilot_alloc_default_allocator_is_unmeasured() {
    assert!(!alloc::installed());
    let scope = Scope::new(1_500);
    for _ in 0..2 {
        let mut reached = false;
        let result = scope.try_allocate(|| {
            reached = true;
            reserve(1_024)
        });
        assert!(
            matches!(result, Err(AllocationError::Unmeasured)),
            "{result:?}"
        );
        assert!(!reached);
    }
    let shared = scope.try_allocate_layout(
        Layout::new::<[usize; 2]>()
            .extend(Layout::new::<[u8; 1_024]>())
            .unwrap()
            .0
            .pad_to_align(),
        || Ok::<_, ()>(Arc::new(black_box([7_u8; 1_024]))),
    );
    assert!(matches!(shared, Err(AllocationError::Unmeasured)));
    assert_eq!((scope.live(), scope.peak()), (0, 0));
}
