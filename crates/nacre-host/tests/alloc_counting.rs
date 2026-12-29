//! Scope calls in a binary that installs the counting global allocator.
use std::{alloc::Layout, collections::TryReserveError, hint::black_box, sync::Arc};

use nacre_host::alloc::{self, AllocationError, CountingAllocator, LimitRefusal, Scope};

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn reserve(bytes: usize) -> Result<Vec<u8>, TryReserveError> {
    let mut values = Vec::new();
    values.try_reserve_exact(bytes)?;
    Ok(values)
}

fn arc_layout(data: Layout) -> Layout {
    Layout::new::<[usize; 2]>()
        .extend(data)
        .unwrap()
        .0
        .pad_to_align()
}

#[test]
fn pilot_alloc_counting_allocator_retains_and_refuses() {
    assert!(alloc::installed());
    let scope = Scope::new(1_500);
    let first = scope.try_allocate(|| reserve(1_024)).unwrap();
    let held = scope.live();
    assert!(held >= 1_024, "{held}");
    assert_eq!(scope.peak(), held);
    let second = scope.try_allocate(|| reserve(1_024));
    assert!(
        matches!(second, Err(AllocationError::Limit(LimitRefusal { used, .. })) if used == held),
        "{second:?}"
    );
    assert_eq!(scope.live(), held);
    drop(first);
    assert_eq!(scope.live(), 0);

    let layout = arc_layout(Layout::new::<[u8; 1_024]>());
    let shared = scope
        .try_allocate_layout(layout, || Ok::<_, ()>(Arc::new(black_box([7_u8; 1_024]))))
        .unwrap();
    assert_eq!(*shared, [7; 1_024]);
    assert!(scope.live() >= layout.size());
    assert_eq!(scope.peak(), held.max(scope.live()));
    drop(shared);
    assert_eq!(scope.live(), 0);
    println!("1,024-byte reservation held {held} bytes in a 1,500-byte scope");
}

#[test]
fn pilot_alloc_untouched_prepared_block_is_refused() {
    let scope = Scope::new(usize::MAX);
    let layout = arc_layout(Layout::new::<[u8; 1_024]>());
    // The callback returns without making the admitted request.
    let untouched = scope.try_allocate_layout(layout, || Ok::<_, ()>(black_box(5_u8)));
    assert!(
        matches!(untouched, Err(AllocationError::LayoutMismatch)),
        "{untouched:?}"
    );
    assert_eq!(scope.live(), 0);
    assert!(scope.peak() >= layout.size());
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(C, align(64))]
struct Line([u8; 64]);

/// Establish the limit one byte below, at and above a buffer's measured
/// demand in the same process. Darwin admits a published size class and
/// Linux the layout's planning bound. Other targets admit the requested
/// block first and reconcile the pointer's usable size.
fn three_point<T: Copy + PartialEq + std::fmt::Debug>(label: &str, count: usize, value: T) {
    let allocate = || -> Result<Vec<T>, TryReserveError> {
        let mut values = Vec::new();
        values.try_reserve_exact(count)?;
        values.resize(count, value);
        Ok(values)
    };
    let ample = Scope::new(usize::MAX);
    let expected = ample.try_allocate(allocate).unwrap();
    let demand = ample.live();
    assert!(demand >= count * size_of::<T>(), "{label}");
    drop(expected);
    assert_eq!(ample.live(), 0, "{label}");
    for limit in [demand - 1, demand, demand + 1] {
        let scope = Scope::new(limit);
        let result = scope.try_allocate(allocate);
        if limit < demand {
            assert!(
                matches!(result, Err(AllocationError::Limit(LimitRefusal { requested, available, used: 0 }))
                    if requested > available && available == limit),
                "{label} at {limit}: {result:?}"
            );
            assert_eq!(scope.live(), 0, "{label}");
        } else {
            let values = result.unwrap();
            assert_eq!(values, vec![value; count], "{label}");
            assert_eq!(scope.live(), demand, "{label} at {limit}");
            drop(values);
        }
        assert!(scope.peak() <= limit, "{label} at {limit}");
        assert_eq!(scope.live(), 0, "{label}");
    }
    println!("{label}: {count} values, {demand} usable bytes");
}

#[test]
fn pilot_alloc_three_point_limits() {
    three_point("naturally aligned", 113, 9_u32);
    three_point("64-byte aligned", 7, Line([3; 64]));
    three_point("64-byte aligned slab", 154_880 / 16, Line([5; 64]));
}
