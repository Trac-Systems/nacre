//! Compile-fail case. Include as a child of `admit::tests` in a disposable
//! source copy and check the test target. Only the second call must fail
//! with E0382.

use super::{EffectPermit, TestPolicy};

fn execute_twice(permit: EffectPermit<'_, TestPolicy>) {
    let _ = permit.execute(|_, _, _| Ok(()));
    let _ = permit.execute(|_, _, _| Ok(()));
}
