//! Compile-time ownership of operations by their exact spec 13 `group/method` names.
//! An owner in `operations/*.rs` exports one `pub(super) const OWNER: Registration`.
//! Files in `operations/test/` are included only in test builds.

use std::any::Any;

use super::{
    codec::Value,
    manifest::{OPERATIONS, Operation, schema::Code},
};

#[allow(dead_code)]
pub(super) mod controls;

#[allow(
    dead_code,
    reason = "Some items await the listener and production owners."
)]
pub(super) mod dispatch;

#[allow(dead_code, reason = "Some fields await the production owners.")]
pub(super) struct Start<'a> {
    policy: &'a mut dyn Any,
    intent: &'a dyn Any,
    input: Value,
    control: Control<'a>,
}

pub(super) struct Control<'a> {
    pub(super) grant_status: Option<Value>,
    pub(super) browser: Option<super::training_keys::Browser>,
    pub(super) journal: &'a mut super::journal::Journal,
    pub(super) deadline: &'a mut Option<Value>,
    pub(super) local_job: Option<super::admit::LocalJobPermit>,
}

type Handler = fn(Start<'_>) -> Result<Value, Code>;

struct Registration {
    name: &'static str,
    handler: Handler,
    enabled: bool,
}

impl Registration {
    const fn new(name: &'static str, handler: Handler) -> Self {
        Self {
            name,
            handler,
            enabled: true,
        }
    }

    /// An owner whose host is present only where `hosted` holds, such as an
    /// owner that reads the training-host policy (node field 13).
    const fn hosted_where(mut self, hosted: bool) -> Self {
        self.enabled = hosted;
        self
    }
}

include!(concat!(env!("OUT_DIR"), "/local_registry.rs"));
register_owners!();

const _: () = {
    assert_unique(OWNERS);
    assert_coverage(OPERATIONS, OWNERS);
    #[cfg(test)]
    {
        assert_unique(TEST_OWNERS);
        let mut index = 0;
        while index < TEST_OWNERS.len() {
            assert!(
                !contains_owner(OWNERS, TEST_OWNERS[index].name),
                "duplicate local operation owner"
            );
            index += 1;
        }
    }
};

const fn assert_coverage(operations: &[Operation], owners: &[Registration]) {
    let mut index = 0;
    while index < operations.len() {
        let operation = &operations[index];
        assert!(
            !operation.requires_owner || contains_owner(owners, operation.name),
            "missing required local operation owner"
        );
        index += 1;
    }

    let mut index = 0;
    while index < owners.len() {
        let mut row = 0;
        while row < operations.len() && !same_name(operations[row].name, owners[index].name) {
            row += 1;
        }
        assert!(row < operations.len(), "undeclared local operation owner");
        index += 1;
    }
}

const fn contains_owner(owners: &[Registration], name: &str) -> bool {
    let mut index = 0;
    while index < owners.len() {
        if owners[index].enabled && same_name(owners[index].name, name) {
            return true;
        }
        index += 1;
    }
    false
}

const fn assert_unique(owners: &[Registration]) {
    let mut right = 0;
    while right < owners.len() {
        let mut left = 0;
        while left < right {
            assert!(
                !same_name(owners[left].name, owners[right].name),
                "duplicate local operation owner"
            );
            left += 1;
        }
        right += 1;
    }
}

pub(super) const fn same_name(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut index = 0;
    while index < left.len() {
        if left[index] != right[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Inventory consumers can inspect registration without acquiring a callable owner.
pub(super) fn has_owner(name: &str) -> bool {
    owner(name).is_some()
}

fn owner(name: &str) -> Option<&Registration> {
    #[cfg(test)]
    if let Some(owner) = TEST_OWNERS.iter().find(|owner| owner.name == name) {
        return Some(owner);
    }
    OWNERS
        .iter()
        .find(|owner| owner.enabled && owner.name == name)
}

#[cfg(test)]
mod tests;
