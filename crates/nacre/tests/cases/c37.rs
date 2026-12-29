use serde_json::Value;

use super::{Case, Key, Outcome, c30::check_owners, clients::Fixture};

const TRAINING_OPERATIONS: &[&str] = &[
    "work/agent-start",
    "work/agent-status",
    "work/agent-stop",
    "work/build",
    "work/commit",
    "work/my-edits",
    "work/results",
    "work/reveal",
];

pub(super) const CASES: &[Case] = &[Case {
    name: "shipping_policy_registrations",
    covers: &[Key::Fixture(
        "shipping inventory includes training operations",
    )],
    run: shipping_policy_registrations,
}];

fn shipping_policy_registrations(_: &mut Fixture<'_>, inventory: &Value) -> Outcome {
    check_owners(inventory, TRAINING_OPERATIONS, true);
    Outcome::Passed
}
