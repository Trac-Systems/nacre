use serde_json::Value;

use super::{Case, Key, Outcome, clients::Fixture, safety_local_checks};

pub(super) const CASES: &[Case] = &[Case {
    name: "caller_matrix",
    covers: &[
        Key::Operation("approval/approve"),
        Key::Operation("approval/deny"),
        Key::Operation("approval/list"),
        Key::Operation("approval/show"),
        Key::Operation("consent/status"),
        Key::Operation("model/selection"),
        Key::Operation("model/skipped"),
        Key::Operation("safety/findings"),
        Key::Operation("safety/payments"),
        Key::Operation("safety/status"),
        Key::Operation("wallet/safety"),
    ],
    run: caller_matrix,
}];

fn caller_matrix(fixture: &mut Fixture<'_>, _: &Value) -> Outcome {
    safety_local_checks::exercise(fixture);
    Outcome::Passed
}
