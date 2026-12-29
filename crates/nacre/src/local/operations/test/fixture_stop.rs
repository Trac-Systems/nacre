use super::{Code, Registration, Start, Value};
use crate::local::fixture_daemon::start_fixture_stop;

pub(super) const OWNER: Registration = Registration::new("serve/stop", start);

/// The fixture policy captures a device stop. A daemon Node runs the
/// production owner (spec 13 §2).
fn start(call: Start<'_>) -> Result<Value, Code> {
    if call.is_policy::<crate::local::daemon::Node>() {
        crate::local::service_host::stop(call)
    } else {
        start_fixture_stop(call)
    }
}
