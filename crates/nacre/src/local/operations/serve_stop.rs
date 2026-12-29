use super::{Code, Registration, Start, Value};

// Test builds keep the fixture owner of serve/stop. It hands a daemon Node
// to this same handler (operations/test/fixture_stop.rs).
pub(super) const OWNER: Registration = Registration::new("serve/stop", start).hosted_where(!cfg!(test));

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::service_host::stop(call)
}
