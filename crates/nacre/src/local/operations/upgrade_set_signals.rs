use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("upgrade/set-signals", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::upgrades::set_signals(call)
}
