use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("upgrade/my-signals", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::upgrades::my_signals(call)
}
