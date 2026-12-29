use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("upgrade/signal-window", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::upgrades::signal_window(call)
}
