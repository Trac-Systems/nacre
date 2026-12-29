use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("chain/dispute-review", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::filing::read(call)
}
