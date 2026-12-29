use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("wallet/recovery", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::human_tx::recovery(call)
}
