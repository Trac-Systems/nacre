use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("chain/pending", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::chain_history::pending(call)
}
