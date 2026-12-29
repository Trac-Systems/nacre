use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("chain/blocks", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::chain_history::blocks(call)
}
