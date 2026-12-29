use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("node/peer-add", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::peers::peer_add(call)
}
