use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("wallet/receive", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::wallet_reads::receive(call)
}
