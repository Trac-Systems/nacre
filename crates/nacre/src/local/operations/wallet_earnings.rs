use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("wallet/earnings", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::wallet_accounting::entries(call, true)
}
