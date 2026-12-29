use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("wallet/watch-add", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::wallet_reads::watch(call, true)
}
