use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration =
    Registration::new("wallet/review-ownership", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::human_tx::review(call)
}
