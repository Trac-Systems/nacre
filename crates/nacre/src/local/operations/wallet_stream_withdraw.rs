use super::{Code, Registration, Start, Value};
use crate::local::human_tx::training_policy::HOSTED as TRAINING_POLICY;

pub(super) const OWNER: Registration = Registration::new("wallet/stream-withdraw", start).hosted_where(TRAINING_POLICY);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::human_tx::op40::relay(call)
}
