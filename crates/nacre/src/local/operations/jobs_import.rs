use super::{Code, Registration, Start, Value};

const OPERATION: &str = "jobs/import";
pub(super) const OWNER: Registration = Registration::new(OPERATION, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::head::start_import(call)
}
