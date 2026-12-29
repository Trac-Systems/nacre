use super::{Code, Registration, Start, Value};

const OPERATION: &str = "jobs/status";
pub(super) const OWNER: Registration = Registration::new(OPERATION, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    use crate::local::light::{self, Light};

    if call.is_policy::<Light>() {
        return light::job_status(call);
    }
    crate::local::head::start_job(call, OPERATION)
}
