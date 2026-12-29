use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("exam/post-status", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::exam_post::status(call)
}
