use crate::local::{codec::Value, manifest::schema::Code, registry::Start};

use super::Registration;

pub(super) const OWNER: Registration = Registration::new("work/predicted-risk", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    crate::local::trials::predicted_risk(call)
}
