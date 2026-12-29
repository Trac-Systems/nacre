use super::{Code, Registration};
use crate::local::daemon::Node;

pub(super) const OWNER: Registration = Registration::new("consent/status", |call| {
    let (_, _, _, control) = call.into_parts_with_control::<Node>()?;
    control.grant_status.ok_or(Code::Internal)
});
