use super::Registration;
use crate::local::source::WORK_CHECK_LOCAL;

pub(super) const OWNER: Registration = Registration::new(WORK_CHECK_LOCAL, |start| {
    // The foreground daemon checks its own verified build results (spec 13 §2).
    if start.is_policy::<crate::local::daemon::Node>() {
        return crate::local::source::check::node::execute(start).map_err(|code| crate::local::Verification::CheckStart.context(code));
    }
    crate::local::source::check::operation::execute(start)
});
