use super::Registration;

pub(super) const OWNER: Registration =
    Registration::new(crate::local::source::MODEL_INFO, |start| {
        // The foreground daemon reads the Release on its checked branch.
        if start.is_policy::<crate::local::daemon::Node>() {
            return crate::local::source::release::info(start);
        }
        crate::local::source::operation::execute(start)
    });
