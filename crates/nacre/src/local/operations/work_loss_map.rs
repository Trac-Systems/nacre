use super::Registration;

pub(super) const OWNER: Registration = Registration::new("work/loss-map", |start| {
    // The foreground daemon hosts the standalone approved set (spec 13 §2).
    if start.is_policy::<crate::local::daemon::Node>() {
        return crate::local::source::diagnostics::node::execute(start, "work/loss-map");
    }
    crate::local::source::diagnostics::execute(start, "work/loss-map")
});
