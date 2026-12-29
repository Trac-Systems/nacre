use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/export", |call| {
    crate::local::export::start(call)
});
