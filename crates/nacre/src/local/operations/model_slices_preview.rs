use super::Registration;

pub(super) const OWNER: Registration = Registration::new("model/slices-preview", |call| {
    crate::local::export::preview(call)
});
