use super::Registration;

pub(super) const OWNER: Registration = Registration::new("compute/scorer-backends", |call| {
    crate::local::compute::backends(call)
});
