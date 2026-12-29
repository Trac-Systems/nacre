use super::Registration;

pub(super) const OWNER: Registration = Registration::new("compute/benchmark", |call| {
    crate::local::source::install::benchmark(call)
});
