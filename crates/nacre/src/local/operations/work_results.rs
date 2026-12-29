use super::Registration;

pub(super) const OWNER: Registration = Registration::new("work/results", |start| {
    crate::local::outcomes::dispatch(start, "work/results")
});
