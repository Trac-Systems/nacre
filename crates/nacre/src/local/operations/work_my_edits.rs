use super::Registration;

pub(super) const OWNER: Registration = Registration::new("work/my-edits", |start| {
    crate::local::outcomes::dispatch(start, "work/my-edits")
});
