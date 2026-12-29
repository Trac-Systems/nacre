use super::{Code, Registration};

/// Admission answers this route from its auth state (registry dispatch), so
/// the handler is never reached.
pub(super) const OWNER: Registration =
    Registration::new(crate::local::auth::approvals::APPROVE, |_| Err(Code::Internal));
