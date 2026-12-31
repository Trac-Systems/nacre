//! Start registered owners inside the admission commit boundary.

use super::{Code, Control, Start, Value, owner};
use crate::agent::jobs::{START, STATUS, STOP};
use crate::local::{
    admit::{Admission, Attempt, Caller, Policy},
    diagnostic,
};

impl<'a> Start<'a> {
    /// Recover the concrete owner state and its checked plan for this start.
    pub(in crate::local) fn into_parts<P: Policy + 'static>(
        self,
    ) -> Result<(&'a mut P, &'a P::Intent, Value), Code>
    where
        P::Intent: 'static,
    {
        Ok((
            self.policy.downcast_mut().ok_or(Code::Internal)?,
            self.intent.downcast_ref().ok_or(Code::Internal)?,
            self.input,
        ))
    }

    /// Recover a concrete owner and plan by their exact registered types.
    pub(in crate::local) fn into_owner<P: std::any::Any, I: std::any::Any>(
        self,
    ) -> Result<(&'a mut P, &'a I, Value), Code> {
        Ok((
            self.policy.downcast_mut().ok_or(Code::Internal)?,
            self.intent.downcast_ref().ok_or(Code::Internal)?,
            self.input,
        ))
    }

    pub(in crate::local) fn is_policy<P: 'static>(&self) -> bool {
        (*self.policy).is::<P>()
    }

    pub(in crate::local) fn into_parts_with_control<P: Policy + 'static>(
        self,
    ) -> Result<(&'a mut P, &'a P::Intent, Value, Control<'a>), Code>
    where
        P::Intent: 'static,
    {
        Ok((
            self.policy.downcast_mut().ok_or(Code::Internal)?,
            self.intent.downcast_ref().ok_or(Code::Internal)?,
            self.input,
            self.control,
        ))
    }

    pub(in crate::local) fn into_control<P: Policy + 'static>(
        self,
    ) -> Result<(&'a mut P, &'a P::Intent, Control<'a>), Code>
    where
        P::Intent: 'static,
    {
        Ok((
            self.policy.downcast_mut().ok_or(Code::Internal)?,
            self.intent.downcast_ref().ok_or(Code::Internal)?,
            self.control,
        ))
    }
}

pub(in crate::local) fn operation<P: Policy + 'static>(
    admission: &Admission<P>,
    caller: Caller<'_, '_, P::HumanReview>,
    operation: &str,
    raw: &[u8],
    attempt: Attempt,
) -> Result<Value, diagnostic::Error>
where
    P::Intent: 'static,
{
    let Some(owner) = owner(operation) else {
        return match operation {
            START | STOP => Err(Code::Unavailable.into()),
            STATUS => {
                // Keep the scope check for reads. The status row cannot debit work.
                let _permit = admission.admit_diagnosed(caller, operation, raw, attempt)?;
                Err(Code::Unavailable.into())
            }
            "safety/commit" | "safety/open" | "safety/preview" | "safety/prepare"
            | "work/pledge" | "work/repair-submit" => {
                let _permit = admission.admit_diagnosed(caller, operation, raw, attempt)?;
                Err(Code::HumanActionRequired.into())
            }
            // A closed row has no owner. Admission checks the request and the
            // scope, then refuses it before any permit exists (spec 13 §2).
            name if crate::local::manifest::OPERATIONS
                .iter()
                .any(|row| row.name == name && row.closed_row()) =>
            {
                let _permit = admission.admit_diagnosed(caller, operation, raw, attempt)?;
                Err(Code::NotFound.into())
            }
            // A declared row without an owner is still checked against
            // the caller's live grant (13 §1.2), so only a granted caller learns
            // it is not found. The check decodes and reserves nothing.
            _ => {
                admission.update(|auth, _| match &caller {
                    Caller::Bearer { invoking, secret }
                    | Caller::Unattended { invoking, secret }
                    | Caller::Decided {
                        invoking, secret, ..
                    } => auth
                        .authorize_operation(*invoking, secret, operation)
                        .map(drop),
                    Caller::Session {
                        invoking,
                        cookie,
                        csrf,
                    } => auth
                        .resolve_session(cookie, csrf)
                        .and_then(|handle| auth.authorize_job(&handle, *invoking, operation))
                        .map(drop),
                    Caller::Job {
                        invoking, handle, ..
                    } => auth.authorize_job(handle, *invoking, operation).map(drop),
                    Caller::Human(_) => Ok(()),
                })??;
                Err(Code::NotFound.into())
            }
        };
    };
    let handler = owner.handler;
    let mut deadline = None;
    let permit = admission.admit_diagnosed(caller, operation, raw, attempt)?;
    // The auth state answers the dashboard's approval routes under the same
    // commit lock. Their owners only declare that this build serves them.
    if crate::local::auth::approvals::is_route(operation) {
        return permit.execute_approval().map_err(Into::into);
    }
    #[cfg(test)]
    if let Some(hook) = BETWEEN.with(|slot| slot.borrow_mut().take()) {
        hook();
    }
    let browser = crate::local::training_keys::confirms(operation)
        .then(|| permit.draft_session())
        .transpose()?;
    let grant_status = match operation {
        crate::local::session::STATUS => Some(permit.grant_status()?),
        "consent/status" => Some(permit.consent_status()?),
        _ => None,
    };
    permit
        .execute_operation(|policy, intent, input, journal, local_job| {
            handler(Start {
                policy,
                intent,
                input,
                control: Control {
                    grant_status,
                    browser,
                    journal,
                    deadline: &mut deadline,
                    local_job,
                },
            })
        })
        .map_err(|mut error| {
            error.deadline = deadline;
            error
        })
}

#[cfg(test)]
thread_local! {
    static BETWEEN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` once on this thread after the next operation is admitted and
/// before it starts, with the admission lock released (check-trial tests).
#[cfg(test)]
pub(in crate::local) fn between_admission_and_start(hook: impl FnOnce() + 'static) {
    BETWEEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}
