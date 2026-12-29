//! Checked job budgets and the admission handoff for metered effects.

use nacre_codec::Hash;
use nacre_order::node::At;

use super::JobBinding;
use super::*;
use crate::local::journal::usage;
use usage::{AdmissionCheck, Intent};

#[cfg_attr(not(unix), allow(unused_imports))]
pub(crate) use usage::{Ceiling, Cost, Opening, Owner, Receipt, Resource};

/// The policy owner derives these terms from the checked job and its exact
/// execution plan. The clock comes from the owner's trusted metering source.
/// Hosted owners intersect these resource ceilings with current hosted consent.
pub(crate) struct MeteredEffect {
    pub(crate) job: JobBinding,
    pub(crate) domain: At,
    pub(crate) intent: Hash,
    pub(crate) live: Ceiling,
    pub(crate) upper: Cost,
    pub(crate) opening: Opening,
}

pub(super) fn check<P: Policy>(
    journal: &Journal,
    policy: &P,
    check: &Check<'_, P::HumanReview, P::Intent>,
    allowed: &Authorized<P::Intent, Authority>,
    caps: &Budget,
    hosting: Hosting,
    height: WorkHeight,
) -> Result<Option<AdmissionCheck>> {
    let grant = allowed.limits.grant;
    let store = journal.metered()?;
    let Some(plan) = policy.metered(check, &allowed.intent, hosting)? else {
        return if store.contains(grant) {
            Err(Code::Unavailable)
        } else {
            Ok(None)
        };
    };
    let owner = store.owner(grant)?;
    let invoking = match check.identity {
        Identity::Scoped { invoking, .. } => invoking,
        Identity::Job {
            invoking, binding, ..
        } if *binding == plan.job => invoking,
        _ => return Err(Code::PermissionDenied),
    };
    if invoking.principal != owner.principal || plan.job.grant != Some(grant) {
        return Err(Code::PermissionDenied);
    }
    if plan.job.net != check.net
        || Net::new(plan.domain.network, plan.domain.fork).ok() != Some(check.net)
    {
        return Err(Code::WrongBranch);
    }
    if let Some((account, key_id)) = authority_key(allowed.authority)
        && (account, key_id) != (owner.account, owner.key_id)
    {
        return Err(Code::PermissionDenied);
    }
    match (check.operation, &plan.opening) {
        ("work/commit", Opening::Protect { .. }) | ("work/reveal", Opening::Use { .. }) => {}
        ("work/commit" | "work/reveal", _) => return Err(Code::PermissionDenied),
        (_, Opening::None) => {}
        _ => return Err(Code::PermissionDenied),
    }
    let Attempt::Work { effect, kind, .. } = check.attempt else {
        return Err(Code::PermissionDenied);
    };
    let expiry = allowed
        .limits
        .expiry
        .iter()
        .chain(check.budget.as_ref().map(|budget| &budget.expiry))
        .fold(plan.live.expiry, |earliest, expiry| {
            earliest.min(expiry.0.get())
        });
    let height = height.get();
    if height >= expiry.min(store.expiry(grant, plan.job.id)?) {
        return Err(Code::Expired);
    }
    let clock = policy.meter_clock()?;
    if clock < store.clock_floor(grant)? {
        return Err(Code::Unavailable);
    }
    let upper = plan.upper.with_budget(&Budget {
        requests: 1,
        amounts: allowed.debit.clone(),
    });
    if upper.get(Resource::ProviderRequests) != u128::from(kind == Effect::ExternalRequest) {
        return Err(Code::InvalidArgument);
    }
    Ok(Some(AdmissionCheck {
        intent: Intent {
            job: plan.job.id,
            domain: plan.domain.into(),
            effect: effect.0,
            operation: check.operation.into(),
            kind: kind as u8,
            checked_intent: plan.intent,
            upper,
            opening: plan.opening,
        },
        ceiling: Ceiling {
            expiry,
            cost: plan.live.cost.with_budget(caps),
        },
        live_grant: None,
        height,
        clock,
    }))
}

fn authority_key(authority: Authority) -> Option<(Hash, u32)> {
    match authority {
        Authority::Local => None,
        Authority::Session(session) | Authority::Training(Training::Session(session)) => {
            Some((session.account, session.key_id))
        }
        Authority::Service(Service::Checker {
            account, key_id, ..
        }) => Some((account, key_id)),
        Authority::Training(
            Training::WorkOnly { account, .. } | Training::Submission { account, .. },
        )
        | Authority::Service(Service::Provider { account, .. } | Service::Tab { account, .. })
        | Authority::Human(account) => Some((account, 0)),
    }
}

#[cfg(test)]
mod tests;
