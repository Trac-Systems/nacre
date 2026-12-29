//! Consent to an external check of provider dispute evidence
//! (13:356-357, 13:640-667, 14 §§4-5).
//!
//! While 09 §5 disables `nacre-infer/1`, shared admission refuses
//! serve/check-external and serve/paid-check with unsupported before any of
//! these checks. Only a fixture that simulates the enabled profile
//! reaches them. The host consents to one exact checker per entry,
//! with disclosure and payment as separate approvals. The caller
//! confirms disclosure with `disclose: true`, and the evidence must pass
//! the ledger's own filing preflight. A paid check also needs a
//! session-signed payment of NACRE to that checker alone, charged to the
//! checker grant's own fee and spend caps. No owner here sends
//! anything: a consented check stops at the private session gate, which
//! has no reviewed definition. The filing window is the ledger preflight's,
//! the same band and deadline rule the local filing review applies.

use nacre_codec::Hash;
use nacre_ledger::{AuthorityPolicy, DisputePreflightError, UnsignedTx};
use nacre_order::node::{At, ReadPin, Select};

use super::{CheckerGrant, control::Plan};
use crate::local::{
    admit::{Authorized, Check, Identity},
    branch::{hash, read_code},
    codec::Value,
    daemon::Node,
    fees,
    head::Intent,
    human_tx::{op40, signed_tx},
    journal::{Budget, Debit, GrantId},
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
    spend::{Limits, Service},
    units::{BaseAmount, BudgetExpiry, WorkHeight},
};

type Result<T> = std::result::Result<T, Code>;

pub(in crate::local) const CHECK_EXTERNAL: &str = "serve/check-external";
pub(in crate::local) const PAID_CHECK: &str = "serve/paid-check";
const NACRE: Hash = [0; 32];

fn principal<'a>(check: &Check<'a, (), Intent>) -> Result<&'a str> {
    match check.identity {
        Identity::Scoped { invoking, .. } => Ok(invoking.principal),
        _ => Err(Code::PermissionDenied),
    }
}

/// The host's consent to this exact checker with its disclosure approval
/// and, for a paid check, its separate payment approval; then the caller's
/// own disclosure confirmation and the grant's expiry.
fn consent<'a>(
    node: &'a Node,
    check: &Check<'_, (), Intent>,
    principal: &str,
    paid: bool,
) -> Result<(CheckerGrant, ReadPin<'a>)> {
    let checker = hash(check.input, "checker")?;
    // A substituted checker has no consent of its own.
    let grant = node.19.checker_grant(principal, check.net, checker)?;
    if !grant.disclose || (paid && grant.payment.is_none()) {
        return Err(Code::HumanActionRequired);
    }
    // Consent to the check never implies the caller's confirmation (13:658).
    if check.input.get("disclose") != Some(&Value::Bool(true)) {
        return Err(Code::InvalidArgument);
    }
    let pin = node
        .0
        .read(Select::Head)
        .map_err(|error| read_code(&error))?;
    if pin.at().height >= grant.expiry {
        return Err(Code::Expired);
    }
    Ok((grant, pin))
}

/// The ledger's evidence-only filing preflight (14 §5 steps 1–2) at
/// head + 1, before the checker grant is charged. Only the token
/// replay is left to the checker. Returns the imported Ref ID.
fn evidence(
    node: &Node,
    pin: &ReadPin<'_>,
    principal: &str,
    check: &Check<'_, (), Intent>,
) -> Result<Hash> {
    let reference = Reference::from_value(
        check.input.get("evidence").ok_or(Code::InvalidArgument)?,
        "DisputeEvidence",
    )?;
    let bytes = fees::imported(node.7.publisher(), principal, pin, reference)?;
    let fields = bytes.get(2..).ok_or(Code::InvalidArgument)?;
    pin.check_dispute_preflight(fields, check.net)
        .map_err(|error| match error {
            DisputePreflightError::InvalidArgument => Code::InvalidArgument,
            DisputePreflightError::WrongBranch => Code::WrongBranch,
            DisputePreflightError::Expired => Code::Expired,
            DisputePreflightError::StaleReference => Code::StaleReference,
            DisputePreflightError::Unverified => Code::Unverified,
            DisputePreflightError::MissingData => Code::MissingData,
        })?;
    Ok(reference.id())
}

/// The checker grant's caps. Both rows share the entry's grant, so a
/// disclosure-only check carries the payment caps too: their usage never
/// blocks a check that debits nothing.
fn limits(grant: &CheckerGrant) -> Limits {
    let mut amounts = Debit::default();
    if let Some(payment) = grant.payment {
        amounts.fees = BaseAmount::new(payment.fees);
        amounts.spend = BaseAmount::new(payment.spend);
    }
    Limits {
        grant: GrantId(grant.grant),
        caps: Budget {
            requests: grant.requests,
            amounts,
        },
        expiry: Some(BudgetExpiry(WorkHeight::new(grant.expiry))),
    }
}

/// serve/check-external: disclosure to the one consented checker. The
/// checker grant counts the request and nothing else.
pub(in crate::local) fn authorize_external(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, ()>> {
    let principal = principal(check)?;
    let (grant, pin) = consent(node, check, principal, false)?;
    let evidence = evidence(node, &pin, principal, check)?;
    Ok(Authorized {
        intent: Intent::Service(Box::new(Plan::Check {
            checker: grant.checker,
            evidence,
            payment: None,
            at: pin.at(),
        })),
        authority: (),
        limits: limits(&grant),
        debit: Debit::default(),
    })
}

/// serve/paid-check: disclosure and a separately approved payment to the
/// same checker. The payment's fee reserve and amount are charged to the
/// checker grant, apart from every tab, operator and session grant.
pub(in crate::local) fn authorize_paid(
    node: &Node,
    check: &Check<'_, (), Intent>,
) -> Result<Authorized<Intent, Service>> {
    let principal = principal(check)?;
    let (grant, pin) = consent(node, check, principal, true)?;
    let approved = grant.payment.ok_or(Code::HumanActionRequired)?;
    let evidence = evidence(node, &pin, principal, check)?;
    let reference = Reference::from_value(
        check.input.get("payment").ok_or(Code::InvalidArgument)?,
        "SignedTx",
    )?;
    let bytes = fees::imported(node.7.publisher(), principal, &pin, reference)?;
    // The unchanged session sender with every nested check and the
    // production preview, as a relay has (13:741-745).
    let signed = op40::check_signed(node, &pin, check.net, &bytes)?;
    let session = signed.session;
    if session.account != approved.account {
        return Err(Code::PermissionDenied);
    }
    let budget = check.input.get("budget").ok_or(Code::InvalidArgument)?;
    if !matches!(budget.get("key_id"), Some(Value::Integer(id)) if *id == i64::from(session.key_id))
        || hash(budget, "account")? != session.account
    {
        return Err(Code::PermissionDenied);
    }
    // Every action pays NACRE to the named checker and nobody else.
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let tx =
        UnsignedTx::read(signed_tx(&bytes, policy)?.core, policy).map_err(fees::quote_error)?;
    if tx.tags().iter().any(|&tag| tag > 1)
        || tx.transfers().any(|(asset, outputs)| {
            asset != NACRE || outputs.iter().any(|&(to, _)| to != grant.checker)
        })
    {
        return Err(Code::PermissionDenied);
    }
    if signed.debit.spend.get() == 0 {
        return Err(Code::InvalidArgument);
    }
    Ok(Authorized {
        intent: Intent::Service(Box::new(Plan::Check {
            checker: grant.checker,
            evidence,
            payment: Some(signed.id),
            at: pin.at(),
        })),
        authority: Service::Checker {
            account: session.account,
            key_id: session.key_id,
            checker: grant.checker,
        },
        limits: limits(&grant),
        debit: signed.debit,
    })
}

fn checked(intent: &Intent) -> Result<At> {
    match intent {
        Intent::Service(plan) => match plan.as_ref() {
            Plan::Check { at, .. } => Ok(*at),
            _ => Err(Code::Internal),
        },
        _ => Err(Code::Internal),
    }
}

/// serve/check-external after consent: no checker transport exists while
/// 09 §5 disables `nacre-infer/1`, so nothing is disclosed.
pub(in crate::local) fn check_external(call: Start<'_>) -> Result<Value> {
    let (_, intent, _) = call.into_parts::<Node>()?;
    checked(intent)?;
    nacre_p2p::private::definition().map_err(|_| Code::Unsupported)?;
    Err(Code::Unsupported)
}

/// serve/paid-check after consent: neither the evidence nor the payment
/// is sent.
pub(in crate::local) fn paid_check(call: Start<'_>) -> Result<Value> {
    let (_, intent, _) = call.into_parts::<Node>()?;
    checked(intent)?;
    nacre_p2p::private::definition().map_err(|_| Code::Unsupported)?;
    Err(Code::Unsupported)
}
