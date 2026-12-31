//! Typed authority, debit ceilings and durable accounting for admission.

use nacre_codec::Hash;

use super::{
    codec::Value,
    journal::{self, Budget, Debit, GrantId},
    manifest::schema::Code,
    units::{BaseAmount, BudgetExpiry, WorkHeight},
};

pub(crate) struct Limits {
    /// An accounting grant outlives individual handles and daemon restarts.
    pub grant: GrantId,
    /// Ceilings cover the whole grant. Reduced consent pauses further counted
    /// work whenever any consumed total exceeds its current ceiling.
    pub caps: Budget,
    pub expiry: Option<BudgetExpiry>,
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize)]
pub(crate) struct Session {
    pub account: Hash,
    pub key_id: u32,
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize)]
pub(crate) enum Training {
    WorkOnly {
        account: Hash,
        grant: Hash,
    },
    Session(Session),
    /// An already authorized training submission.
    Submission {
        account: Hash,
        authority: Hash,
    },
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize)]
pub(crate) enum Service {
    Provider {
        account: Hash,
        provider: Hash,
    },
    Tab {
        account: Hash,
        tab: Hash,
    },
    /// A checker payment signed by this session key (spec 14 §6.6).
    Checker {
        account: Hash,
        key_id: u32,
        checker: Hash,
    },
}

#[derive(Clone, Copy, Eq, PartialEq, serde::Serialize)]
pub(super) enum Authority {
    Local,
    Session(Session),
    Training(Training),
    Service(Service),
    Human(Hash),
}

impl Authority {
    fn budget_key(self) -> Option<(Hash, u32)> {
        let account = match self {
            Self::Local => return None,
            Self::Session(session) | Self::Training(Training::Session(session)) => {
                return Some((session.account, session.key_id));
            }
            Self::Service(Service::Checker {
                account, key_id, ..
            }) => return Some((account, key_id)),
            Self::Training(
                Training::WorkOnly { account, .. } | Training::Submission { account, .. },
            )
            | Self::Service(Service::Provider { account, .. } | Service::Tab { account, .. })
            | Self::Human(account) => account,
        };
        Some((account, 0))
    }
}

/// A client Budget narrows the live grant. Individual asset rings come from
/// the authority, and may be narrowed further by hosted consent.
#[derive(Clone, Copy)]
pub(crate) struct RequestedBudget {
    pub account: Hash,
    pub key_id: u32,
    pub expiry: BudgetExpiry,
    requests: u32,
    fee_cap: BaseAmount,
    spend_cap: BaseAmount,
}

impl RequestedBudget {
    pub(super) fn direct(
        account: Hash,
        valid_until: u64,
        quote: &nacre_ledger::TransactionQuote,
    ) -> Result<Self, Code> {
        if quote.payer != account || quote.tip != 0 {
            return Err(Code::PermissionDenied);
        }
        Ok(Self {
            account,
            key_id: 0,
            expiry: BudgetExpiry(WorkHeight::new(
                valid_until.checked_add(1).ok_or(Code::LimitExceeded)?,
            )),
            requests: 1,
            fee_cap: BaseAmount::new(quote.reserve),
            spend_cap: BaseAmount::new(
                quote
                    .deposits
                    .checked_add(quote.burn)
                    .ok_or(Code::LimitExceeded)?,
            ),
        })
    }

    pub(super) fn from_input(input: &Value) -> Result<Option<Self>, Code> {
        let budget = input.get("budget").or_else(|| {
            input
                .get("submit")
                .or_else(|| input.get("agent"))
                .and_then(|object| object.get("budget"))
        });
        budget.map(Self::decode).transpose()
    }

    fn decode(budget: &Value) -> Result<Self, Code> {
        // The operation codec already validated the exact Budget shape.
        let text = |name| {
            budget
                .get(name)
                .and_then(Value::as_str)
                .ok_or(Code::Internal)
        };
        let number = |name| {
            budget
                .get(name)
                .and_then(Value::as_u32)
                .ok_or(Code::Internal)
        };
        let amount = |name| {
            text(name)?
                .parse()
                .map(BaseAmount::new)
                .map_err(|_| Code::Internal)
        };
        Ok(Self {
            account: *blake3::Hash::from_hex(text("account")?)
                .map_err(|_| Code::Internal)?
                .as_bytes(),
            key_id: number("key_id")?,
            expiry: BudgetExpiry(WorkHeight::new(
                text("expiry")?.parse().map_err(|_| Code::Internal)?,
            )),
            requests: number("requests")?,
            fee_cap: amount("fee_cap")?,
            spend_cap: amount("spend_cap")?,
        })
    }

    fn narrow(self, authority: Authority, caps: &mut Budget, at: WorkHeight) -> Result<(), Code> {
        let (account, key_id) = authority.budget_key().ok_or(Code::PermissionDenied)?;
        if self.account != account {
            return Err(Code::PermissionDenied);
        }
        if self.key_id != key_id {
            return Err(
                if matches!(
                    authority,
                    Authority::Session(_) | Authority::Training(Training::Session(_))
                ) {
                    Code::PermissionDenied
                } else {
                    Code::InvalidArgument
                },
            );
        }
        if !self.expiry.permits(at) {
            return Err(Code::Expired);
        }
        caps.requests = caps.requests.min(self.requests);
        caps.amounts.fees = caps.amounts.fees.min(self.fee_cap);
        caps.amounts.spend = caps.amounts.spend.min(self.spend_cap);
        Ok(())
    }
}

impl Limits {
    pub(super) fn effective(
        mut self,
        authority: Authority,
        requested: Option<RequestedBudget>,
        hosted: Option<Budget>,
        at: WorkHeight,
        debit: &Debit,
    ) -> Result<Budget, Code> {
        if self.expiry.is_some_and(|expiry| !expiry.permits(at)) {
            return Err(Code::Expired);
        }
        if matches!(authority, Authority::Training(Training::WorkOnly { .. })) && !debit.is_zero() {
            return Err(Code::PermissionDenied);
        }
        if let Some(requested) = requested {
            requested.narrow(authority, &mut self.caps, at)?;
        }
        if let Some(hosted) = hosted {
            self.caps.requests = self.caps.requests.min(hosted.requests);
            self.caps.amounts.intersect(&hosted.amounts);
        }
        Ok(self.caps)
    }
}

pub(super) fn check_human_budget(
    input: &Value,
    account: Hash,
    height: u64,
    quote: &nacre_ledger::TransactionQuote,
) -> Result<(), Code> {
    check_human_spend(input, account, height, quote.reserve, quote.deposits)
}

pub(super) fn check_human_spend(
    input: &Value,
    account: Hash,
    height: u64,
    reserve: u128,
    spend: u128,
) -> Result<(), Code> {
    let budget = RequestedBudget::from_input(input)?.ok_or(Code::InvalidArgument)?;
    budget.check_direct(account, height, reserve, spend)
}

impl RequestedBudget {
    pub(super) fn check_direct(
        &self,
        account: Hash,
        height: u64,
        reserve: u128,
        spend: u128,
    ) -> Result<(), Code> {
        let budget = self;
        if budget.account != account || budget.key_id != 0 {
            return Err(Code::PermissionDenied);
        }
        if !budget.expiry.permits(WorkHeight::new(height)) {
            return Err(Code::Expired);
        }
        if budget.requests == 0 || reserve > budget.fee_cap.get() || spend > budget.spend_cap.get()
        {
            return Err(Code::LimitExceeded);
        }
        Ok(())
    }
}

/// Check the total fee and principal authorized by a paired terminal filing.
pub(super) fn check_opening_budget(
    input: &Value,
    account: Hash,
    last: u64,
    reserve: u128,
    spend: u128,
) -> Result<(), Code> {
    check_human_spend(input, account, last, reserve, spend)?;
    let budget = RequestedBudget::from_input(input)?.ok_or(Code::InvalidArgument)?;
    if budget.requests < 2 {
        return Err(Code::LimitExceeded);
    }
    Ok(())
}

impl From<journal::Error> for Code {
    fn from(error: journal::Error) -> Self {
        journal_error(error)
    }
}

pub(super) fn journal_error(error: journal::Error) -> Code {
    let code = match error {
        journal::Error::UnknownGrant
        | journal::Error::ClosedGrant
        | journal::Error::ConflictingAttempt => Code::PermissionDenied,
        journal::Error::LimitExceeded | journal::Error::Overflow => Code::LimitExceeded,
        journal::Error::Busy => Code::Busy,
        journal::Error::Io(error) => {
            return crate::failure::Failure::required_io(error, Code::Internal).request_code();
        }
        journal::Error::Corrupt | journal::Error::ReopenRequired => Code::Internal,
    };
    crate::failure::Failure::Interface(code).request_code()
}

#[cfg(test)]
#[test]
fn generic_journal_limit_clears_an_earlier_storage_refusal() {
    let (code, reason) = crate::failure::with_request_refusal(|| {
        let error = std::io::Error::from(std::io::ErrorKind::StorageFull);
        assert_eq!(journal_error(error.into()), Code::LimitExceeded);
        journal_error(journal::Error::LimitExceeded)
    });
    assert_eq!(code, Code::LimitExceeded);
    assert_eq!(reason, None);
}
