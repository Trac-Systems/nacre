//! Unsigned fee estimates from an authenticated branch and a scoped Tx import.

use nacre_codec::Error;
use nacre_crypto::Net;
use nacre_ledger::{AuthorityPolicy, TransactionQuote, UnsignedTx};
use nacre_order::node::{ReadPin, Select};

use crate::failure::{Failure, RefusalReason};

use super::{
    branch::at_value,
    codec::Value,
    daemon::Node,
    manifest::schema::Code,
    objects::{ObjectStore, Reference},
    registry::Start,
};

pub(super) fn estimate(call: Start<'_>, sponsored: bool) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let reference = Reference::from_value(input.get("tx").ok_or(Code::InvalidArgument)?, "Tx")?;
    let bytes = imported(node.7.publisher(), &intent.principal, &pin, reference)?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(quote_error)?;
    let tx = UnsignedTx::read(&bytes, policy).map_err(quote_error)?;
    if sponsored && tx.sponsor().is_none() {
        return Err(Code::InvalidArgument);
    }
    let quote = quote(&pin, &tx, policy)?;
    let decimal = |amount: u128| Value::String(amount.to_string());
    Ok(Value::Object(
        [
            ("at".into(), at_value(pin.at())),
            (
                "payer".into(),
                Value::String(blake3::Hash::from_bytes(quote.payer).to_hex().to_string()),
            ),
            ("base_rate".into(), decimal(quote.base_rate)),
            ("units".into(), decimal(quote.units.into())),
            ("tip".into(), decimal(quote.tip)),
            ("reserve".into(), decimal(quote.reserve)),
            ("deposits".into(), decimal(quote.deposits)),
            ("burn".into(), decimal(quote.burn)),
        ]
        .into(),
    ))
}

pub(super) fn imported(
    objects: &ObjectStore,
    principal: &str,
    pin: &ReadPin<'_>,
    reference: Reference,
) -> Result<Vec<u8>, Code> {
    let mut bytes = Vec::new();
    objects
        .resolve_import(principal, pin, reference)?
        .copy_to(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn quote(
    pin: &ReadPin<'_>,
    tx: &UnsignedTx<'_>,
    policy: AuthorityPolicy,
) -> Result<TransactionQuote, Code> {
    let at = pin.at();
    let net = Net::new(at.network, at.fork).map_err(|_| Code::Unverified)?;
    let parent = pin.ledger();
    let (ledger, height) = pin.transaction_opening().map_err(|_| Code::Unverified)?;
    tx.quote(&ledger, net, height, parent.state().base_rate, policy)
        .map_err(quote_error)
}

pub(super) fn work_limit_error() -> Code {
    Failure::Refused(RefusalReason::WorkLimitExceeded).request_code()
}

pub(super) fn quote_error(error: Error) -> Code {
    match error {
        Error::InvalidValue("unverified signed transaction") => Code::Unverified,
        Error::InvalidValue("transaction domain") => Code::WrongBranch,
        Error::InvalidValue("transaction expired") => Code::Expired,
        Error::InvalidValue("transaction nonce") => Code::StaleReference,
        Error::InvalidValue("transaction work limit too low") => work_limit_error(),
        Error::InvalidValue("unsupported quote action or signer" | "disabled contract action") => {
            Code::Unsupported
        }
        Error::InvalidValue(
            "insufficient authority deposit funding"
            | "insufficient spendable balance"
            | "insufficient storage funds"
            | "insufficient asset balance"
            | "gross funding"
            | "name replacement funding"
            | "missing source asset balance",
        ) => Code::InsufficientFunds,
        // Account rules and recovery (spec 13 §2.1): obligations and a pending delay
        // stay busy until they clear; the wrong role never signs.
        Error::InvalidValue(
            "recovery delay"
            | "already pending recovery"
            | "account close seal escrow"
            | "account close deposit or recovery blocker"
            | "account close role blocker",
        ) => Code::Busy,
        Error::InvalidValue(
            "authority action role" | "recovery signer" | "live session revocation authority",
        ) => Code::PermissionDenied,
        Error::InvalidValue("missing pending recovery" | "missing session grant") => Code::NotFound,
        Error::InvalidValue("unfunded pending recovery") => Code::InsufficientFunds,
        Error::InvalidValue("too many current sessions") => Code::LimitExceeded,
        Error::InvalidValue("session expired" | "stale session epoch") => Code::Expired,
        Error::LengthLimit { .. } | Error::InvalidValue("transaction length") => Code::TooLarge,
        _ => Code::InvalidArgument,
    }
}
