//! Read-only review of a paid score filing on the checked common parent.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, HashContext, h};
use nacre_ledger::{AuthorityPolicy, Proof, SettlementError, UnsignedTx};
use nacre_order::node::{At, Failure, FilingReview, Select};

use super::{
    branch::{self, at_value, read_code},
    codec::Value,
    daemon::Node,
    fees,
    human_tx::{check_filing_slot, hex},
    manifest::schema::Code,
    objects::Reference,
    registry::Start,
};

pub(super) const REVIEW: &str = "chain/dispute-review";

pub(super) fn payer_proof(value: Option<&Value>) -> Result<Option<Proof>, Code> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => decode_wire(value).map(Some),
    }
}

pub(super) fn wire_bytes(value: &Value) -> Result<Vec<u8>, Code> {
    URL_SAFE_NO_PAD
        .decode(value.as_str().ok_or(Code::InvalidArgument)?)
        .map_err(|_| Code::InvalidArgument)
}

pub(super) fn decode_wire<T: Decode>(value: &Value) -> Result<T, Code> {
    T::decode_exact(&wire_bytes(value)?).map_err(fees::quote_error)
}

pub(super) fn read(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    node.6.check_open()?;
    let expected = branch::at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    let pin = node
        .0
        .read_on(intent.branch, Select::Head)
        .map_err(|error| intent.execution_error(&error))?;
    if pin.at() != expected {
        return Err(Code::StaleReference);
    }
    check_filing_slot(&node.2, &pin)?;
    let reference = Reference::from_value(input.get("tx").ok_or(Code::InvalidArgument)?, "Tx")?;
    let bytes = fees::imported(node.7.publisher(), &intent.principal, &pin, reference)?;
    let policy = AuthorityPolicy::from_table(pin.parameters()).map_err(fees::quote_error)?;
    let tx = UnsignedTx::read(&bytes, policy).map_err(fees::quote_error)?;
    let payer_proof = payer_proof(input.get("payer_proof"))?;
    let review = node
        .0
        .review_filing(expected, &tx, payer_proof.as_ref())
        .map_err(|error| review_error(&error))?;
    Ok(value(expected, &bytes, &tx, review))
}

pub(super) fn review_error(error: &Failure) -> Code {
    match error {
        Failure::Invalid("stale filing parent") => Code::StaleReference,
        Failure::Invalid("late filing") => Code::Expired,
        Failure::Invalid("filing parent") => Code::WrongBranch,
        Failure::Invalid("filing transaction" | "filing action" | "filing position") => {
            Code::InvalidArgument
        }
        Failure::Invalid("filing work budget" | "filing block room") => Code::LimitExceeded,
        Failure::Ledger(SettlementError::Ledger(error)) => fees::quote_error(error.clone()),
        _ => read_code(error),
    }
}

/// The tagged length of the sole tag-55 action as signed.
fn action_bytes(tx: &UnsignedTx<'_>) -> u64 {
    tx.dispute_proof()
        .map_or(0, |action| action.len() as u64 + 1)
}

pub(super) const RISK: &str = "A producer can omit the filing. Payment requires inclusion in the surviving replacement      and remains reversible until that replacement is finalized.";

fn value(at: At, core: &[u8], tx: &UnsignedTx<'_>, review: FilingReview) -> Value {
    let fee = review.fee;
    let terms = review.terms;
    let hash = |id| Value::String(hex(id));
    let amount = |number: u128| Value::String(number.to_string());
    let number = |number: u64| amount(number.into());
    Value::Object(
        [
            ("at", at_value(at)),
            ("transaction", hash(h(HashContext::Tx, core))),
            ("target", hash(review.target)),
            ("comparison", number(review.comparison)),
            ("position", number(review.position)),
            ("index", number(review.index)),
            ("proof_bytes", number(review.proof_bytes as u64)),
            // The signed tag-55 action, independent of the public proof (470
            // bytes for a 12-sibling compact Filing, spec 08 §11.6).
            ("action_bytes", number(action_bytes(tx))),
            ("sender", hash(tx.sender().participant.account)),
            ("payer", hash(fee.payer)),
            ("producer", hash(review.producer)),
            ("grant", hash(terms.grant)),
            ("asset", hash([0; 32])),
            ("bond", amount(review.bond)),
            ("base_rate", amount(fee.base_rate)),
            ("max_base_fee", amount(tx.max_base_fee())),
            ("tip", amount(fee.tip)),
            ("unit_limit", number(tx.unit_limit())),
            ("reserve", amount(fee.reserve)),
            ("authority_deposits", amount(fee.deposits)),
            ("score_deposit", amount(terms.deposit)),
            (
                "equal_fee",
                amount(
                    nacre_ledger::base_fee(fee.base_rate, terms.equal_units).unwrap_or(u128::MAX),
                ),
            ),
            (
                "mismatch_fee",
                amount(
                    nacre_ledger::base_fee(fee.base_rate, terms.mismatch_units)
                        .unwrap_or(u128::MAX),
                ),
            ),
            ("reporter_credit", amount(terms.reporter_credit)),
            (
                "reporter_unlock",
                terms.reporter_unlock.map_or(Value::Null, number),
            ),
            ("principal_burn", amount(terms.principal_burn)),
            ("deadline", number(tx.valid_until())),
            ("origin_window", number(review.origin_window)),
            ("risk", Value::String(RISK.into())),
        ]
        .into_iter()
        .map(|(field, value)| (field.to_owned(), value))
        .collect(),
    )
}
