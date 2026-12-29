use std::io;

use serde::Deserialize;

use super::{Code, Registration, Start, Value};
use crate::local::{branch::at_value, codec::OperationCodec, daemon::Node, private};

pub(super) const OWNER: Registration = Registration::new("wallet/swap-plan", start);

/// Unit declarations supplied by the operator's selected counterchain adapter.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Counterchain {
    endpoint: String,
    contract: String,
    endpoint_unit: String,
    contract_unit: String,
}

fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let at = intent.at;
    let chain = input
        .get("chain")
        .and_then(Value::as_str)
        .ok_or(Code::InvalidArgument)?;
    let unit = match chain {
        "BTC" | "TAP" => "bitcoin-blocks",
        "ETH" => "unix-seconds",
        "TNK" => "trac-blocks",
        _ => return Err(Code::Unsupported),
    };
    let number = |name| {
        input
            .get(name)
            .and_then(Value::as_str)
            .ok_or(Code::InvalidArgument)
    };
    let amount = number("amount")?
        .parse::<u128>()
        .map_err(|_| Code::InvalidArgument)?;
    let amount = i128::try_from(amount).map_err(|_| Code::LimitExceeded)?;
    let refund = number("refund_height")?
        .parse::<u64>()
        .map_err(|_| Code::InvalidArgument)?;
    let counter = number("counter_deadline")?
        .parse::<u64>()
        .map_err(|_| Code::InvalidArgument)?;
    if amount == 0 || counter == 0 {
        return Err(Code::InvalidArgument);
    }
    let blocks = refund
        .checked_sub(at.height)
        .filter(|&blocks| blocks > 1)
        .ok_or(Code::Expired)?;

    let read_error = |error: io::Error| match error.kind() {
        io::ErrorKind::NotFound => Code::Unsupported,
        _ => Code::Unverified,
    };
    let directory = node.2.open_dir("swap-endpoints").map_err(read_error)?;
    private::check_private_dir(&directory).map_err(read_error)?;
    let bytes = private::read(&directory, &format!("{chain}.json"), 4096).map_err(read_error)?;
    let binding: Counterchain = serde_json::from_slice(&bytes).map_err(|_| Code::Unsupported)?;
    if binding.endpoint.trim().is_empty()
        || binding.contract.trim().is_empty()
        || binding.endpoint_unit != unit
        || binding.contract_unit != unit
    {
        return Err(Code::Unsupported);
    }

    let items = [
        ("amount", amount, "nacre-base-units"),
        ("refund_height", i128::from(refund), "nacre-work-blocks"),
        (
            "work_blocks_until_refund",
            i128::from(blocks),
            "nacre-work-blocks",
        ),
        ("counter_deadline", i128::from(counter), unit),
        ("work_delay_risk", 1, "flag"),
        ("reorg_risk", 1, "flag"),
        ("counterparty_timing_risk", 1, "flag"),
    ]
    .map(|(name, value, unit)| {
        Value::Object(
            [
                ("at".into(), at_value(at)),
                ("name".into(), Value::String(name.into())),
                ("value".into(), Value::String(value.to_string())),
                ("unit".into(), Value::String(unit.into())),
            ]
            .into(),
        )
    });
    let codec = OperationCodec::new("wallet/swap-plan")?;
    node.1
        .page_admitted(
            &intent.principal,
            &codec,
            &input,
            &node.0,
            (intent.branch, at),
            |_, offset, count| {
                Ok(items
                    .into_iter()
                    .skip(offset as usize)
                    .take(count)
                    .collect())
            },
        )
        .map(|page| page.into_value())
}
