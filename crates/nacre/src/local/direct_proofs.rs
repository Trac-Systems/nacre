//! Spec 12 §4.1 verdicts at a checked point.

use nacre_codec::{Decode, ListProof, Reader};
use nacre_ledger::{AuthorityPolicy, SettlementState, SignedTx};
use nacre_order::node::{ReadPin, Select};
use nacre_state::LedgerProof;

use super::{
    branch::{at_value, read_code},
    codec::Value,
    daemon::Node,
    manifest::schema::Code,
    objects::{BALANCE_PROOF, Reference},
    registry::Start,
};

pub(super) fn start(call: Start<'_>, kind: &str) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let reference = Reference::from_value(input.get("proof").ok_or(Code::InvalidArgument)?, kind)?;
    let objects = node.7.publisher();
    let object = match kind {
        BALANCE_PROOF => objects.resolve_balance_proof(&intent.principal, &pin, reference)?,
        _ => objects.resolve_import(&intent.principal, &pin, reference)?,
    };

    // The ancestry codec checks every complete header ID and link against
    // the replay-checked publication. No separate work is left to check.
    if kind == "Ancestry" {
        return Ok(verdict(
            &pin,
            true,
            "Verified ancestry on the checked branch.",
        ));
    }

    let mut raw = Vec::new();
    object.copy_to(&mut raw)?;
    let (valid, detail) = match kind {
        BALANCE_PROOF => state(&pin, &raw)?,
        "TxProof" => settlement(&pin, &raw, false)?,
        "ReceiptProof" => settlement(&pin, &raw, true)?,
        _ => return Err(Code::Internal),
    };
    Ok(verdict(&pin, valid, detail))
}

fn verdict<D>(pin: &ReadPin<'_, D>, valid: bool, detail: &str) -> Value {
    Value::Object(
        [
            ("at".into(), at_value(pin.at())),
            ("valid".into(), Value::Bool(valid)),
            ("detail".into(), Value::String(detail.into())),
        ]
        .into(),
    )
}

fn state<D>(pin: &ReadPin<'_, D>, raw: &[u8]) -> Result<(bool, &'static str), Code> {
    // The object resolver already checked the v2 framing and its block ID.
    let mut reader = Reader::new(raw);
    reader.take(34).map_err(|_| Code::Unverified)?;
    let state = SettlementState::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let leaf = LedgerProof::decode_exact(reader.remaining_bytes()).map_err(|_| Code::Unverified)?;
    let expected = pin
        .header()
        .map_or(pin.genesis().initial_state, |h| h.state);
    // The request supplies no unhashed ledger key. Authenticate the exact
    // embedded key and value against the state already accepted by replay.
    if expected != state.hash() {
        return Ok((false, "State commitment differs from the checked point."));
    }
    match leaf.verify(&state.ledger, leaf.key(), |_, value| {
        value.take(value.remaining()).map(|_| ())
    }) {
        Ok(Some(())) => Ok((true, "Verified state inclusion.")),
        Ok(None) => Ok((true, "Verified state absence.")),
        Err(_) => Ok((false, "State path does not match the checked commitment.")),
    }
}

fn settlement<D>(
    pin: &ReadPin<'_, D>,
    raw: &[u8],
    receipt: bool,
) -> Result<(bool, &'static str), Code> {
    let policy = AuthorityPolicy::from_table(
        pin.transaction_parameters()
            .map_err(|error| read_code(&error))?,
    )
    .map_err(|_| Code::Unverified)?;
    let verifier = pin.settlement().map_err(|error| read_code(&error))?;
    let inclusion_offset = if receipt { 36 } else { 34 };
    let mut reader = Reader::new(raw);
    reader
        .take(inclusion_offset)
        .map_err(|_| Code::Unverified)?;
    let signed = SignedTx::read(&mut reader, policy).map_err(|_| Code::Unverified)?;
    let path = ListProof::decode(&mut reader).map_err(|_| Code::Unverified)?;
    let id = signed.identity().0;
    let index = path.index();
    let (valid, detail) = if receipt {
        (
            verifier.verify_receipt(raw, id, index).is_ok(),
            "Verified transaction, witness and receipt inclusion.",
        )
    } else {
        (
            verifier.verify_tx(raw, id, index).is_ok(),
            "Verified transaction and witness inclusion.",
        )
    };
    Ok(if valid {
        (true, detail)
    } else {
        (false, "Settlement paths do not match the checked block.")
    })
}
