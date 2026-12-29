use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_order::node::Select;

use super::{Code, Registration, Start, Value};
use crate::local::{
    branch::{self, at_value},
    daemon::{Node, object},
    human_tx::safety::number,
    stable::{self, Reason, Refusal, Source, Unavailable},
};

pub(super) const OWNER: Registration = Registration::new("model/selection", read);

fn read(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let source = Source::parse(input.get("source"))?;
    let wait = node.15.wait();
    let conflict = node.0.finality_conflict().map_err(|error| branch::read_code(&error))?;
    let choice = if conflict.is_some() {
        Err(Refusal::Unavailable(Unavailable::new(Reason::FinalityStop)))
    } else {
        let head = node.0.read_on(intent.branch, Select::At(intent.at))
            .map_err(|error| intent.execution_error(&error))?;
        stable::select_at_head(&node.0, head, source, wait)
    };
    let (selection, reason, earliest, missing) = match choice {
        Ok(selection) => (selection.value(), Value::Null, Value::Null, Value::Null),
        Err(Refusal::Code(code)) => return Err(code),
        Err(Refusal::Unavailable(unavailable)) => {
            let reason = match unavailable.reason {
                Reason::Waiting => "too-young",
                Reason::NoCandidate => "none-eligible",
                reason => reason.label(),
            };
            (
                Value::Null,
                Value::String(reason.into()),
                unavailable.earliest.map_or(Value::Null, number),
                unavailable.missing.map_or(Value::Null, |release| {
                    Value::String(URL_SAFE_NO_PAD.encode(release.encode()))
                }),
            )
        }
    };
    Ok(object([
        ("checked", at_value(intent.at)),
        ("selection", selection),
        ("reason", reason),
        ("earliest", earliest),
        ("missing", missing),
        ("wait", number(wait.blocks())),
    ]))
}
