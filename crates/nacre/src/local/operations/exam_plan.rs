use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("exam/plan", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use nacre_order::node::Select;

    use crate::local::{
        branch::{at_value, decimal_field, read_code},
        daemon::{Node, object},
        trials::deadline_value,
    };

    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let start = decimal_field(&input, "start")?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let plan = pin
        .exam_plan(start, None)
        .map_err(|error| read_code(&error))?;
    let hash = |id| Value::String(blake3::Hash::from_bytes(id).to_hex().to_string());
    Ok(object([
        ("at", at_value(plan.at)),
        ("deadline", deadline_value(plan.deadline)),
        ("rules", hash(plan.rules)),
        ("pool", hash(plan.pool)),
        ("enabled", Value::Bool(plan.enabled)),
        (
            "plan",
            plan.plan.map_or(Value::Null, |bytes| {
                Value::String(URL_SAFE_NO_PAD.encode(bytes))
            }),
        ),
        ("rows", Value::String(plan.rows.to_string())),
        ("draw", plan.draw.map_or(Value::Null, hash)),
    ]))
}
