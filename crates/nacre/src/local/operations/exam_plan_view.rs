use super::{Code, Registration, Start, Value};

/// The frozen plan view of one start, as Metric rows (spec 05 Plan and View
/// reads; spec 13 §2).
pub(super) const OWNER: Registration = Registration::new(OPERATION, start);

const OPERATION: &str = "exam/plan-view";

fn start(call: Start<'_>) -> Result<Value, Code> {
    use crate::local::{
        branch::{at_value, decimal_field, read_code},
        codec::OperationCodec,
        daemon::{Node, object},
    };

    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let start = decimal_field(&input, "start")?;
    let codec = OperationCodec::new(OPERATION)?;
    let page = node.1.page_admitted(
        &intent.principal,
        &codec,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| {
            let rows = pin
                .exam_plan_rows(start)
                .map_err(|error| read_code(&error))?;
            let at = at_value(pin.at());
            let skip = usize::try_from(offset).map_err(|_| Code::StaleCursor)?;
            Ok(rows
                .into_iter()
                .skip(skip)
                .take(count)
                .map(|row| {
                    object([
                        ("at", at.clone()),
                        ("name", Value::String(row.name)),
                        ("value", Value::String(row.value.to_string())),
                        ("unit", Value::String(row.unit.into())),
                    ])
                })
                .collect())
        },
    )?;
    Ok(page.into_value())
}
