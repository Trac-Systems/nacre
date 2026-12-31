use nacre_order::node::Select;

use super::{Code, Registration, Start, Value};
use crate::local::{codec::OperationCodec, daemon::Node};

const NAME: &str = "exam/inventory";
pub(super) const OWNER: Registration = Registration::new(NAME, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let head = || node.0.read(Select::Head).map_err(|error| intent.execution_error(&error));
    let pin = head()?;
    if pin.snapshot() != intent.branch || pin.at() != intent.at {
        return Err(intent.stale());
    }
    let cache = &mut node.7.publisher_mut().exam_inventory;
    cache.select(&node.2, &node.0, &pin)?;
    let inventory = cache.current()?;
    let page = node.1.page_bound(
        &intent.principal,
        &OperationCodec::new(NAME)?,
        &input,
        (intent.branch, intent.at, inventory.binding_id),
        |limit, cursor| inventory.page(limit, cursor),
    )?;
    if head()?.snapshot() != intent.branch {
        return Err(intent.stale());
    }
    if let Some(last) = page.items.last() {
        let index = super::super::branch::decimal_field(last, "index")?;
        inventory.issue(&intent.principal, index + 1);
    }
    Ok(page.into_value())
}
