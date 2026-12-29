use nacre_codec::Encode;
use nacre_order::node::Select;

use super::{Code, Registration, Start, Value};
use crate::local::{
    branch::{decimal_field, read_code},
    daemon::Node,
    objects::Reference,
};

pub(super) const OWNER: Registration = Registration::new("exam/view", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let draw_height = decimal_field(&input, "draw_height")?;
    let pin = node
        .0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| intent.execution_error(&error))?;
    let view = pin.exam_view(draw_height).map_err(|error| read_code(&error))?;
    let id = view.hash();
    let (at, bytes) = pin.exam_view_origin(id).map_err(|error| read_code(&error))?;
    let origin = node
        .0
        .read_on(intent.branch, Select::At(at))
        .map_err(|error| intent.execution_error(&error))?;
    let reference = Reference::declared("View", bytes, id)?;
    node.7
        .publisher_mut()
        .retain_published(
            &intent.principal,
            &origin,
            reference,
            &mut view.encode_to_vec().as_slice(),
        )
        .map(Reference::into_value)
}
