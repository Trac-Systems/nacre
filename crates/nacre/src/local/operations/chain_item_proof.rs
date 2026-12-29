use super::{Code, Registration, Start, Value};

pub(super) const OWNER: Registration = Registration::new("chain/item-proof", start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    use nacre_order::node::Select;

    use crate::local::{
        branch::{at, decimal_field, read_code},
        daemon::Node,
        objects::Reference,
    };

    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let comparison = decimal_field(&input, "comparison")?;
    let position = decimal_field(&input, "position")?;
    let target = at(input.get("at").ok_or(Code::InvalidArgument)?)?;
    let pin = node.0.read_on(intent.branch, Select::At(target));
    let (pin, proof) = match pin {
        Ok(pin) => {
            // The archive scan uses the original u64 coordinates.
            let proof = pin.exam_item_proof(comparison, position).map_err(|error| read_code(&error))?;
            (pin, std::borrow::Cow::Owned(proof))
        }
        Err(nacre_order::node::Failure::WrongBranch) => {
            let pin = node.0.read_on(intent.branch, Select::Head).map_err(|error| intent.execution_error(&error))?;
            let index = pin.retained_item_index(target, comparison, position).map_err(|error| read_code(&error))?;
            let verdict = node.0.verdict(target.block_id, index).filter(|verdict| verdict.upheld).ok_or(Code::WrongBranch)?;
            (pin, std::borrow::Cow::Borrowed(verdict.proof.as_slice()))
        }
        Err(error) => return Err(intent.execution_error(&error)),
    };
    node.7
        .publisher_mut()
        .publish_item_proof(&intent.principal, &pin, &proof)
        .map(Reference::into_value)
}
