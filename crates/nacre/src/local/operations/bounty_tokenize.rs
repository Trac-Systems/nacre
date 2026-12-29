use super::{Registration, Start, Code, Value};
use crate::local::bounty;

pub(super) const OWNER: Registration = Registration::new(bounty::TOKENIZE, start);

fn start(call: Start<'_>) -> Result<Value, Code> {
    bounty::tokenize(call)
}
