//! Safety evidence under the founding profile: the 58 and 59 records,
//! Receipt 2 with its proof envelopes, the action meter and dispatch.

pub use crate::auth::evidence_records::*;

mod dispatch;
mod receipt;

pub use dispatch::*;
pub use receipt::*;
