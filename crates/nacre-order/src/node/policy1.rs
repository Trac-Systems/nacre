//! Policy-1 node paths. Published networks stay on policy 0, so nothing
//! outside tests reaches these paths before policy 1 is activated.
#![allow(dead_code, reason = "policy-1 node paths before policy 1 is activated")]

pub(super) mod admit;
pub(super) mod bill;
pub(super) mod bridge;
pub(super) mod causal;
pub(super) mod close;
pub(crate) mod columns;
pub(crate) mod exam_plan;
pub(super) mod filing;
pub(super) mod history;
pub(crate) mod journal;
pub(super) mod landing;
pub(super) mod limits;
pub(super) mod migration;
pub(super) mod observations;
pub(super) mod page;
pub(super) mod panel_memory;
pub(crate) mod partial;
pub(crate) mod price;
pub(super) mod produce;
pub(super) mod proof;
pub(super) mod ranges;
pub(super) mod recovery;
pub(super) mod row;
pub(crate) mod sample;
pub(super) mod sibling;
pub(super) mod stats;
pub(super) mod templates;
pub(super) mod transition;
pub(crate) mod trial;
pub(super) mod usage;
pub(super) mod verdict;
