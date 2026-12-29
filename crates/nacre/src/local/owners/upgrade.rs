use nacre_rules::Proposal;

use super::*;

pub(super) const CODECS: &[Codec] = &[Codec::new(
    "Proposal",
    Id::Owner(HashContext::Proposal),
    cap::<2323>,
    nbe::<Proposal>,
)];
