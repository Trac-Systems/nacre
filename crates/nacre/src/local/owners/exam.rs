use nacre_exam::View;

use super::*;

pub(super) const CODECS: &[Codec] = &[Codec::new(
    "View",
    Id::Owner(HashContext::ExamView),
    cap::<291>,
    nbe::<View>,
)];
