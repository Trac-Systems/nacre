use nacre_exam::{Document, View};

use super::*;

pub(super) const CODECS: &[Codec] = &[
    Codec::new("View", Id::Owner(HashContext::ExamView), cap::<291>, nbe::<View>),
    Codec::new(
        "Document",
        Id::Transport(26),
        cap::<{ Document::MAX_ENCODED_LEN as u64 }>,
        nbe::<Document>,
    ),
];
