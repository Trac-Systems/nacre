//! Incremental text of a generation as it is produced.
//!
//! Generation starts inside the thinking span, as the profile 0 template's
//! `<|assistant|><think>` leaves it. IDs before `</think>` are reasoning,
//! IDs after it are content until the first call frame or stop. Each span is
//! decoded byte-exactly, holding back an incomplete UTF-8 sequence, so the
//! deltas concatenate to the spans `parse_output` decodes. Calls are sent
//! whole once the final parse has validated them. Anything the final parse
//! must refuse stops the deltas early, and the reply then ends in an error.

use std::sync::Arc;

use nacre_text::{CALL_OPEN, THINK_CLOSE, THINK_OPEN, Tokenizer, is_framing, is_stop};

use super::super::chat::Parsed;

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum Delta {
    Reasoning(String),
    Content(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reasoning,
    Content,
    Calls,
    Halted,
}

pub(super) struct Deltas {
    tokenizer: Arc<Tokenizer>,
    phase: Phase,
    pending: Vec<u8>,
    reasoning: String,
    content: String,
}

impl Deltas {
    pub(super) fn new(tokenizer: Arc<Tokenizer>) -> Self {
        Self {
            tokenizer,
            phase: Phase::Reasoning,
            pending: Vec::new(),
            reasoning: String::new(),
            content: String::new(),
        }
    }

    /// The next generated ID, in order, and any text it completes.
    pub(super) fn push(&mut self, id: u32) -> Option<Delta> {
        match self.phase {
            Phase::Reasoning if id == THINK_CLOSE => return self.enter(Phase::Content),
            Phase::Reasoning if id == THINK_OPEN || is_stop(id) => return self.halt(),
            Phase::Content if id == CALL_OPEN => return self.enter(Phase::Calls),
            Phase::Content if is_framing(id) => return self.halt(),
            Phase::Reasoning | Phase::Content => {}
            Phase::Calls | Phase::Halted => return None,
        }
        let Ok(bytes) = self.tokenizer.decoded_token(id) else {
            return self.halt();
        };
        self.pending.extend_from_slice(bytes);
        let valid = match std::str::from_utf8(&self.pending) {
            Ok(_) => self.pending.len(),
            // An incomplete final sequence waits for the next ID.
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            Err(_) => return self.halt(),
        };
        if valid == 0 {
            return None;
        }
        let text =
            String::from_utf8(self.pending.drain(..valid).collect()).expect("checked UTF-8 prefix");
        Some(if self.phase == Phase::Reasoning {
            self.reasoning.push_str(&text);
            Delta::Reasoning(text)
        } else {
            self.content.push_str(&text);
            Delta::Content(text)
        })
    }

    /// True if the streamed text is exactly the parsed reasoning and content.
    pub(super) fn matches(&self, parsed: &Parsed) -> bool {
        self.pending.is_empty()
            && self.reasoning == parsed.reasoning
            && self.content == parsed.content
    }

    fn enter(&mut self, next: Phase) -> Option<Delta> {
        // A span must end on a whole character to decode.
        self.phase = if self.pending.is_empty() {
            next
        } else {
            Phase::Halted
        };
        None
    }

    fn halt(&mut self) -> Option<Delta> {
        self.phase = Phase::Halted;
        None
    }
}
