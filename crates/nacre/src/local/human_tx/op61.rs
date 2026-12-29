use nacre_ledger::{EXAM_DELAY, ExamOpen, SealEscrow};
use nacre_order::node::ReadPin;

use super::{Code, hex};
use crate::local::exam_post;

pub(super) fn window(
    pin: &ReadPin<'_>,
    open: &ExamOpen,
    sender: [u8; 32],
) -> Result<SealEscrow, Code> {
    window_until(pin, open, sender).map(|(seal, _)| seal)
}

/// The checked seal and the last height whose block can include the opening.
pub(super) fn window_until(
    pin: &ReadPin<'_>,
    open: &ExamOpen,
    sender: [u8; 32],
) -> Result<(SealEscrow, u64), Code> {
    let ledger = pin.ledger().ledger();
    let seal = ledger.active_exam_seal(&open.seal).ok_or(Code::NotFound)?;
    if seal.sender != sender || !open.matches(seal) || open.terms().base != exam_post::base(pin) {
        return Err(Code::StaleReference);
    }
    let (attempt, _) = seal.assigned.ok_or(Code::StaleReference)?;
    let trial = pin
        .training_trial(attempt.start)
        .map_err(|error| crate::local::branch::read_code(&error))?;
    let heights = trial.heights;
    let head = pin.at().height;
    if !(heights.c..heights.s.saturating_sub(1)).contains(&head)
        || heights.s.checked_sub(heights.c) != Some(1 + EXAM_DELAY as u64)
        || pin.ancestor(heights.c).is_err()
        || pin.next_exam_transition()
    {
        return Err(Code::StaleReference);
    }
    Ok((*seal, heights.s - 1))
}

pub(super) fn describe(open: &ExamOpen, seal: SealEscrow) -> String {
    format!(
        "Exam opening for seal {}\nOpening fee is separate. Agreement returns {} at height {}. A mismatch burns it immediately. Without a completed opening it burns at height {}. A revert leaves the seal pending and can cost fees. The disclosed post can enter only its assigned trial and remains public permanently.\n{}\n",
        hex(open.seal),
        seal.terms.deposit,
        seal.deadline() + seal.maturity,
        seal.deadline(),
        open.disclosure(),
    )
}
