use nacre_codec::{Encode, VarU64};
use nacre_ledger::ExamSeal;
use nacre_order::node::ReadPin;

use super::{Code, Failure, Review, hex};
use crate::local::{
    exam_post,
    launcher::Launcher,
    obligations::{Enrollment, Kind, Obligations},
    roots::Root,
};

pub(super) fn draft(
    launcher: &Launcher,
    pin: &ReadPin<'_>,
    terms: ExamSeal,
) -> Result<Vec<u8>, Failure> {
    let action = exam_post::draft(launcher, terms, [0; 32])?;
    if pin.next_exam_transition()
        || terms.base != exam_post::base(pin)
        || terms.deposit != exam_post::deposit(pin, action.len())?
    {
        return Err(Code::StaleReference.into());
    }
    Ok(action)
}

pub(super) fn describe(terms: ExamSeal, length: usize) -> String {
    format!(
        "Exam seal, base {}, kind {}, digest {}, tagged public opening length {} bytes\nMaximum principal burn {} in addition to fees\nOnly the seal is public now. A later opening can permanently publish the original, attribution, provenance and tokens for one trial. Omission, duplicate material, contention, interruption or a base change can cost the entire deposit. Each height allows four seal attempts including failures. A seal does not reserve an opening slot.\n",
        hex(terms.base),
        terms.kind,
        hex(terms.digest),
        length,
        terms.deposit,
    )
}

pub(super) fn retain(
    data: &Root,
    principal: &str,
    pin: &ReadPin<'_>,
    review: &Review<'_>,
    raw: &[u8],
    action: &[u8],
    attempted: bool,
) -> Result<(), Failure> {
    let mut store = Obligations::open(data)?;
    let mut material = VarU64(action.len() as u64).encode_to_vec();
    material.extend_from_slice(action);
    material.extend_from_slice(raw);
    store.retain_exam(
        principal,
        pin,
        Enrollment {
            id: review.id,
            submission: review.id,
            kind: Kind::Exam,
            at: review.at,
        },
        &material,
        review.tx.valid_until(),
        attempted,
    )?;
    Ok(())
}
