//! Node-local upgrade policy for sealed exam posts (05 Sealed exam posts,
//! 08 §6.6). This is not a validity rule: blocks from other producers that
//! contain actions 56 or 57 are still validated normally, and a producer may
//! always omit transactions (06, 08 §5).
//!
//! Earlier releases decoded an agreed opening in the View under a Tx
//! version derived from the catalog instead of the rules of its inclusion
//! block. On the founding profile (Tx 3) they reject every block at the
//! draw of a trial with an agreed opening. Until the network has upgraded,
//! this node therefore pauses exam posting by default:
//!
//! * its producer omits 56 and 57 transactions from its own templates,
//!   whether queued here, released on schedule or supplied by a peer;
//! * its relay neither stages nor forwards them;
//! * `nacre exam post`, `prepare`, `open` and `open-seal` refuse.
//!
//! Existing seals stay pending. A deposit whose opening does not complete
//! burns at its trial's landing height b (08 §6.6), so the refusal says so.
//!
//! The one setting is the environment variable `NACRE_EXAM_POSTING`. Any
//! value but `resume`, or none, keeps the pause. Set
//! `NACRE_EXAM_POSTING=resume` for both the node and the CLI to turn it off.

use std::ffi::OsStr;

use nacre_codec::Hash;

use super::{
    human_tx::{TxClass, hex},
    manifest::schema::Code,
};
use crate::failure::Failure;

pub(super) const SETTING: &str = "NACRE_EXAM_POSTING";
pub(super) const RESUME: &str = "resume";
pub(super) const MESSAGE: &str =
    "Exam posting is paused on this node until the network has upgraded.";

/// The setting of this process.
pub(super) fn paused() -> bool {
    paused_by(std::env::var_os(SETTING).as_deref())
}

/// Only the exact value `resume` turns the pause off.
pub(super) fn paused_by(value: Option<&OsStr>) -> bool {
    value != Some(OsStr::new(RESUME))
}

/// Whether this node's producer templates and relay carry a transaction of
/// `class`. Exam posts are the sole actions 56 and 57.
pub(super) fn carries(paused: bool, class: TxClass) -> bool {
    !paused || class != TxClass::Exam
}

/// Drop every exam post from one list of signed transactions bound for a
/// local template or the relay.
pub(super) fn retain(paused: bool, signed: &mut Vec<Vec<u8>>) {
    if paused {
        signed.clear();
    }
}

/// The plain refusal of a new seal or an opening. `seal` names the
/// existing seal an opening would have consumed.
pub(super) fn refusal(seal: Option<Hash>) -> Failure {
    let mut hint = String::new();
    if let Some(id) = seal {
        hint.push_str(&format!(
            "Seal {} stays pending and is not opened by this node. ",
            hex(id)
        ));
    }
    hint.push_str(
        "Existing seals stay pending: an unresolved deposit burns at its trial's landing \
         height unless its opening completes before then. List this wallet's posts with \
         `nacre exam posts`. ",
    );
    hint.push_str(&format!(
        "After the network has upgraded, set {SETTING}={RESUME} for the node and the CLI \
         to post again."
    ));
    Failure::StatusRead {
        code: Code::Unavailable,
        message: MESSAGE,
        hint,
    }
}

/// Refuse the exam commands while the pause holds.
pub(super) fn check(paused: bool, seal: Option<Hash>) -> Result<(), Failure> {
    if paused { Err(refusal(seal)) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_resume_lifts_the_pause() {
        assert!(paused_by(None));
        for value in ["", "0", "off", "Resume", "resume ", "paused"] {
            assert!(paused_by(Some(OsStr::new(value))), "{value:?}");
        }
        assert!(!paused_by(Some(OsStr::new(RESUME))));
    }

    #[test]
    fn the_pause_omits_only_exam_posts() {
        for class in [TxClass::Claim, TxClass::Payment] {
            assert!(carries(true, class));
            assert!(carries(false, class));
        }
        assert!(!carries(true, TxClass::Exam));
        assert!(carries(false, TxClass::Exam));
        let mut signed = vec![vec![1], vec![2]];
        retain(false, &mut signed);
        assert_eq!(signed.len(), 2);
        retain(true, &mut signed);
        assert!(signed.is_empty());
    }

    #[test]
    fn the_refusal_names_the_seal_and_its_burn() {
        assert!(check(false, Some([7; 32])).is_ok());
        let Err(Failure::StatusRead {
            code,
            message,
            hint,
        }) = check(true, Some([7; 32]))
        else {
            panic!("expected the plain refusal");
        };
        assert_eq!(code, Code::Unavailable);
        assert_eq!(
            message,
            "Exam posting is paused on this node until the network has upgraded."
        );
        assert!(hint.contains(&hex([7; 32])), "{hint}");
        assert!(
            hint.contains("burns at its trial's landing height"),
            "{hint}"
        );
        assert!(hint.contains("NACRE_EXAM_POSTING=resume"), "{hint}");
        let Err(Failure::StatusRead { hint, .. }) = check(true, None) else {
            panic!("expected the plain refusal");
        };
        assert!(!hint.contains("Seal "), "{hint}");
    }

    #[test]
    fn exam_commands_refuse_before_any_wallet_or_archive_access() {
        use super::super::{
            codec::Value,
            exam_post,
            human_tx::{self, Operation},
        };
        if !paused() {
            // This test process runs with the pause turned off.
            return;
        }
        let seal = [7; 32];
        let input = Value::Object([("seal".into(), Value::String(hex(seal)))].into());
        for operation in [Operation::Post, Operation::Open, Operation::OpenSeal] {
            let Err(Failure::StatusRead { message, hint, .. }) =
                human_tx::run(None, operation, &input, true)
            else {
                panic!("expected the plain refusal");
            };
            assert_eq!(message, MESSAGE);
            assert!(
                hint.contains("burns at its trial's landing height"),
                "{hint}"
            );
            assert_eq!(
                hint.contains(&hex(seal)),
                operation == Operation::OpenSeal,
                "{hint}"
            );
        }
        assert!(matches!(
            exam_post::prepare(None, &input, true),
            Err(Failure::StatusRead {
                message: MESSAGE,
                ..
            })
        ));
    }
}
