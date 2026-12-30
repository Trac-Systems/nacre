//! Safe historical context for checked status and mining reads.

use nacre_order::node::At;

use super::{branch, codec, codec::Value, manifest::schema::Code};

pub(super) const FINALITY_STOP: &str =
    "Finality conflict. Advancement is stopped pending explicit recovery.";
const RETRY: &str = "Retry the read.";
const HISTORICAL: &str = "\nHistorical checked At ";
const WARNING: &str = "\nHistorical warning ";
pub(super) const VM_PREPARING: &str = "RandomX VM preparation is in progress.";
pub(super) const VM_FAILED: &str = "RandomX VM preparation failed.";
pub(super) const VM_UNAVAILABLE: &str = "RandomX VM readiness is unavailable for the next key.";
pub(super) const COVERAGE: &str = "Local score-check coverage is unavailable.";
pub(super) const OBLIGATIONS_REOPEN: &str = "Protected work storage needs to be reopened.";
pub(super) const OBLIGATIONS_BRANCH: &str = "Protected work needs review after a branch change.";
pub(super) const OBLIGATIONS_PENDING: &str =
    "Protected work remains pending. Review it before resuming.";
pub(super) const CLAIMS: &str =
    "Head work and improvements include claims beyond the verified boundary.";
pub(super) const PEER_CLAIMS: &str =
    "Peers advertise descendants beyond the checked tip. They remain unchecked claims.";
pub(super) const SEED_LOSS: &str =
    "No usable direct peer. Showing the last checked tip until a peer reconnects.";
pub(super) const PEER_WAITING: &str =
    "Waiting for data that no connected peer has supplied. The suffix stays unchecked.";
pub(super) const PEER_REJECTED: &str = "A peer branch failed its checks and was excluded.";
pub(super) const PEER_COPY: &str =
    "A peer sent a copy that failed its digest. It was requested again.";
pub(super) const PEER_FORK: &str =
    "A peer branch forks at an interior checked block. Following it needs a checked parent export.";
/// The attached principal's own unsettled records follow the pending
/// alert in this exact grammar, always closed by `OWNED_REVIEW`.
pub(super) const OWNED: &str = "Yours: ";
pub(super) const OWNED_REVIEW: &str = "Do not resend. An unsent record can be closed by its owner. \
     Others settle only at a finalized checked outcome, and stop stays busy until then.";
/// The owned trailer's share of the 4096-byte warning, so a historical hint
/// that carries it stays within the Text bound.
pub(super) const OWNED_BYTES: usize = 1024;
pub(super) const OWNED_PROGRESS: [&str; 5] = [
    "prepared, not sent",
    "sent, unconfirmed",
    "included",
    "cancelled, still occupied",
    "needs review after a branch change",
];

fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parse one owned item, `edit 1a2b3c4d sent, unconfirmed, last 27`, up to
/// its `;` or `.` terminator. Returns the terminator and the rest.
fn owned_item(text: &str) -> Option<(char, &str)> {
    let (kind, rest) = text.split_at_checked(4)?;
    let field = match kind {
        "edit" => "last ",
        "exam" => "draw_height ",
        _ => return None,
    };
    let rest = rest.strip_prefix(' ')?;
    let (label, rest) = rest.split_at_checked(8)?;
    if !label
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    let rest = rest.strip_prefix(' ')?;
    let rest = OWNED_PROGRESS
        .iter()
        .find_map(|progress| rest.strip_prefix(progress))?
        .strip_prefix(", ")?;
    let end = rest.find([';', '.'])?;
    let (deadline, rest) = rest.split_at(end);
    if deadline != "unassigned" && decimal(deadline.strip_prefix(field)?).is_none() {
        return None;
    }
    let terminator = rest.chars().next()?;
    Some((terminator, &rest[1..]))
}

/// The rest after one complete owned trailer, or None if `text` does not
/// start with exactly the grammar the status owner writes.
fn owned_trailer(text: &str) -> Option<&str> {
    let (count, mut rest) = text.strip_prefix(OWNED)?.split_once(" pending.")?;
    let total = decimal(count)?;
    let mut shown = 0;
    while let Some(item) = rest.strip_prefix(' ') {
        if !(item.starts_with("edit ") || item.starts_with("exam ")) {
            break;
        }
        let (terminator, after) = owned_item(item)?;
        shown += 1;
        rest = after;
        if terminator == '.' {
            break;
        }
    }
    if shown > total || (shown == 0 && total == 0) {
        return None;
    }
    if shown < total {
        rest = rest.strip_prefix(&format!(" +{} more.", total - shown))?;
    }
    rest.strip_prefix(' ')?.strip_prefix(OWNED_REVIEW)
}

pub(super) fn tracks(operation: &str) -> bool {
    matches!(
        operation,
        "work/mining-status" | "work/mining-exposure" | "node/status" | "node/start-info"
    )
}

#[derive(Clone, Debug)]
pub(super) struct Checked {
    pub(super) at: At,
    pub(super) warning: String,
}

impl Checked {
    pub(super) fn capture(value: &Value, fallback: At) -> Option<Self> {
        let at = value
            .get("at")
            .or_else(|| value.get("verified"))
            .map(branch::at)
            .transpose()
            .ok()?
            .unwrap_or(fallback);
        let warning = value.get("warning").and_then(Value::as_str).unwrap_or("");
        safe_warning(warning).then(|| Self {
            at,
            warning: warning.to_owned(),
        })
    }
}

/// No status text from an unchecked response is forwarded. Only known warnings,
/// canonical checked positions and the two fixed diagnostic hints are accepted.
fn safe_warning(warning: &str) -> bool {
    if super::host_state::Warning::labels().any(|label| label == warning) {
        return true;
    }
    let mut remaining = warning;
    for choices in [
        &[super::network_switch::MOVED][..],
        &[FINALITY_STOP][..],
        &[VM_PREPARING, VM_FAILED, VM_UNAVAILABLE][..],
        &[COVERAGE][..],
        &[OBLIGATIONS_REOPEN, OBLIGATIONS_BRANCH, OBLIGATIONS_PENDING][..],
        &[CLAIMS][..],
    ] {
        if let Some(after) = choices.iter().find_map(|text| remaining.strip_prefix(text)) {
            remaining = after.strip_prefix(' ').unwrap_or(after);
            // The owned trailer follows only an obligation alert.
            if choices.contains(&OBLIGATIONS_PENDING)
                && let Some(after) = owned_trailer(remaining)
            {
                remaining = after.strip_prefix(' ').unwrap_or(after);
            }
        }
    }
    remaining.is_empty()
}

impl Checked {
    fn hint(&self) -> String {
        let at = self.at;
        let id = blake3::Hash::from_bytes(at.block_id).to_hex();
        let warning = if self.warning.is_empty() {
            "none"
        } else {
            &self.warning
        };
        format!(
            "{HISTORICAL}{}/{}/{} {id}{WARNING}{warning}",
            at.network, at.fork, at.height
        )
    }
}

pub(super) fn hint(code: Code, stopped: bool, previous: Option<&Checked>) -> String {
    let base = match code {
        Code::MissingData => RETRY,
        Code::Unverified if stopped => FINALITY_STOP,
        _ => "",
    };
    match previous {
        Some(checked) => format!("{base}{}", checked.hint()).trim_start().to_owned(),
        None => base.to_owned(),
    }
}

pub(super) fn safe_text(code: Code, hint: &str) -> (&str, &str) {
    if let Some(reason) = crate::failure::RefusalReason::from_hint(code, hint) {
        return reason.text();
    }
    let (message, fallback) = crate::failure::generic_error_text(code);
    (message, safe_hint(code, hint).unwrap_or(fallback))
}

pub(super) fn safe_hint(code: Code, hint: &str) -> Option<&str> {
    let base = match code {
        Code::MissingData => RETRY,
        Code::Unverified if hint.starts_with(FINALITY_STOP) => FINALITY_STOP,
        Code::Unverified => "",
        _ => return None,
    };
    let suffix = hint.strip_prefix(base)?;
    if suffix.is_empty() {
        return Some(hint);
    }
    let (at, warning) = suffix
        .strip_prefix(if base.is_empty() {
            HISTORICAL.trim_start()
        } else {
            HISTORICAL
        })?
        .split_once(WARNING)?;
    let (position, id) = at.split_once(' ')?;
    let mut parts = position.split('/');
    let network = parts.next()?.parse::<u32>().ok()?;
    let fork = parts.next()?.parse::<u32>().ok()?;
    let height = parts.next()?.parse::<u64>().ok()?;
    let block_id = *blake3::Hash::from_hex(id).ok()?.as_bytes();
    if warning != "none" && !safe_warning(warning) {
        return None;
    }
    let checked = Checked {
        at: At {
            network,
            fork,
            height,
            block_id,
        },
        warning: if warning == "none" {
            String::new()
        } else {
            warning.to_owned()
        },
    };
    (self::hint(code, base == FINALITY_STOP, Some(&checked)) == hint).then_some(hint)
}

#[cfg_attr(test, derive(Debug))]
pub(crate) struct Error {
    pub(super) code: Code,
    pub(super) deadline: Option<Value>,
    hint: String,
}

impl Error {
    pub(super) fn diagnosed(code: Code, stopped: bool, previous: Option<&Checked>) -> Self {
        Self {
            code,
            deadline: None,
            hint: hint(code, stopped, previous),
        }
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>, Code> {
        let (message, hint) = crate::failure::interface_error_text(self.code);
        codec::encode_error_with_text(
            self.code,
            self.deadline.as_ref(),
            (
                message,
                if self.hint.is_empty() {
                    hint
                } else {
                    &self.hint
                },
            ),
        )
    }
}

impl From<Code> for Error {
    fn from(code: Code) -> Self {
        Self {
            code,
            deadline: None,
            hint: String::new(),
        }
    }
}

#[cfg(test)]
mod owned_tests {
    use super::*;

    fn trailer(items: &str) -> String {
        format!("{OBLIGATIONS_PENDING} {OWNED}{items} {OWNED_REVIEW}")
    }

    #[test]
    fn only_the_exact_owned_trailer_is_a_safe_warning() {
        for items in [
            "1 pending. exam 1a2b3c4d prepared, not sent, unassigned.",
            "2 pending. edit 00ff00ff sent, unconfirmed, last 18; exam 1a2b3c4d included, draw_height 14.",
            "3 pending. edit 00ff00ff cancelled, still occupied, last 0. +2 more.",
            "9 pending. +9 more.",
        ] {
            let warning = trailer(items);
            assert!(safe_warning(&warning), "{warning}");
            assert!(safe_warning(&format!("{warning} {CLAIMS}")), "{warning}");
            assert!(
                safe_warning(&format!("{FINALITY_STOP} {warning}")),
                "{warning}"
            );
        }
        for items in [
            // Count, remainder and terminator mismatches.
            "0 pending.",
            "01 pending. +1 more.",
            "1 pending. exam 1a2b3c4d prepared, not sent, unassigned. +1 more.",
            "2 pending. exam 1a2b3c4d prepared, not sent, unassigned.",
            "1 pending. exam 1a2b3c4d prepared, not sent, unassigned",
            // Wrong field for the kind, uppercase or short label, free text.
            "1 pending. exam 1a2b3c4d prepared, not sent, last 4.",
            "1 pending. edit 1A2B3C4D prepared, not sent, last 4.",
            "1 pending. edit 1a2b3c4 prepared, not sent, last 4.",
            "1 pending. edit 1a2b3c4d secret bytes, last 4.",
            "1 pending. edit 1a2b3c4d included, last 04.",
        ] {
            let warning = trailer(items);
            assert!(!safe_warning(&warning), "{warning}");
        }
        // The trailer needs its alert and its closing note.
        assert!(!safe_warning(&format!(
            "{OWNED}1 pending. exam 1a2b3c4d included, unassigned. {OWNED_REVIEW}"
        )));
        assert!(!safe_warning(&format!(
            "{OBLIGATIONS_PENDING} {OWNED}1 pending. exam 1a2b3c4d included, unassigned."
        )));
    }
}
