//! The human choice of a history after a finality stop (spec 06 Finality and
//! recovery, spec 12 §4 and spec 13 §3).
//!
//! `nacre node finality-recover --history <At>` runs on the stopped node's
//! private terminal under its writer lock. It shows both retained histories,
//! requires the full block ID of the chosen tip and records the decision in
//! `governance/finality.json`. The next `nacre node start` applies it through
//! the order journal before the node follows any peer. The daemon and MCP
//! keep their human-action-required guard for this row.

use std::{collections::BTreeMap, io, path::Path, process::ExitCode};

use nacre_codec::Hash;
use nacre_order::node::{At, Coordinator, FinalityChoice, FinalityHistory, History};

use crate::{failure::Failure, status::Objects};

use super::{
    branch,
    cli::{
        human_terminal, terminal_failure, wallet_allowance, wallet_failure, with_stopped_archive,
    },
    codec::Value,
    daemon::startup_failure,
    launcher::{self, RootKind},
    manifest::schema::Code,
    private,
    upgrades::Governance,
};

pub(super) const RECOVER: &str = "node/finality-recover";
const FILE: &str = "finality.json";
const FILE_BYTES: u64 = 4096;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Point {
    network: u32,
    fork: u32,
    height: u64,
    block_id: String,
}

impl From<At> for Point {
    fn from(at: At) -> Self {
        Self {
            network: at.network,
            fork: at.fork,
            height: at.height,
            block_id: hex(at.block_id),
        }
    }
}

/// The confirmed choice, bound to the exact stop it resolves.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    version: u8,
    kind: String,
    selected: Point,
    alternative: Point,
    common_ancestor: Point,
    fault: Option<Point>,
    finalized: Point,
    history: String,
}

impl Decision {
    fn new(choice: &FinalityChoice, history: History) -> Self {
        let conflict = &choice.conflict;
        Self {
            version: 1,
            kind: kind(choice).into(),
            selected: choice.selected.tip.into(),
            alternative: conflict.alternative.into(),
            common_ancestor: conflict.common_ancestor.into(),
            fault: conflict.fault.map(Point::from),
            finalized: choice.finalized.into(),
            history: label(history).into(),
        }
    }

    fn history(&self) -> Option<History> {
        match self.history.as_str() {
            "selected" => Some(History::Selected),
            "alternative" => Some(History::Alternative),
            _ => None,
        }
    }
}

fn kind(choice: &FinalityChoice) -> &'static str {
    if choice.conflict.fault.is_some() {
        "proven-error"
    } else {
        "superior-history"
    }
}

fn label(history: History) -> &'static str {
    match history {
        History::Selected => "selected",
        History::Alternative => "alternative",
    }
}

fn hex(id: Hash) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn storage(error: io::Error) -> Failure {
    Failure::startup_io(error, Code::Unavailable.into())
}

/// The history whose tip the operator named. After a proven error the
/// stopped publication is no longer a checked history.
fn chosen(choice: &FinalityChoice, tip: At) -> Result<History, Failure> {
    if tip == choice.selected.tip {
        if choice.conflict.fault.is_some() {
            return Err(Code::Unverified.into());
        }
        Ok(History::Selected)
    } else if tip == choice.alternative.tip {
        Ok(History::Alternative)
    } else {
        Err(Code::StaleReference.into())
    }
}

fn line(name: &str, history: &FinalityHistory) -> String {
    format!(
        "{name} history: tip height {height}, block {id}, chainwork {work}, {blocks} block(s) after the shared block.",
        height = history.tip.height,
        id = hex(history.tip.block_id),
        work = history.chainwork,
        blocks = history.blocks,
    )
}

fn review(choice: &FinalityChoice, history: History) -> String {
    let conflict = &choice.conflict;
    let common = conflict.common_ancestor;
    let mut text = vec![
        if conflict.fault.is_some() {
            "Finality stop: a proven error at or below the local pin.".to_owned()
        } else {
            "Finality stop: a superior checked history contradicts the local pin.".to_owned()
        },
        format!(
            "Recorded pin: height {}, block {}.",
            choice.finalized.height,
            hex(choice.finalized.block_id)
        ),
        format!(
            "Last shared block: height {}, block {}.",
            common.height,
            hex(common.block_id)
        ),
    ];
    if let Some(fault) = conflict.fault {
        text.push(format!(
            "Disproven block: height {}, block {}. The selected history through it is not a checked history.",
            fault.height,
            hex(fault.block_id)
        ));
    }
    text.push(line("Selected", &choice.selected));
    text.push(if conflict.fault.is_some() {
        format!(
            "Alternative history: the verified prefix ending at height {}, block {}.",
            choice.alternative.tip.height,
            hex(choice.alternative.tip.block_id)
        )
    } else {
        line("Alternative", &choice.alternative)
    });
    text.push(match history {
        History::Selected => "You chose the selected history. It keeps the recorded pin. \
             This node declines the alternative history for good, however it grows."
            .to_owned(),
        History::Alternative => format!(
            "You chose the alternative history. This node reverses {blocks} block(s) of the \
             selected history, {pinned} of them pinned: their payments, edits and rewards are \
             undone here and are never applied again. The pin moves back to height {height}.",
            blocks = choice.selected.blocks,
            pinned = choice.selected.pinned,
            height = common.height,
        ),
    });
    text.push(
        "The node follows only the chosen history from its next start. Nothing is signed or paid."
            .to_owned(),
    );
    text.push(format!(
        "To confirm, type the full block ID of the chosen tip, {}.",
        hex(match history {
            History::Selected => choice.selected.tip.block_id,
            History::Alternative => choice.alternative.tip.block_id,
        })
    ));
    text.join("\n")
}

fn record(governance: &Governance, decision: &Decision) -> Result<(), Failure> {
    let raw = serde_json::to_vec(decision).map_err(|_| Code::Internal)?;
    let dir = governance.dir(true)?.ok_or(Code::Internal)?;
    private::replace_durable(&dir, FILE, &raw).map_err(storage)
}

/// Record a confirmed choice as the terminal does, for node start tests.
#[cfg(all(test, unix))]
pub(super) fn record_choice(
    governance: &Governance,
    choice: &FinalityChoice,
    history: History,
) -> Result<(), Failure> {
    record(governance, &Decision::new(choice, history))
}

/// `node finality-recover --history <At>` on the stopped node's terminal.
pub(super) fn recover(
    data: Option<&Path>,
    fields: &BTreeMap<String, Value>,
    json: bool,
) -> Result<ExitCode, Failure> {
    let tip = branch::at(fields.get("history").ok_or(Code::InvalidArgument)?)?;
    let mut terminal = human_terminal()?;
    let launcher = launcher::approved(data)?;
    let root = launcher.root(RootKind::Data)?;
    let governance = Governance::open(root)?;
    let history = with_stopped_archive(&launcher, false, |node, same_archive| {
        // Refuse while not stopped: there is nothing to choose between.
        let choice = node
            .finality_choice()
            .map_err(startup_failure)?
            .ok_or(Code::NotFound)?;
        let history = chosen(&choice, tip)?;
        let review = review(&choice, history);
        same_archive()?;
        wallet_allowance(&mut terminal)?;
        let typed = terminal
            .confirm_typed(&review, 2 * 64)
            .map_err(wallet_failure)?;
        if typed.trim_end_matches(['\r', '\n']) != hex(tip.block_id) {
            return Err(Code::Cancelled.into());
        }
        terminal.check_foreground().map_err(terminal_failure)?;
        same_archive()?;
        // Pin the decision while the stopped archive's writer lock is held.
        record(&governance, &Decision::new(&choice, history))?;
        Ok(history)
    })?;
    if json {
        Ok(crate::failure::success_json(r#"{"accepted":true}"#))
    } else {
        Ok(crate::failure::success(
            &format!(
                "Recorded the choice of the {} history. Start the node to follow only that history.\n",
                label(history)
            ),
            false,
        ))
    }
}

/// Apply a recorded choice once, at start and before the node follows
/// any peer. A decision for another stop, or for a node that is no longer
/// stopped, is discarded. The order journal keeps the applied choice.
pub(super) fn resume(
    governance: &Governance,
    node: &mut Coordinator<Objects>,
) -> Result<(), Failure> {
    let Some(dir) = governance.dir(false)? else {
        return Ok(());
    };
    let raw = match private::read(&dir, FILE, FILE_BYTES) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(storage(error)),
    };
    let decision: Decision = serde_json::from_slice(&raw).map_err(|_| Code::Unverified)?;
    let history = decision
        .history()
        .filter(|_| decision.version == 1)
        .ok_or(Code::Unverified)?;
    if let Some(choice) = node.finality_choice().map_err(startup_failure)?
        && Decision::new(&choice, history) == decision
    {
        node.choose_history(&choice, history)
            .map_err(startup_failure)?;
    }
    private::remove(&dir, FILE).map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(height: u64, byte: u8) -> At {
        At {
            network: 4,
            fork: 0,
            height,
            block_id: [byte; 32],
        }
    }

    fn superior() -> FinalityChoice {
        FinalityChoice {
            conflict: nacre_order::node::FinalityConflict {
                alternative: at(26, 2),
                common_ancestor: at(0, 0),
                fault: None,
            },
            finalized: at(1, 1),
            selected: FinalityHistory {
                tip: at(25, 1),
                chainwork: 25,
                blocks: 25,
                pinned: 1,
            },
            alternative: FinalityHistory {
                tip: at(26, 2),
                chainwork: 26,
                blocks: 26,
                pinned: 0,
            },
        }
    }

    #[test]
    fn only_a_named_checked_history_can_be_chosen() {
        let choice = superior();
        assert_eq!(chosen(&choice, at(25, 1)).ok(), Some(History::Selected));
        assert_eq!(chosen(&choice, at(26, 2)).ok(), Some(History::Alternative));
        assert!(matches!(
            chosen(&choice, at(26, 3)),
            Err(Failure::Interface(Code::StaleReference))
        ));
        let mut proven = choice;
        proven.conflict.fault = Some(at(1, 1));
        proven.alternative.tip = at(0, 0);
        assert!(matches!(
            chosen(&proven, at(25, 1)),
            Err(Failure::Interface(Code::Unverified))
        ));
        assert_eq!(chosen(&proven, at(0, 0)).ok(), Some(History::Alternative));
    }

    #[test]
    fn decision_binds_the_exact_stop_and_choice() {
        let choice = superior();
        let decision = Decision::new(&choice, History::Alternative);
        let raw = serde_json::to_vec(&decision).unwrap();
        let read: Decision = serde_json::from_slice(&raw).unwrap();
        assert_eq!(read, decision);
        assert_eq!(read.history(), Some(History::Alternative));
        assert_ne!(Decision::new(&choice, History::Selected), decision);
        let mut other = choice;
        other.finalized = at(2, 1);
        assert_ne!(Decision::new(&other, History::Alternative), decision);
        let mut value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        value["extra"] = serde_json::Value::Bool(true);
        assert!(serde_json::from_value::<Decision>(value).is_err());
        let text = review(&choice, History::Alternative);
        for part in [
            "reverses 25 block(s)",
            "1 of them pinned",
            "back to height 0",
            &hex([2; 32]),
            "Nothing is signed or paid.",
        ] {
            assert!(text.contains(part), "{part}");
        }
        assert!(review(&choice, History::Selected).contains("declines the alternative"));
    }
}
