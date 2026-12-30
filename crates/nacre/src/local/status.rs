//! Shared status of one selected head and its independently verified boundary.

use std::collections::BTreeSet;
use std::fmt::Write;

use nacre_codec::Hash;
use nacre_order::{
    Trial,
    node::{self, At, FinalityConflict, ReadPin, Select},
};
use nacre_rules::work_threshold;

use crate::failure::Failure;

use super::light::{self, Light};
use super::{
    branch::{at_value, read_code},
    codec::Value,
    daemon::{Node, object, startup_failure},
    diagnostic::{
        CLAIMS, FINALITY_STOP, OBLIGATIONS_BRANCH, OBLIGATIONS_PENDING, OBLIGATIONS_REOPEN, OWNED,
        OWNED_BYTES, OWNED_PROGRESS, OWNED_REVIEW, PEER_CLAIMS, PEER_COPY, PEER_FORK,
        PEER_REJECTED, PEER_WAITING, SEED_LOSS,
    },
    head::ReadIntent,
    manifest::schema::Code,
    recovered,
    registry::Start,
    telemetry::{CheckerProgress, Telemetry, WorkObservation},
    trials::deadline_value,
};

mod resources;

pub(super) fn is_read(operation: &str) -> bool {
    matches!(operation, "node/status" | "node/start-info")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct StatusAnchor {
    finalized: At,
    conflict: Option<FinalityConflict>,
}

impl StatusAnchor {
    pub(super) fn capture(node: &Node, pin: &ReadPin<'_>) -> Result<Self, Code> {
        Self::from_pin(node, pin).map_err(|error| read_code(&error))
    }

    fn from_pin(node: &Node, pin: &ReadPin<'_>) -> node::Result<Self> {
        Ok(Self {
            finalized: pin.finalized()?,
            conflict: node.0.finality_conflict()?,
        })
    }
}

pub(super) fn read_at<'a>(node: &'a Node, intent: &ReadIntent) -> Result<ReadPin<'a>, Code> {
    // Reopen the frozen diagnostic view only for reads admitted in that stop.
    if let Some(anchor) = intent.status
        && anchor.conflict.is_some()
    {
        let pin = node.0.read_status().map_err(|error| read_code(&error))?;
        if pin.snapshot() != intent.branch
            || pin.at() != intent.at
            || StatusAnchor::capture(node, &pin)? != anchor
        {
            return Err(Code::Unverified);
        }
        return Ok(pin);
    }
    node.0
        .read_on(intent.branch, Select::At(intent.at))
        .map_err(|error| read_code(&error))
}

pub(super) fn start(call: Start<'_>) -> Result<Value, Code> {
    if call.is_policy::<Light>() {
        let (light, light::Intent::Status, _) = call.into_parts::<Light>()? else {
            return Err(Code::Internal);
        };
        return Ok(follower(light));
    }
    let (node, intent, _) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let pin = read_at(node, intent)?;
    let coverage = pin.score_check_coverage().ok();
    project(
        node,
        &pin,
        intent.status.ok_or(Code::Internal)?,
        Telemetry::sample(&pin, coverage),
        Some(&intent.principal),
    )
    .map_err(|error| read_code(&error))
}

pub(super) fn follower(light: &Light) -> Value {
    // A light or sampler writer cannot settle duties, so it reports the
    // nearest assigned one from the store its stop reads (spec 13 §1.1).
    let (pending, alert) = match light.duties() {
        Ok(Some(store)) if store.has_pending() => (store.nearest(), Some(OBLIGATIONS_PENDING)),
        Ok(_) => (None, None),
        Err(_) => (None, Some(OBLIGATIONS_REOPEN)),
    };
    let alerted = |warning: String| {
        let mut warning = super::network_switch::moved_warning(warning);
        if let Some(alert) = alert {
            if !warning.is_empty() {
                warning.push(' ');
            }
            warning.push_str(alert);
        }
        warning
    };
    if let Some(sampler) = &light.sampler {
        let genesis = light.genesis.at;
        return Status {
            kind: "sampler",
            check: "paths",
            sync: "three-archives",
            genesis: genesis.block_id,
            progress: &CheckerProgress {
                head: sampler.candidate(genesis),
                checked: genesis,
                coverage: None,
            },
            claimed: None,
            finalized: genesis,
            conflict: None,
            checkpoint: None,
            claimed_work: 0,
            verified_work: None,
            improvements: 0,
            skipped: &["header-work", "sample-paths", "transition", "score"],
            pending,
            warning: alerted(sampler.warning()),
            work: WorkStatus {
                mode: "skipped",
                definition: None,
                key_height: None,
                key: None,
                difficulty: None,
                threshold: None,
                prepared: false,
                trust: "Archive agreement requires independent operators, at least one honest and reachable archive, and timely independent score audits.",
            },
            sources: sampler.sources(),
            scoring: None,
            follow_reason: Some("archive-sampler"),
            dashboard: Dashboard::read(&light.data, None),
            openai_port: None,
            relay: None,
            relaying: None,
        }
        .value();
    }
    let selected = light.selected;
    Status {
        kind: "light",
        check: "none",
        sync: "headers",
        genesis: light.genesis.at.block_id,
        progress: &CheckerProgress {
            head: selected.at,
            checked: light.genesis.at,
            coverage: None,
        },
        // The light follower has no direct peers.
        claimed: None,
        finalized: light.genesis.at,
        conflict: None,
        checkpoint: None,
        claimed_work: selected.claimed_work,
        verified_work: None,
        improvements: selected.improvements,
        skipped: &["puzzle", "retarget", "transition", "score"],
        pending,
        warning: alerted(light.warning()),
        work: WorkStatus {
            mode: "skipped",
            definition: None,
            key_height: None,
            key: None,
            difficulty: None,
            threshold: None,
            prepared: false,
            trust: &light.trust_status(),
        },
        sources: None,
        scoring: None,
        follow_reason: Some("headers-only"),
        dashboard: Dashboard::read(&light.data, None),
        openai_port: None,
        relay: None,
        relaying: None,
    }
    .value()
}

pub(super) fn local(node: &Node, pin: &ReadPin<'_>) -> Result<Value, Failure> {
    let coverage = pin.score_check_coverage();
    #[cfg(all(unix, nacre_nt1_cli_test))]
    let coverage = super::daemon::descriptor_fixture::file_source("score-coverage", || Ok(()))
        .map_err(nacre_order::node::Failure::Io)
        .and(coverage);
    let coverage = coverage.map_err(startup_failure)?;
    project(
        node,
        pin,
        StatusAnchor::from_pin(node, pin).map_err(startup_failure)?,
        Telemetry::sample(pin, Some(coverage)),
        None,
    )
    .map_err(startup_failure)
}

/// The attached principal's own unsettled records with their Deadline
/// field, nearest first. Other principals' records are never listed. IDs
/// are shortened labels. Material and submission bytes never appear.
fn owned_pending(
    node: &Node,
    principal: &str,
    proven: &BTreeSet<Hash>,
    budget: usize,
) -> Option<String> {
    use super::obligations::{Kind, Progress};

    let mut items: Vec<_> = node
        .5
        .history(principal)
        .filter(|history| {
            history.progress != Progress::Settled && !proven.contains(&history.enrollment.id)
        })
        .map(|history| {
            let (kind, field, due) = match (history.enrollment.kind, history.assignment) {
                (Kind::Safety, _) => (
                    "finding",
                    "deadline",
                    node.5.safety_deadline(history.enrollment.id),
                ),
                (Kind::Edit, window) => ("edit", "last", window.map(|w| w.deadline.heights.b)),
                (Kind::Exam, window) => {
                    ("exam", "draw_height", window.map(|w| w.deadline.heights.s))
                }
            };
            let progress = match history.progress {
                Progress::Prepared => OWNED_PROGRESS[0],
                Progress::TransmissionUncertain => OWNED_PROGRESS[1],
                Progress::Included => OWNED_PROGRESS[2],
                Progress::Cancelled => OWNED_PROGRESS[3],
                // Settled records are filtered out above.
                Progress::Reorganized | Progress::Settled => OWNED_PROGRESS[4],
            };
            let label = blake3::Hash::from_bytes(history.enrollment.id).to_hex();
            let deadline =
                due.map_or_else(|| "unassigned".to_owned(), |due| format!("{field} {due}"));
            (
                (due.is_none(), due, history.enrollment.id),
                format!("{kind} {} {progress}, {deadline}", &label[..8]),
            )
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    items.sort_by_key(|item| item.0);
    let total = items.len();
    let budget = budget.min(OWNED_BYTES);
    let mut text = format!("{OWNED}{total} pending.");
    let mut shown = 0;
    for (_, item) in &items {
        // Reserve room for the remainder count and the review note.
        let reserve = format!(" +{total} more.").len() + 1 + OWNED_REVIEW.len();
        if text.len() + 1 + item.len() + 1 + reserve > budget {
            break;
        }
        text.push(' ');
        text.push_str(item);
        text.push(';');
        shown += 1;
    }
    if text.ends_with(';') {
        text.pop();
        text.push('.');
    }
    if shown < total {
        text.push_str(&format!(" +{} more.", total - shown));
    }
    text.push(' ');
    text.push_str(OWNED_REVIEW);
    (text.len() <= budget).then_some(text)
}

fn project(
    node: &Node,
    pin: &ReadPin<'_>,
    anchor: StatusAnchor,
    telemetry: Telemetry,
    principal: Option<&str>,
) -> node::Result<Value> {
    let (claimed_work, improvements) = pin.head_counters()?;
    let options = node.3;
    let mut warning = super::network_switch::moved_warning(telemetry.warning());
    if let Some(alert) = super::upgrades::alert(pin.upgrade_status().as_ref()) {
        if !warning.is_empty() {
            warning.push(' ');
        }
        warning.push_str(&alert);
    }
    let checked = (node.5.has_pending() && !node.5.reopen_required())
        .then(|| node.0.read_status().ok())
        .flatten();
    // An edit whose finalized landing the checked branch proves is settled by
    // the next stop from the same proof. Status leaves it out, so a stop guard
    // on `pending` lets that stop through (spec 13 §1.1).
    let proven = checked
        .as_ref()
        .and_then(|pin| {
            recovered::Checked::new(&node.0, pin)
                .and_then(|branch| recovered::final_edits(&node.5, &branch))
                .ok()
        })
        .unwrap_or_default();
    if let Some(split) = pin.split_digest() {
        if !warning.is_empty() {
            warning.push(' ');
        }
        let _ = write!(
            warning,
            "Selected split {}.",
            blake3::Hash::from_bytes(split).to_hex()
        );
    }
    let pending = if node.5.has_pending_except(&proven) || node.5.reopen_required() {
        let alert = if node.5.reopen_required() {
            OBLIGATIONS_REOPEN
        } else if checked
            .as_ref()
            .is_some_and(|checked| node.5.branch_changed(checked, &proven))
        {
            OBLIGATIONS_BRANCH
        } else {
            OBLIGATIONS_PENDING
        };
        if !warning.is_empty() {
            warning.push(' ');
        }
        warning.push_str(alert);
        // Spec 13's 4096-byte Text bound on the warning. Reserve room for
        // every text that may follow the trailer: the live follow warnings,
        // the finality prefix and both claim notes.
        let later = [
            FINALITY_STOP,
            SEED_LOSS,
            PEER_WAITING,
            PEER_REJECTED,
            PEER_COPY,
            PEER_FORK,
            CLAIMS,
            PEER_CLAIMS,
        ];
        let budget = 4096_usize
            .saturating_sub(warning.len() + 1)
            .saturating_sub(later.iter().map(|text| text.len() + 1).sum());
        let owned = principal
            .filter(|_| !node.5.reopen_required())
            .and_then(|principal| owned_pending(node, principal, &proven, budget));
        if let Some(owned) = owned {
            warning.push(' ');
            warning.push_str(&owned);
        }
        if node.5.reopen_required() {
            None
        } else {
            node.5.nearest_except(&proven)
        }
    } else {
        None
    };
    // Live follow progress. Peer claims only schedule fetching: they extend
    // lag and the warning, never a checked point or verified work.
    let claimed = node
        .17
        .live()
        .filter(|_| anchor.conflict.is_none())
        .map(|live| {
            let network = node.16.summary();
            for (show, text) in [
                (network.usable == 0, SEED_LOSS),
                (live.waiting, PEER_WAITING),
                (live.rejected != 0, PEER_REJECTED),
                (live.invalid_copies != 0, PEER_COPY),
                (live.unassembled != 0, PEER_FORK),
            ] {
                if show {
                    if !warning.is_empty() {
                        warning.push(' ');
                    }
                    warning.push_str(text);
                }
            }
            live.claimed
        });
    if anchor.conflict.is_some() {
        warning = format!("{FINALITY_STOP} {warning}").trim_end().to_owned();
    }
    // Local validating replay authenticates the genesis format catalog.
    // Supported rules transitions keep that catalog unchanged.
    Ok(Status {
        kind: options.kind,
        check: options.check_label(),
        sync: "genesis",
        genesis: pin.genesis().hash(),
        progress: &telemetry.checker.value,
        claimed: claimed.flatten(),
        finalized: anchor.finalized,
        conflict: anchor.conflict,
        checkpoint: None,
        claimed_work,
        verified_work: Some(pin.chainwork()),
        improvements,
        skipped: if options.check_label() == "sample" {
            &["all-item-score-audit"]
        } else {
            &[]
        },
        pending,
        warning,
        work: WorkStatus::cache(node.4, &telemetry.work, pin.next_work().ok()),
        sources: None,
        scoring: Some(node.0.scoring_status()),
        follow_reason: super::follow::Follow::idle_reason(node),
        dashboard: Dashboard::read(&node.2, node.13.models()),
        openai_port: node.15.openai_port,
        relay: node.16.relay_counts(),
        relaying: Some(node.16.relaying()),
    }
    .value())
}

#[derive(Default)]
struct Dashboard {
    installed: Option<nacre_store::Release>,
    resources: resources::Live,
    profiles: Vec<String>,
}

/// Node status lists at most this many contributor models, the first ones
/// of `models.json`. Every model ID fits a label.
const PROFILES: usize = 4;

impl Dashboard {
    fn read(data: &super::roots::Root, models: Option<&super::agent::Models>) -> Self {
        let profiles = models.map_or_else(Vec::new, |models| {
            models
                .models()
                .iter()
                .filter(|model| model.contributes())
                .take(PROFILES)
                .map(|model| model.id().to_owned())
                .collect()
        });
        Self {
            installed: super::source::install::installed(data),
            resources: resources::Live::sample(data),
            profiles,
        }
    }
}

struct Status<'a> {
    kind: &'a str,
    check: &'a str,
    sync: &'a str,
    genesis: Hash,
    progress: &'a CheckerProgress,
    /// The highest point a peer advertises for a saved candidate.
    claimed: Option<u64>,
    finalized: At,
    conflict: Option<FinalityConflict>,
    checkpoint: Option<Value>,
    claimed_work: u128,
    verified_work: Option<u128>,
    improvements: u64,
    skipped: &'a [&'a str],
    pending: Option<Trial>,
    warning: String,
    work: WorkStatus<'a>,
    sources: Option<[Value; 3]>,
    scoring: Option<node::ScoringStatus>,
    follow_reason: Option<&'static str>,
    dashboard: Dashboard,
    openai_port: Option<u16>,
    /// Pending signed items while a transport runs (11 §2.2).
    relay: Option<super::relay::Counts>,
    /// The blind relay mode, list size and peers reached through a relay,
    /// on a node with a transport (11 §7).
    relaying: Option<super::network::Relaying>,
}

impl Status<'_> {
    fn value(mut self) -> Value {
        let head_lag = self.progress.lag();
        let peer_lag = self.claimed.map_or(0, |claimed| {
            claimed.saturating_sub(self.progress.checked.height)
        });
        let lag = head_lag.max(peer_lag);
        for (show, text) in [
            (head_lag > 0 && self.conflict.is_none(), CLAIMS),
            (peer_lag > head_lag, PEER_CLAIMS),
        ] {
            if show {
                if !self.warning.is_empty() {
                    self.warning.push(' ');
                }
                self.warning.push_str(text);
            }
        }
        let mut value = object([
            ("kind", text(self.kind)),
            ("openai", super::openai::status(self.openai_port)),
            ("following", Value::Bool(self.follow_reason.is_none())),
            (
                "follow_reason",
                self.follow_reason.map_or(Value::Null, text),
            ),
            (
                "installed_model",
                self.dashboard
                    .installed
                    .map_or(Value::Null, |release| hash(release.point.model)),
            ),
            (
                "installed_at",
                self.dashboard
                    .installed
                    .map_or(Value::Null, |release| at_value(release.into())),
            ),
            ("resources", self.dashboard.resources.value()),
            (
                "training_profiles",
                Value::Array(
                    self.dashboard
                        .profiles
                        .into_iter()
                        .map(Value::String)
                        .collect(),
                ),
            ),
            ("check", text(self.check)),
            ("sync", text(self.sync)),
            ("genesis", hash(self.genesis)),
            ("head", at_value(self.progress.head)),
            ("verified", at_value(self.progress.checked)),
            ("finalized", at_value(self.finalized)),
            (
                "finality_conflict",
                self.conflict.map_or(Value::Null, |conflict| {
                    object([
                        (
                            "kind",
                            text(if conflict.fault.is_some() {
                                "proven-error"
                            } else {
                                "superior-history"
                            }),
                        ),
                        ("selected", at_value(self.progress.head)),
                        ("alternative", at_value(conflict.alternative)),
                        ("common_ancestor", at_value(conflict.common_ancestor)),
                        ("fault", conflict.fault.map_or(Value::Null, at_value)),
                    ])
                }),
            ),
            ("checkpoint", self.checkpoint.unwrap_or(Value::Null)),
            ("claimed_work", number(self.claimed_work)),
            (
                "verified_work",
                self.verified_work.map_or(Value::Null, number),
            ),
            ("improvements", number(self.improvements)),
            ("lag", number(lag)),
            (
                "skipped",
                Value::Array(self.skipped.iter().map(|label| text(label)).collect()),
            ),
            ("pending", self.pending.map_or(Value::Null, deadline_value)),
            ("warning", Value::String(self.warning)),
            ("work", self.work.value()),
            (
                "scoring",
                self.scoring.map_or(Value::Null, |status| {
                    object([
                        ("backend", text(status.backend)),
                        ("workers", number(status.workers as u128)),
                        ("fallback", status.fallback.map_or(Value::Null, text)),
                    ])
                }),
            ),
            (
                "sources",
                Value::Array(self.sources.map_or_else(Vec::new, Vec::from)),
            ),
        ]);
        // Present only while a transport runs: local items sent to peers and
        // not yet included, local items included since start, and items
        // held from peers.
        if let (Some(relay), Value::Object(fields)) = (self.relay, &mut value) {
            fields.insert(
                "relay".to_owned(),
                object([
                    ("sent", number(relay.sent)),
                    ("included", number(relay.included)),
                    ("relayed", number(relay.relayed)),
                ]),
            );
        }
        if let (Some(relaying), Value::Object(fields)) = (self.relaying, &mut value) {
            fields.insert(
                "relaying".to_owned(),
                super::peers::relaying_value(relaying),
            );
        }
        value
    }
}

struct WorkStatus<'a> {
    mode: &'a str,
    definition: Option<Hash>,
    key_height: Option<u64>,
    key: Option<Hash>,
    difficulty: Option<u64>,
    threshold: Option<u128>,
    prepared: bool,
    trust: &'a str,
}

impl WorkStatus<'_> {
    fn cache(definition: Hash, work: &WorkObservation, difficulty: Option<u64>) -> Self {
        Self {
            mode: "cache",
            definition: Some(definition),
            key_height: work.key.height,
            key: work.key.hash,
            difficulty,
            threshold: difficulty.and_then(|work| work_threshold(work).ok()),
            prepared: work.prepared(),
            trust: "local replay",
        }
    }

    fn value(self) -> Value {
        object([
            ("mode", text(self.mode)),
            ("definition", self.definition.map_or(Value::Null, hash)),
            ("key_height", self.key_height.map_or(Value::Null, number)),
            ("key", self.key.map_or(Value::Null, hash)),
            ("difficulty", self.difficulty.map_or(Value::Null, number)),
            ("threshold", self.threshold.map_or(Value::Null, number)),
            ("prepared", Value::Bool(self.prepared)),
            ("trust", text(self.trust)),
        ])
    }
}

fn hash(id: Hash) -> Value {
    Value::String(blake3::Hash::from_bytes(id).to_hex().to_string())
}

fn number(value: impl ToString) -> Value {
    Value::String(value.to_string())
}

fn text(value: &str) -> Value {
    Value::String(value.into())
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use nacre_rules::{WorkVmSample, WorkVmState};
    use serde_json::json;

    use super::*;
    use crate::local::codec::OperationCodec;

    #[test]
    fn pending_tip_keeps_claims_separate_and_preserves_wire_bounds() {
        let checked = At {
            network: 1,
            fork: 0,
            height: 2047,
            block_id: [1; 32],
        };
        let progress = CheckerProgress {
            head: At {
                height: 2049,
                block_id: [2; 32],
                ..checked
            },
            checked,
            coverage: None,
        };
        let source = |identity, response, error| {
            object([
                ("identity", text(identity)),
                ("minimum", text("all")),
                ("response", response),
                ("error", error),
            ])
        };
        let response = object([
            ("challenge", hash([3; 32])),
            ("genesis", hash([4; 32])),
            ("split", Value::Null),
            ("at", at_value(progress.head)),
            ("boundary", at_value(checked)),
            ("mode", text("all")),
            ("checked", Value::Bool(false)),
            ("custody", Value::Bool(true)),
            ("available", Value::Bool(true)),
        ]);
        let checkpoint = object([
            ("id", hash([5; 32])),
            ("bytes", number(200)),
            ("type", text("Checkpoint")),
        ]);
        let project = |skipped, verified_work| {
            Status {
                kind: "sampler",
                check: "paths",
                sync: "checkpoint",
                genesis: [4; 32],
                progress: &progress,
                claimed: None,
                finalized: checked,
                conflict: None,
                checkpoint: Some(checkpoint.clone()),
                claimed_work: 4_000,
                verified_work,
                improvements: 12,
                skipped,
                pending: None,
                warning: "One archive operator is unavailable.".to_owned(),
                work: WorkStatus {
                    mode: "skipped",
                    definition: None,
                    key_height: None,
                    key: None,
                    difficulty: None,
                    threshold: None,
                    prepared: false,
                    trust: "Explicit checkpoint from archive-a. Puzzles 2048–2049 skipped.",
                },
                scoring: None,
                follow_reason: Some("not-started"),
                dashboard: Dashboard::default(),
                openai_port: None,
                relay: None,
                relaying: Some(super::super::network::Relaying {
                    mode: 2,
                    relays: 3,
                    relayed: 1,
                }),
                sources: Some([
                    source("archive-a", response.clone(), Value::Null),
                    source("archive-b", Value::Null, text("unavailable")),
                    source("archive-c", Value::Null, Value::Null),
                ]),
            }
            .value()
        };
        let codec = OperationCodec::new("node/status").unwrap();
        let value = project(&["puzzle"; 16], Some(2_047));
        let raw = codec.encode_result(&value).unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let status = &reply["data"];
        assert_eq!(status["head"]["height"], "2049");
        assert_eq!(status["verified"]["height"], "2047");
        assert_eq!(status["verified"], status["finalized"]);
        assert_eq!(status["claimed_work"], "4000");
        assert_eq!(status["verified_work"], "2047");
        assert_eq!(status["improvements"], "12");
        assert_eq!(status["lag"], "2");
        assert_eq!(
            status["checkpoint"]["id"],
            json!(hash([5; 32]).as_str().unwrap())
        );
        assert!(
            status["warning"]
                .as_str()
                .unwrap()
                .contains("claims beyond")
        );
        assert_eq!(status["skipped"].as_array().unwrap().len(), 16);
        // The blind relay mode, list size and relayed peers (11 §7).
        assert_eq!(
            status["relaying"],
            json!({"mode": 2, "relays": "3", "relayed": "1"})
        );
        assert_eq!(status["sources"].as_array().unwrap().len(), 3);
        assert_eq!(status["sources"][1]["error"], "unavailable");
        assert_eq!(status["work"]["mode"], "skipped");
        assert_eq!(status["work"]["difficulty"], serde_json::Value::Null);
        assert_eq!(status["work"]["threshold"], serde_json::Value::Null);
        assert_eq!(status["work"]["prepared"], false);
        assert!(
            status["work"]["trust"]
                .as_str()
                .unwrap()
                .contains("2048–2049")
        );

        let unknown = project(&["puzzle"], None);
        assert_eq!(unknown.get("verified_work"), Some(&Value::Null));
        assert!(
            codec
                .encode_result(&project(&["puzzle"; 17], None))
                .is_err()
        );

        let mut too_many = value.as_object().unwrap().clone();
        let sources = too_many.get_mut("sources").unwrap();
        match sources {
            Value::Array(values) => values.push(values[0].clone()),
            _ => panic!("missing sources"),
        }
        assert!(codec.encode_result(&Value::Object(too_many)).is_err());
    }

    #[test]
    fn peer_claims_extend_lag_without_moving_checked_points() {
        let checked = At {
            network: 4,
            fork: 0,
            height: 25,
            block_id: [1; 32],
        };
        let progress = CheckerProgress {
            head: checked,
            checked,
            coverage: None,
        };
        let project = |claimed| {
            Status {
                kind: "full",
                check: "sample",
                sync: "genesis",
                genesis: [4; 32],
                progress: &progress,
                claimed,
                finalized: checked,
                conflict: None,
                checkpoint: None,
                claimed_work: 200,
                verified_work: Some(200),
                improvements: 0,
                skipped: &[],
                pending: None,
                warning: String::new(),
                work: WorkStatus::cache(
                    [2; 32],
                    &WorkObservation::sample_at(25, |_| None, |_| None),
                    Some(8),
                ),
                sources: None,
                scoring: None,
                follow_reason: Some("not-started"),
                dashboard: Dashboard::default(),
                openai_port: None,
                relay: None,
                relaying: None,
            }
            .value()
        };
        for (claimed, lag, warned) in [(None, 0, false), (Some(25), 0, false), (Some(31), 6, true)]
        {
            let value = project(claimed);
            assert_eq!(value.get("lag"), Some(&number(lag)), "{claimed:?}");
            assert_eq!(value.get("head"), Some(&at_value(checked)));
            assert_eq!(value.get("verified"), Some(&at_value(checked)));
            assert_eq!(value.get("verified_work"), Some(&number(200)));
            let warning = value.get("warning").and_then(Value::as_str).unwrap();
            assert_eq!(warning.contains(PEER_CLAIMS), warned, "{warning}");
            assert!(!warning.contains(CLAIMS), "{warning}");
        }
    }

    #[test]
    fn next_child_reports_replacement_key_and_its_own_readiness() {
        let old_key = [2; 32];
        let new_key = [3; 32];
        let observe = |key| {
            WorkObservation::sample_at(
                2048,
                |height| {
                    assert_eq!(height, 1984);
                    Some(key)
                },
                |key| {
                    (*key == old_key).then_some(WorkVmSample {
                        state: WorkVmState::Ready,
                        sampled_at: SystemTime::UNIX_EPOCH,
                        preparation: None,
                        timing: None,
                    })
                },
            )
        };
        let definition = [4; 32];
        let old = WorkStatus::cache(definition, &observe(old_key), Some(1)).value();
        let replacement = WorkStatus::cache(definition, &observe(new_key), Some(2)).value();
        assert_eq!(old.get("key"), Some(&hash(old_key)));
        assert_eq!(old.get("threshold"), Some(&text("18446744073709551616")));
        assert_eq!(old.get("prepared"), Some(&Value::Bool(true)));
        assert_eq!(replacement.get("key"), Some(&hash(new_key)));
        assert_eq!(replacement.get("key_height"), Some(&number(1984)));
        assert_eq!(
            replacement.get("threshold"),
            Some(&text("9223372036854775808"))
        );
        assert_eq!(replacement.get("prepared"), Some(&Value::Bool(false)));
    }
}
