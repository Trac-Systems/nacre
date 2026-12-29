use std::{collections::BTreeMap, num::NonZeroUsize, time::Instant};

use nacre_codec::{Decode, Hash, HashContext};
use nacre_exam::CatalogSource;
use nacre_order::{
    BlockHeader, DelayProof, OrderParameters, TrialProof,
    node::{BranchSnapshot, CheckedScoreRules, Coordinator, ScoreExecution, ScoreFamilies, Select},
};
use nacre_rules::{Formats, RuleSet};
use nacre_scorer::{
    GroupProjector,
    allowance::{Amounts, Placement, ResourceKind},
};
use serde_json::{Value, json};

use super::{
    Case, Corpus, Error, Phase, Pin, Result, Trial, content_name, hash, input_pin, integer, pins,
    producer,
};
use crate::hex;

pub(super) struct Plan {
    payout: Hash,
    time_ms: u64,
    anchor: Hash,
    start: u64,
    trial: u64,
    draw_height: u64,
    draw_block: Hash,
    seed: Hash,
    delay: Pin,
    reveals: Vec<Pin>,
    payloads: Vec<Pin>,
    host_bytes: u64,
    workers: Option<NonZeroUsize>,
    slab_rows: Option<NonZeroUsize>,
}

impl Plan {
    pub(super) fn parse(value: &Value) -> Result<Self> {
        let optional_count = |name| -> Result<_> {
            value
                .get(name)
                .map(|_| {
                    usize::try_from(integer(value, name)?)
                        .ok()
                        .and_then(NonZeroUsize::new)
                        .ok_or(Error::Case(name))
                })
                .transpose()
        };
        let trial = &value["trial"];
        Ok(Self {
            payout: hash(value, "payout")?,
            time_ms: integer(value, "time_ms")?,
            anchor: hash(trial, "anchor")?,
            start: integer(trial, "start")?,
            trial: integer(trial, "trial")?,
            draw_height: integer(trial, "draw_height")?,
            draw_block: hash(trial, "draw_block")?,
            seed: hash(trial, "seed")?,
            delay: input_pin(&trial["delay"])?,
            reveals: pins(value, "reveals")?,
            payloads: pins(value, "payloads")?,
            host_bytes: integer(value, "host_bytes")?,
            workers: optional_count("workers")?,
            slab_rows: optional_count("slab_rows")?,
        })
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit checked producer inputs"
)]
pub(super) fn run<S: CatalogSource>(
    node: &Coordinator<S>,
    corpus: &Corpus,
    case: &Case,
    plan: &Plan,
    snapshot: BranchSnapshot,
    (rules, formats): (&RuleSet, &Formats),
    backend: &str,
    trial: &mut Trial,
) -> Result<Value> {
    let (order, rules) = trial.time(Phase::Lookup, |_| {
        let parent = node.read_on(snapshot, Select::Head)?;
        let id = parent
            .header()
            .map_or(parent.genesis().rules, |header| header.rules);
        if id != rules.hash() {
            return Err(Error::Unavailable(
                "active scored definition differs from genesis formats",
            ));
        }
        Ok((
            OrderParameters::from_table(parent.parameters())?,
            CheckedScoreRules::check(id, rules, formats)?,
        ))
    })?;
    let (delay, reveals, payloads) = trial.time(Phase::ReadInputs, |trial| {
        let length = std::iter::once(&plan.delay)
            .chain(&plan.reveals)
            .chain(&plan.payloads);
        producer::input_bytes(length.map(|pin| pin.bytes as u128), case.limits.read.into())
            .map_err(Error::Producer)?;
        let before = corpus.completed_bytes.get();
        let read = |pin: Pin, context| corpus.typed(&content_name("Input", pin.id), context, pin);
        let result = (|| {
            let delay = read(plan.delay, HashContext::MerkleLeaf)?;
            let reveals = plan
                .reveals
                .iter()
                .map(|&pin| read(pin, HashContext::MerkleLeaf))
                .collect::<super::super::Result<Vec<_>>>()?;
            let mut payloads = BTreeMap::new();
            for &pin in &plan.payloads {
                let raw = read(pin, HashContext::EditPayload)?;
                if payloads.insert(pin.id, raw).is_some() {
                    return Err(Error::Case("duplicate scored payload"));
                }
            }
            Ok((DelayProof::decode_with(&delay, &order)?, reveals, payloads))
        })();
        trial.producer_read_bytes = Some(corpus.completed_bytes.get() - before);
        result
    })?;
    let proof = TrialProof {
        anchor: plan.anchor,
        start: plan.start,
        trial: plan.trial,
        draw_height: plan.draw_height,
        draw_block: plan.draw_block,
        seed: plan.seed,
        delay,
    };
    let reveals = reveals.iter().map(Vec::as_slice).collect::<Vec<_>>();
    let child = producer::Child {
        parent: snapshot,
        payout: plan.payout,
        time_ms: plan.time_ms,
    };
    let output = trial.time(Phase::Preparation, |trial| {
        let control = producer::Control::new(
            trial.preparation_deadline(Instant::now()),
            case.limits.read.into(),
        );
        let allowance = Amounts::default()
            .with(
                ResourceKind::Workers,
                plan.workers.map_or(u128::MAX, |n| n.get() as u128),
            )
            .with(ResourceKind::HostBytes, plan.host_bytes.into())
            .with(ResourceKind::ScratchBytes, case.limits.scratch.into())
            .with(ResourceKind::Work, case.limits.work);
        let request = producer::Scored {
            trial: &proof,
            reveals: &reveals,
            payloads: &payloads,
            rules,
            execution: ScoreExecution {
                placement: Placement::Cpu,
                families: ScoreFamilies::ALL,
                cpu_replay: false,
                workers: plan.workers,
                slab_rows: plan.slab_rows,
            },
            allowance,
        };
        let measured = match backend {
            "cpu" => producer::scored(node, child, request, &control, Instant::now, |input| {
                Ok(input.bind(GroupProjector))
            }),
            #[cfg(target_os = "macos")]
            "metal" => {
                use ResourceKind::{
                    DeviceBytes, DownloadBytes, DownloadCalls, PinnedBytes, SetupCalls,
                    Submissions, UploadBytes, UploadCalls, Waits,
                };
                use nacre_scorer_metal::{MetalProjector, WarmStats};

                let placement = MetalProjector::system_placement(0)
                    .map_err(|_| Error::Unavailable("native Metal device"))?;
                let allowance = [
                    DeviceBytes,
                    DownloadBytes,
                    DownloadCalls,
                    PinnedBytes,
                    SetupCalls,
                    Submissions,
                    UploadBytes,
                    UploadCalls,
                    Waits,
                ]
                .into_iter()
                .fold(allowance, |allowance, kind| allowance.with(kind, u128::MAX));
                let request = producer::Scored {
                    allowance,
                    execution: ScoreExecution {
                        placement,
                        ..request.execution
                    },
                    ..request
                };
                producer::scored(node, child, request, &control, Instant::now, |input| {
                    let mut setup = WarmStats::default();
                    let projector = MetalProjector::new_metered(
                        input.weights,
                        input.meter.clone(),
                        input.placement,
                        &mut setup,
                    )?;
                    Ok(input.bind(projector))
                })
            }
            _ => return Err(Error::Unavailable("block device completion counters")),
        };
        trial.record_preparation(&measured);
        if let Some(scoring) = measured.scoring {
            let stats = scoring.usage.work_by_placement(scoring.requested);
            let report = &scoring.report;
            let completed = |kind| scoring.usage.completed.get(kind);
            trial.producer_scoring = Some(json!({
                "placement": format!("{:?}", scoring.requested),
                "positions_attempted": stats.attempted.to_string(),
                "positions_completed": stats.completed.to_string(),
                "positions_failed": stats.failed.to_string(),
                "submissions": completed(ResourceKind::Submissions).to_string(),
                "waits": completed(ResourceKind::Waits).to_string(),
                "upload_bytes": completed(ResourceKind::UploadBytes).to_string(),
                "download_bytes": completed(ResourceKind::DownloadBytes).to_string(),
                "failure": report.failure.as_ref().map(|error| format!("{error:?}")),
                "cpu_replay": report.producer_replay.map(|replay| json!({
                    "elapsed_ns": replay.elapsed.as_nanos(),
                    "attempted_rows": replay.attempted_rows,
                    "completed_rows": replay.completed_rows,
                })),
                "endpoint_workers": report.attempts.iter().map(|attempt| json!({
                    "side": format!("{:?}", attempt.endpoint.side),
                    "worker": attempt.worker,
                    "rows": attempt.shard.len(),
                    "failure": attempt.error.as_ref().map(ToString::to_string),
                })).collect::<Vec<_>>(),
            }));
            if backend != "cpu"
                && measured.result.is_ok()
                && (stats.completed == 0
                    || !report.replays.is_empty()
                    || report.fallbacks() != Default::default()
                    || [
                        ResourceKind::Submissions,
                        ResourceKind::Waits,
                        ResourceKind::UploadBytes,
                        ResourceKind::DownloadBytes,
                    ]
                    .into_iter()
                    .any(|kind| {
                        completed(kind) == 0 || completed(kind) != scoring.usage.attempted.get(kind)
                    }))
            {
                return Err(Error::Unavailable("complete native scored execution"));
            }
        }
        measured.result.map_err(Error::Producer)
    })?;
    trial.time(Phase::EncodeResult, |_| {
        let Some(output) = output else {
            return Ok(json!({"accepted": false}));
        };
        let header = BlockHeader::decode_exact(&output.input.header)?;
        Ok(json!({
            "accepted": true,
            "template_id": hex(&header.id()),
            "body": hex(&header.body_id),
            "state": hex(&header.state),
            "model": hex(&header.model),
            "draw": hex(&output.draw),
            "endpoints": output.models.iter().map(hex).collect::<Vec<_>>(),
            "item_root": hex(&output.pair_root),
        }))
    })
}
