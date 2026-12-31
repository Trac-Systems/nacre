//! Paged capacity and measured daemon telemetry for a checked release.

use std::{fmt::Display, time::UNIX_EPOCH};

use nacre_order::node::{
    At, BudgetChecks, BudgetReport, ReadPin, TrainingWire,
    capacity::{Host, Source},
};
use nacre_rules::{
    WorkVmState,
    capacity::{Exponents, ScaledLimit},
    grants::ScoreMode,
};

use super::compute::{Backend, Scope};
use super::{
    branch::{at_value, decimal_field, read_code},
    codec::{OperationCodec, Value},
    daemon::{Node, object},
    geometry,
    manifest::schema::Code,
    registry::Start,
    telemetry::{KeyedWork, NextWorkKey, Sample, sample_peak_resident_bytes},
};

const OPERATION: &str = "compute/budget";
const AXES: [&str; 4] = ["score", "data", "positions", "registration"];
const CLASSES: [&str; 4] = ["short-loss", "long-loss", "graded", "generation"];
const RAW: &str = "raw-work";
const CHECK: &str = "check-work";
pub(super) const ANSWER_CLASSES: [&str; 2] = ["short", "retrieval"];

/// Registration and landing limits obtained together on one checked branch.
/// A prospective registration uses the selected anchor. Once filed, the
/// registration limits come from the frozen window and the landing limits
/// from the selected parent.
pub(in crate::local) struct EditCapacity {
    pub(in crate::local) release: nacre_store::Release,
    pub(in crate::local) rules: nacre_codec::Hash,
    pub(in crate::local) wire: TrainingWire,
    pub(in crate::local) landing: nacre_edit::Limits,
}

impl EditCapacity {
    pub(in crate::local) fn read<D>(pin: &ReadPin<'_, D>, start: u64) -> Result<Self, Code> {
        let anchor = start.checked_sub(1).ok_or(Code::Unavailable)?;
        let anchor = pin.ancestor(anchor).map_err(|_| Code::Unavailable)?;
        let wire = if anchor == pin.at() && pin.at() == pin.published_head() {
            pin.next_registration().map(|next| next.wire)
        } else {
            pin.training_wire(start)
        }
        .map_err(|_| Code::Unavailable)?;
        let landing = pin.training_landing(start).map_err(|_| Code::Unavailable)?;
        if wire.attempt.start != start
            || wire.attempt.anchor != anchor.block_id
            || wire.attempt.net.network_id() != anchor.network
            || wire.attempt.net.fork_id() != anchor.fork
            || landing.parent != pin.release()
            || landing.limits.payload_bytes > wire.edit.payload_bytes
        {
            return Err(Code::Unavailable);
        }
        Ok(Self {
            release: pin.release(),
            rules: pin
                .header()
                .map_or(pin.genesis().rules, |header| header.rules),
            wire,
            landing: landing.limits,
        })
    }
}

/// Check the exact encoded size against both the individual and remaining
/// payload budgets before narrowing. Body bytes count only toward the package.
pub(in crate::local) fn payload_size(
    length: u64,
    limits: &nacre_edit::Limits,
    listed_payload_bytes: u128,
    body_bytes: u64,
) -> Result<u64, Code> {
    crate::training::commit::check_payload_size(length, limits, listed_payload_bytes, body_bytes)
        .map_err(payload_error)
}

pub(in crate::local) fn payload_error(error: nacre_edit::Error) -> Code {
    match error {
        nacre_edit::Error::Limit("payload bytes" | "encoded bytes") => Code::TooLarge,
        nacre_edit::Error::Limit("allocation" | "host index") => Code::LimitExceeded,
        nacre_edit::Error::Io(_) => Code::Unavailable,
        _ => Code::Unverified,
    }
}

pub(super) fn budget(call: Start<'_>) -> Result<Value, Code> {
    let (node, intent, input) = call.into_parts::<Node>()?;
    let intent = intent.read()?;
    let start = input
        .get("start")
        .map(|_| decimal_field(&input, "start"))
        .transpose()?;
    let codec = OperationCodec::new(OPERATION)?;
    let page = node.1.page_admitted(
        &intent.principal,
        &codec,
        &input,
        &node.0,
        (intent.branch, intent.at),
        |pin, offset, count| {
            let mut out = Metrics::new(pin.at(), offset, count);
            if let Some(start) = start {
                let report = pin
                    .exam_plan_budget(start)
                    .map_err(|error| read_code(&error))?;
                if let Some(budget) = report
                    && let Some(classes) = budget.generated
                {
                    out.push(
                        "workload.parent-height",
                        budget.parent.height.into(),
                        "work-height",
                    );
                    for (class, work) in ANSWER_CLASSES.into_iter().zip(classes) {
                        for (name, value, unit) in [
                            ("construction", work.construction, RAW),
                            ("production", work.production, RAW),
                            ("checker", work.checker, CHECK),
                            ("sampled-causal", work.sampled_causal, CHECK),
                        ] {
                            out.push(format_args!("workload.class.{class}.{name}"), value, unit);
                        }
                    }
                }
                if let Ok(terms) = EditCapacity::read(pin, start) {
                    binding_metrics(
                        terms.release,
                        terms.rules,
                        pin.parameters().hash(),
                        &mut out,
                    );
                    edit_limit_metrics("frozen", &terms.wire.edit, &mut out);
                    edit_limit_metrics("landing", &terms.landing, &mut out);
                    out.push(
                        "capacity.frozen.commit-bytes",
                        terms.wire.commitment_bytes,
                        "bytes",
                    );
                } else {
                    out.flag("capacity.edit.unavailable", true);
                }
                return Ok(out.items);
            }
            let report = pin.budget_status().map_err(|error| read_code(&error))?;
            let next_budget = pin.next_score_budget().map_err(|error| read_code(&error))?;
            budget_metrics(&report, next_budget, &mut out);
            edit_metrics(pin, &report, &mut out);
            observation_metrics(
                pin.snapshot().head.height - pin.at().height,
                NextWorkKey::for_pin(pin),
                node.1.budget_observation.as_ref(),
                &mut out,
            );
            scorer_metrics(Scope::for_pin(pin), &node.11.benchmarks, &mut out);
            geometry::metrics(&report.manifest, &mut out);
            operation_metrics(&report, &mut out);
            Ok(out.items)
        },
    )?;
    Ok(page.into_value())
}

fn edit_metrics<D>(pin: &ReadPin<'_, D>, report: &BudgetReport, out: &mut Metrics) {
    let rules = pin
        .header()
        .map_or(pin.genesis().rules, |header| header.rules);
    binding_metrics(pin.release(), rules, pin.parameters().hash(), out);
    let parameters = report.parameters;
    let selected = report.selected;
    let chunks = parameters.chunk_limits(selected.effective);
    for (name, value, unit) in [
        (
            "positions",
            chunks.positions.saturating_sub(selected.positions),
            "positions",
        ),
        (
            "raw-bytes",
            chunks.bytes.saturating_sub(selected.raw_bytes),
            "bytes",
        ),
        (
            "regular-work",
            selected
                .landing_budget
                .saturating_sub(selected.regular_work.saturating_add(selected.position_work)),
            RAW,
        ),
        ("live-work", selected.headroom(), RAW),
        (
            "package-u64",
            u128::from(u64::MAX - selected.package_bytes),
            "bytes",
        ),
    ] {
        out.push(format_args!("capacity.block.remaining.{name}"), value, unit);
    }
    out.push(
        "capacity.unit.unbonded-work",
        pin.mining_grant_parameters().unbonded_budget,
        RAW,
    );
    for (name, value, unit) in [
        ("product-unit", parameters.product_unit, "products"),
        ("body-base", parameters.body_base, "bytes"),
        ("header-bytes", parameters.header_bytes, "bytes"),
    ] {
        out.push(format_args!("capacity.coefficient.{name}"), value, unit);
    }
    for (chapter, parameter, name, unit) in [
        (6, "CommitBytes", "commit-bytes", "bytes"),
        (6, "AuthorityBytes", "authority-bytes", "bytes"),
        (6, "RevealBytes", "reveal-bytes", "bytes"),
        (6, "Segments", "delay-segments", "hashes"),
        (7, "Maturity", "maturity", "work-height"),
        (7, "FreeTrial", "free-trial", "trial"),
        (7, "CommitBase", "commit-base", "base-units"),
        (7, "CommitUse", "commit-use", "base-units"),
        (7, "CommitStructure", "commit-structure", "base-units"),
    ] {
        if let Some(value) = pin.parameters().value(chapter, parameter) {
            out.push(format_args!("capacity.parameter.{name}"), value, unit);
        } else {
            out.not_applicable(format_args!("capacity.parameter.{name}"));
        }
    }
    if let Some(safety) = pin.ledger().ledger().safety_terms() {
        out.push(
            "capacity.price.author-pledge",
            safety.author_pledge,
            "base-units",
        );
    } else {
        out.not_applicable("capacity.price.author-pledge");
    }
    let next = pin
        .at()
        .height
        .checked_add(1)
        .and_then(|start| EditCapacity::read(pin, start).ok());
    if let Some(next) = next {
        let start = next.wire.attempt;
        out.push("capacity.next.start", start.start.into(), "work-height");
        out.push("capacity.next.trial", start.trial.into(), "trial");
        out.push(
            "capacity.next.commit-bytes",
            next.wire.commitment_bytes,
            "bytes",
        );
        edit_limit_metrics("next", &next.wire.edit, out);
    } else {
        out.flag("capacity.next.unavailable", true);
    }
    edit_limit_metrics("unit", &pin.unit_edit_limits(), out);
}

fn binding_metrics(
    release: nacre_store::Release,
    rules: nacre_codec::Hash,
    parameters: nacre_codec::Hash,
    out: &mut Metrics,
) {
    for (name, id) in [
        ("rules", rules),
        ("parameters", parameters),
        ("release.model", release.point.model),
    ] {
        for (index, word) in id.as_chunks::<8>().0.iter().enumerate() {
            let word = u64::from_le_bytes(*word);
            out.push(
                format_args!("capacity.binding.{name}.{index}"),
                word.into(),
                "u64",
            );
        }
    }
}

fn edit_limit_metrics(phase: &str, limits: &nacre_edit::Limits, out: &mut Metrics) {
    for (name, value, unit) in [
        ("payload-bytes", limits.payload_bytes, "bytes"),
        ("block-payload-bytes", limits.block_payload_bytes, "bytes"),
        ("cells", limits.cells, "cells"),
        ("structure-cells", limits.structural_cells, "cells"),
        ("values", limits.values, "words"),
        ("rank", limits.rank, "rank"),
        ("products", limits.products, "products"),
        ("block-products", limits.block_products, "products"),
        ("operations", limits.operations, "operations"),
        ("uses", limits.uses, "uses"),
        ("declared-uses", limits.declared_uses, "uses"),
        ("declaration-bytes", limits.declaration_bytes, "bytes"),
        ("positions", limits.chunks.positions, "positions"),
        ("raw-bytes", limits.chunks.bytes, "bytes"),
        ("slots", limits.edits, "slots"),
        ("regular-work", limits.score_budget, RAW),
        ("historical-job-work", limits.historical_job_work, RAW),
    ] {
        out.push(format_args!("capacity.edit.{phase}.{name}"), value, unit);
    }
}

pub(super) struct Observation {
    work: Option<KeyedWork>,
    memory: Sample<Option<u64>>,
    held_work_memory: Option<u128>,
}

impl Node {
    pub(super) fn sample_budget(mut self) -> Self {
        // Every page uses the same startup readings, even if the VM pool changes.
        let work = self
            .0
            .read_status()
            .ok()
            .and_then(|pin| NextWorkKey::for_pin(&pin).hash)
            .and_then(KeyedWork::sample);
        self.1.budget_observation = Some(Observation {
            work,
            memory: sample_peak_resident_bytes(),
            held_work_memory: Host.held_work_memory(),
        });
        self
    }
}

pub(super) struct Metrics {
    at: Value,
    skip: u64,
    count: usize,
    pub(super) items: Vec<Value>,
}

impl Metrics {
    pub(super) fn new(at: At, skip: u64, count: usize) -> Self {
        Self {
            at: at_value(at),
            skip,
            count,
            items: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, name: impl Display, value: u128, unit: &'static str) {
        if i128::try_from(value).is_ok() {
            self.record(name, value, unit);
        } else {
            // Keep an unsigned value exact in the signed Metric schema.
            self.record(format_args!("{name}.high64"), value >> 64, unit);
            self.record(
                format_args!("{name}.low64"),
                value & u128::from(u64::MAX),
                unit,
            );
        }
    }

    fn record(&mut self, name: impl Display, value: u128, unit: &'static str) {
        if self.skip != 0 {
            self.skip -= 1;
        } else if self.items.len() < self.count {
            self.items.push(object([
                ("at", self.at.clone()),
                ("name", Value::String(name.to_string())),
                ("value", Value::String(value.to_string())),
                ("unit", Value::String(unit.into())),
            ]));
        }
    }

    pub(super) fn flag(&mut self, name: impl Display, value: bool) {
        self.record(name, u128::from(value), "boolean");
    }

    pub(super) fn measured(&mut self, name: impl Display, value: Option<u128>, unit: &'static str) {
        match value {
            Some(value) => self.push(name, value, unit),
            None => self.flag(format_args!("{name}.unmeasured"), true),
        }
    }

    pub(super) fn not_applicable(&mut self, name: impl Display) {
        self.flag(format_args!("{name}.not-applicable"), true);
    }

    fn applicable(&mut self, name: impl Display, value: Option<u64>, unit: &'static str) {
        match value {
            Some(value) => self.push(name, value.into(), unit),
            None => self.not_applicable(name),
        }
    }

    fn scaled(&mut self, name: impl Display, limit: ScaledLimit, unit: &'static str) {
        self.push(format_args!("{name}.coefficient"), limit.coefficient, unit);
        self.push(
            format_args!("{name}.exponent"),
            limit.exponent.into(),
            "power-of-two",
        );
    }
}

fn budget_metrics(report: &BudgetReport, next_budget: u128, out: &mut Metrics) {
    let budget = report.selected;
    for (name, value) in [
        ("work.production.actual", budget.total_work()),
        ("work.headroom", budget.headroom()),
        ("work.regular", budget.regular_work),
        ("work.positions", budget.position_work),
        ("work.auxiliary", budget.auxiliary_work),
        ("work.live-budget", budget.live_budget),
        ("work.landing-budget", budget.landing_budget),
        ("work.next-score-budget", next_budget),
        ("work.forward-reserve", report.forward),
        ("work.protected-service-reserve", report.protected_service),
        ("work.promised-bounty", budget.promised_bounty),
    ] {
        out.push(name, value, RAW);
    }
    for (endpoint, (&actual, &reserved)) in report
        .endpoint_work
        .iter()
        .zip(&report.endpoint_reservations)
        .enumerate()
    {
        out.push(format_args!("work.endpoint.{endpoint}.actual"), actual, RAW);
        out.push(
            format_args!("work.endpoint.{endpoint}.reserved"),
            reserved,
            RAW,
        );
    }
    out.push("block.positions", budget.positions, "positions");
    out.push("block.raw-bytes", budget.raw_bytes, "bytes");
    out.push("block.slots", budget.slots.into(), "slots");
    out.push("block.package.bytes", budget.package_bytes.into(), "bytes");
    out.push(
        "block.package.parts.checked",
        budget.checked_package_parts.into(),
        "parts",
    );
    out.applicable(
        "block.package.parts.available",
        report.available_package_parts,
        "parts",
    );

    exponent_metrics(report, out);
    delivery_metrics(report, out);
    check_metrics(report.checks, budget.auxiliary_check_work, out);
    out.push(
        "audit.finality-depth",
        report.parameters.finality.into(),
        "work-blocks",
    );
    out.applicable(
        "audit.dispute-deadline",
        report.dispute_deadline,
        "work-height",
    );
}

fn exponents(e: Exponents) -> [u64; 4] {
    [e.score, e.data, e.positions, e.registration]
}

fn exponent_metrics(report: &BudgetReport, out: &mut Metrics) {
    let b = report.selected;
    let p = report.parameters;
    let units = [RAW, "bytes", "positions", "registrations"];
    let coefficients = [
        p.score_unit,
        p.payload_unit,
        p.position_unit,
        p.registrations,
    ];
    for (phase, values) in [
        ("live", Some(b.live)),
        ("frozen", b.frozen),
        ("landing", Some(b.effective)),
        ("next", Some(report.exponents)),
    ] {
        if let Some(values) = values {
            for ((axis, exp), (coefficient, unit)) in AXES
                .into_iter()
                .zip(exponents(values))
                .zip(coefficients.into_iter().zip(units))
            {
                out.scaled(
                    format_args!("capacity.{phase}.{axis}"),
                    ScaledLimit::new(coefficient, exp),
                    unit,
                );
            }
            out.scaled(
                format_args!("capacity.{phase}.registration-bytes"),
                ScaledLimit::new(p.registration_bytes, values.registration),
                "bytes",
            );
        } else {
            out.not_applicable(format_args!("capacity.{phase}"));
        }
    }
}

fn delivery_metrics(report: &BudgetReport, out: &mut Metrics) {
    let delivery = report.delivery;
    for (name, value, unit) in [
        ("delivery.score", delivery.score_work, RAW),
        ("delivery.data", delivery.bytes, "bytes"),
        ("delivery.positions", delivery.positions, "positions"),
        (
            "delivery.registration",
            delivery.registrations,
            "registrations",
        ),
        (
            "delivery.productive-destination-addresses",
            delivery.productive_destinations,
            "addresses",
        ),
        (
            "delivery.productive-bytes",
            delivery.productive_bytes,
            "bytes",
        ),
        (
            "delivery.draw-positions",
            delivery.draw_positions,
            "positions",
        ),
        (
            "block.registrations",
            report.registered as u128,
            "registrations",
        ),
        (
            "capacity.matured-through",
            report.matured_through.into(),
            "work-height",
        ),
    ] {
        out.push(name, value, unit);
    }
    out.applicable("capacity.next-update", report.next_update, "work-height");
    if let Some(terms) = report.selected.denominator {
        out.scaled("delivery.score.denominator", terms.denominator, RAW);
        out.flag("delivery.score.recovery", terms.recovery);
    } else {
        out.not_applicable("delivery.score.denominator");
    }
    let mode = match report.mode {
        ScoreMode::Rowless => "rowless",
        ScoreMode::FullCheck => "full",
        ScoreMode::Backed { .. } => "backed",
    };
    out.flag(format_args!("delivery.mode.{mode}"), true);
    for (axis, points) in AXES.into_iter().zip(report.selected.points) {
        out.push(
            format_args!("points.block.{mode}.{axis}"),
            points.into(),
            "points",
        );
    }
    for (window, points) in [
        ("current", Some(report.window_points)),
        ("previous", report.previous_window_points),
    ] {
        if let Some(points) = points {
            for (mode, totals) in [("full", points.full), ("backed", points.backed)] {
                for (axis, points) in AXES.into_iter().zip(totals) {
                    out.push(
                        format_args!("points.{window}.{mode}.{axis}"),
                        points,
                        "points",
                    );
                }
            }
        } else {
            out.not_applicable(format_args!("points.{window}"));
        }
    }
}

fn check_metrics(checks: Option<BudgetChecks>, auxiliary: u128, out: &mut Metrics) {
    out.push("checks.auxiliary", auxiliary, CHECK);
    let Some(checks) = checks else {
        out.not_applicable("checks");
        return;
    };
    out.push("checks.q", checks.ordinary_q as u128, "comparisons");
    out.push("checks.reserved", checks.reserved_work, CHECK);
    out.push("checks.pair-reservations", checks.pair_reservations, CHECK);
    out.measured("checks.actual", checks.local_work, CHECK);
    out.measured(
        "checks.pairs",
        checks.checked_pairs.map(|n| n as u128),
        "comparisons",
    );
    out.measured("checks.rows", checks.checked_rows.map(u128::from), "rows");
    for (name, counts) in [
        ("checks.sampled", checks.sampled_classes),
        ("checks.quotas", checks.sample_quotas),
    ] {
        if let Some(counts) = counts {
            for (class, rows) in CLASSES.into_iter().zip(counts) {
                out.push(
                    format_args!("{name}.{class}"),
                    rows.into(),
                    "rows-per-comparison",
                );
            }
        } else if name == "checks.sampled" && checks.checked_pairs.is_none() {
            out.measured(name, None, "rows-per-comparison");
        } else {
            out.not_applicable(name);
        }
    }
}

fn observation_metrics(
    lag: u64,
    key: NextWorkKey,
    observation: Option<&Observation>,
    out: &mut Metrics,
) {
    out.push("audit.lag", lag.into(), "work-blocks");
    out.measured(
        "process.startup.peak-rss",
        observation
            .and_then(|sample| sample.memory.value)
            .map(u128::from),
        "bytes",
    );
    out.measured(
        "process.startup.sample-time",
        observation
            .and_then(|sample| sample.memory.sampled_at.duration_since(UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_millis()),
        "unix-ms",
    );

    out.applicable("randomx.next-key-height", key.height, "work-height");
    let work = observation
        .and_then(|sample| sample.work.as_ref())
        .filter(|work| key.hash == Some(work.key));
    let vm = work.and_then(|work| work.vm);
    let state = match vm.map(|sample| sample.state) {
        Some(WorkVmState::Ready) => "ready",
        Some(WorkVmState::Preparing) => "preparing",
        Some(WorkVmState::Failed) => "failed",
        None => "unmeasured",
    };
    out.flag(format_args!("randomx.startup.{state}"), true);
    out.measured(
        "randomx.startup.sample-time",
        vm.and_then(|sample| sample.sampled_at.duration_since(UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_millis()),
        "unix-ms",
    );
    out.measured(
        "randomx.startup.preparation",
        vm.and_then(|sample| sample.preparation)
            .map(|elapsed| elapsed.as_nanos()),
        "ns",
    );
    let timing = vm.and_then(|sample| sample.timing);
    out.measured(
        "randomx.startup.hash-attempts",
        timing.map(|timing| timing.attempts),
        "hashes",
    );
    out.measured(
        "randomx.startup.hash-successes",
        timing.map(|timing| timing.hashes),
        "hashes",
    );
    out.measured(
        "randomx.startup.engine-time",
        timing.map(|timing| timing.elapsed.as_nanos()),
        "ns",
    );
    // The process sample covers cache and VM charges across the pool.
    out.measured(
        "process.startup.held-work-memory",
        observation.and_then(|sample| sample.held_work_memory),
        "bytes",
    );
    out.measured(
        "randomx.startup.cache-bytes",
        work.map(|work| work.cache_bytes.into()),
        "bytes",
    );
    out.measured(
        "randomx.startup.vm-bytes",
        work.map(|work| work.vm_bytes),
        "bytes",
    );
    let current = key.observation();
    let live_vm = current.as_ref().and_then(|work| work.vm);
    let timing = live_vm.and_then(|sample| sample.timing);
    out.measured(
        "randomx.current.cache-bytes",
        current.as_ref().map(|work| work.cache_bytes.into()),
        "bytes",
    );
    out.measured(
        "randomx.current.vm-bytes",
        current.as_ref().map(|work| work.vm_bytes),
        "bytes",
    );
    out.measured(
        "randomx.current.preparation",
        live_vm
            .and_then(|sample| sample.preparation)
            .map(|duration| duration.as_nanos()),
        "ns",
    );
    out.measured(
        "randomx.current.hash-failures",
        timing.map(|sample| sample.attempts.saturating_sub(sample.hashes)),
        "hashes",
    );
    out.measured(
        "randomx.current.throughput",
        timing.and_then(|sample| {
            sample
                .hashes
                .saturating_mul(1_000_000_000)
                .checked_div(sample.elapsed.as_nanos())
        }),
        "hashes-per-second",
    );
    let proofs = key.proofs();
    out.measured(
        "audit.proofs-checked",
        proofs.map(|sample| sample.checked),
        "proofs",
    );
    out.measured(
        "audit.proof-failures",
        proofs.map(|sample| sample.failed),
        "proofs",
    );
}

pub(super) fn scorer_metrics(
    scope: Scope,
    samples: &[Option<(Scope, super::compute::Measurement)>; 3],
    out: &mut Metrics,
) {
    let mut best = None;
    for backend in Backend::ALL {
        let label = backend.label();
        let available = backend.available();
        let rate = samples[backend.index()]
            .filter(|(measured, _)| *measured == scope && available == Some(true))
            .and_then(|(_, sample)| sample.rate());
        best = best.max(rate);
        out.measured(
            format_args!("scorer.{label}.available"),
            available.map(u128::from),
            "boolean",
        );
        out.measured(
            format_args!("scorer.{label}.throughput"),
            rate,
            "scored-tokens-per-second",
        );
    }
    out.measured(
        "scorer.hardware-throughput",
        best,
        "scored-tokens-per-second",
    );
}

fn operation_metrics(report: &BudgetReport, out: &mut Metrics) {
    for op in report.operation_delivery.iter() {
        if out.items.len() == out.count {
            break;
        }
        let (comparison, operation) = (op.comparison, op.operation);
        out.push(
            format_args!("delivery.comparison.{comparison}.operation.{operation}.effective"),
            op.effective_bytes,
            "bytes",
        );
        out.push(
            format_args!("delivery.comparison.{comparison}.operation.{operation}.encoded"),
            op.encoded_bytes,
            "bytes",
        );
    }
}

#[cfg(test)]
mod tests;
