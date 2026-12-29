//! Paged capacity and measured daemon telemetry for a checked release.

use std::{fmt::Display, time::UNIX_EPOCH};

use nacre_order::node::{
    At, BudgetChecks, BudgetReport,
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
                return Ok(out.items);
            }
            let report = pin.budget_status().map_err(|error| read_code(&error))?;
            let next_budget = pin.next_score_budget().map_err(|error| read_code(&error))?;
            budget_metrics(&report, next_budget, &mut out);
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
