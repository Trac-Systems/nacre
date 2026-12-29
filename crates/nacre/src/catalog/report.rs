//! Offline publication report and independently checked catalog inventory.

use std::{
    collections::{BTreeMap, btree_map::Entry},
    io::{self, Write},
    path::Path,
};

use nacre_codec::{Decode, Hash};
use nacre_exam::{
    Blob, Body, Bucket, Check, Document, Error, Member, ObjectKey, ObjectKind, Pool, Problem,
    QUOTAS, Result, Shard, Source, StageUsage, StagedObject, Suites,
    offline::{Family, FamilyRepresentative},
};
use nacre_model::Config;
use nacre_rules::{ParameterTable, PoolCommitments};
use nacre_scorer::{
    T,
    cost::{WorkCost, WorkItem},
};
use nacre_text::Tokenizer;
use serde::Serialize;

use super::{
    build::{BuiltCatalog, CatalogLimits, ReviewError, SuiteProblem},
    catalog::forms,
    inventory::{
        Approval, InventoryBudget, InventoryInput, Lineage, ReviewedInventory, review_inventory,
    },
};

const PART_BYTES: usize = 1_048_576;
const DOCUMENT_BYTES: usize = 1_048_576;
const SHARD_ENTRIES: usize = 1024;
const FULL_CONTEXT_FAMILIES: u64 = 60;
const PLANNING_BYTES: u64 = 4 << 30;
const ADDITION_BYTES: usize = 67;
const LAUNCH_RESERVATION: u128 = 131_437_182_843_904;

const REPORT_START: &str = "\n\n## Exam catalog report\n\n```json\n";
const REPORT_END: &str = "\n```\n";

/// One outcome for a distinct selection seen by a party. The observation
/// roster is local, sorted by draw identity, and may be absent.
#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Completed,
    Failed,
    Discarded,
}

pub(crate) struct Observations<'a> {
    pub(crate) draws: Option<&'a [(Hash, Outcome)]>,
}

pub(crate) struct ReportInput<'a, 'h> {
    pub(crate) inventory: InventoryInput<'a>,
    pub(crate) lineage: &'h Lineage<'a, 'h>,
    pub(crate) approval: Approval<'h>,
    pub(crate) observations: Observations<'h>,
    pub(crate) spec: &'h str,
}

pub(crate) struct ReportedCatalog {
    pub(crate) built: BuiltCatalog,
    pub(crate) inventory: Vec<StagedObject>,
    pub(crate) document: String,
}

#[derive(Default, Serialize)]
struct Coverage {
    kind: u8,
    draw_quota: u32,
    families: u64,
    fresh_families: u64,
    shards: u64,
    /// Number of eligible contiguous starts across all loss documents.
    loss_windows: u64,
    loss_id_bytes: u64,
    graded_scenarios: u64,
    suite_variants: u64,
    guard_witnesses: u64,
    expected_visits: Option<Ratio>,
    meets_100x_quota: bool,
}

#[derive(Serialize)]
pub(crate) struct Ratio {
    pub(crate) numerator: u64,
    pub(crate) denominator: u64,
}

#[derive(Default, Serialize)]
struct Exposure {
    completed: u64,
    failed: u64,
    discarded: u64,
    observed_draws: u64,
}

#[derive(Serialize)]
struct Plan {
    families_target: u64,
    reaches_family_target: bool,
    shards_at_100x_quota: u64,
    reaches_shard_count: bool,
    example_minimum_loss_id_bytes: u64,
    reaches_example_loss_id_bytes: bool,
    catalog_bytes_target: u64,
    reaches_catalog_bytes_target: bool,
    full_context_ids: usize,
    full_context_families_required: u64,
    full_context_families: u64,
    full_context_audit_ready: bool,
    catalog_within_launch_staging_allowances: bool,
}

#[derive(Serialize)]
pub(super) struct Report {
    version: u8,
    pool: String,
    suites: String,
    typed_objects: u64,
    content_parts: u64,
    encoded_catalog_bytes: u64,
    genesis_additions: u64,
    families: u64,
    shards: u64,
    loss_id_bytes: u64,
    draw_rows: usize,
    coverage: [Coverage; QUOTAS.len()],
    launch_work_per_model: u128,
    clean_room_inventory_review: &'static str,
    d3_replay: &'static str,
    exposure: Option<Exposure>,
    unseen_measurements: Option<()>,
    residual_risks: [&'static str; 3],
    planning: Plan,
}

/// Review and build inside the custodian domain. Keep the returned review
/// handle in that domain. Pass a private staging sink and discard its
/// contents on any error, including a flush error.
pub(crate) fn rebuild<'a>(
    input: ReportInput<'a, '_>,
    tokenizer: &'a Tokenizer,
    private_parent: &Path,
    review_budget: InventoryBudget,
    build_limits: &mut CatalogLimits,
    verification_limits: &mut CatalogLimits,
    additions: impl Write,
) -> std::result::Result<(ReportedCatalog, ReviewedInventory<'a>), ReviewError> {
    rebuild_for(
        0,
        input,
        tokenizer,
        private_parent,
        review_budget,
        (build_limits, verification_limits),
        additions,
    )
}

/// [`rebuild`] under one policy's quotas: 0, or 3 for the text founding
/// base with empty quota-0 buckets and 1000 stored draw rows.
pub(crate) fn rebuild_for<'a>(
    policy: u16,
    input: ReportInput<'a, '_>,
    tokenizer: &'a Tokenizer,
    private_parent: &Path,
    review_budget: InventoryBudget,
    (build_limits, verification_limits): (&mut CatalogLimits, &mut CatalogLimits),
    additions: impl Write,
) -> std::result::Result<(ReportedCatalog, ReviewedInventory<'a>), ReviewError> {
    document_length(input.spec.len())?;
    let suites = input.inventory.catalog.suites;
    let reviewed = review_inventory(
        input.inventory,
        input.lineage,
        input.approval,
        tokenizer,
        review_budget,
        private_parent,
    )?;
    let built = build_reviewed(policy, reviewed.catalog(), suites, build_limits)?;
    let publication = finish_report(
        built,
        reviewed.catalog().families(),
        input.observations,
        input.spec,
        verification_limits,
        additions,
    )?;
    Ok((publication, reviewed))
}

/// Build under one policy's quotas (0 or the text founding base 3).
pub(super) fn build_reviewed(
    policy: u16,
    reviewed: &super::build::ReviewedCatalog<'_>,
    suites: &[SuiteProblem<'_>],
    limits: &mut CatalogLimits,
) -> std::result::Result<BuiltCatalog, ReviewError> {
    reviewed.build_for(policy, copy_suites(suites, limits)?, limits)
}

fn finish_report(
    built: BuiltCatalog,
    families: &[Family<Hash>],
    observations: Observations<'_>,
    spec: &str,
    limits: &mut CatalogLimits,
    additions: impl Write,
) -> std::result::Result<ReportedCatalog, ReviewError> {
    let mut checked = inspect(&built, limits)?;
    checked.join_review(families, limits)?;
    let report = checked.report(built.commitments, observations, limits)?;
    let document = embed(spec, &report, limits)?;
    let mut inventory = reserved(checked.inventory.len(), limits)?;
    inventory.extend(checked.inventory.into_values());

    let mut stream = AdditionCheck::new(checked.members.into_iter(), additions);
    built
        .write_additions(&mut stream)
        .map_err(ReviewError::Incomplete)?;
    stream.finish().map_err(ReviewError::Incomplete)?;

    Ok(ReportedCatalog {
        built,
        inventory,
        document,
    })
}

fn copy_suites<'a>(
    suites: &[SuiteProblem<'a>],
    limits: &mut CatalogLimits,
) -> Result<Vec<SuiteProblem<'a>>> {
    charge(&mut limits.rows, suites.len(), 1, "report build rows")?;
    let mut copies = reserved(suites.len(), limits)?;
    for suite in suites {
        charge(&mut limits.bytes, suite.wire.len(), 1, "report build input")?;
        let mut wire = reserved(suite.wire.len(), limits)?;
        wire.extend_from_slice(&suite.wire);
        copies.push(SuiteProblem {
            review: suite.review,
            wire,
        });
    }
    Ok(copies)
}

fn charge(available: &mut usize, count: usize, width: usize, label: &'static str) -> Result<()> {
    CatalogLimits::charge(available, count, width, label)
}

fn retain<T>(limits: &mut CatalogLimits, count: usize) -> Result<()> {
    charge(
        &mut limits.retained_bytes,
        count,
        size_of::<T>(),
        "report retained bytes",
    )
}

fn reserved<T>(count: usize, limits: &mut CatalogLimits) -> Result<Vec<T>> {
    retain::<T>(limits, count)?;
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|error| Error::Storage(error.to_string()))?;
    Ok(values)
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Limit("report sum"))
}

fn product(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(Error::Limit("report product"))
}

pub(crate) fn expected_visits(panels: u64, quota: u32, families: u64) -> Result<Ratio> {
    if families == 0 {
        return Err(Error::Invalid("report reuse denominator"));
    }
    Ok(Ratio {
        numerator: product(panels, u64::from(quota))?,
        denominator: families,
    })
}

/// The expected visits of one kind, or None for a kind its Pool policy
/// leaves unpaid (quota 0 and an empty bucket, as kind 5 and the suite
/// kinds under policy 3). A paid kind without families stays an error.
fn kind_visits(panels: u64, quota: u32, families: u64) -> Result<Option<Ratio>> {
    if quota == 0 {
        return Ok(None);
    }
    expected_visits(panels, quota, families).map(Some)
}

#[cfg(test)]
#[test]
fn unpaid_kinds_have_no_expected_visits() {
    assert!(kind_visits(84, 0, 0).unwrap().is_none());
    let paid = kind_visits(84, 333, 33_300).unwrap().unwrap();
    assert_eq!((paid.numerator, paid.denominator), (84 * 333, 33_300));
    assert!(kind_visits(84, 68, 0).is_err());
}

fn observed(
    observations: Observations<'_>,
    limits: &mut CatalogLimits,
) -> Result<Option<Exposure>> {
    observations
        .draws
        .map(|draws| {
            charge(&mut limits.rows, draws.len(), 1, "report observation rows")?;
            let mut exposure = Exposure::default();
            let mut previous = None;
            for &(identity, outcome) in draws {
                if previous.is_some_and(|last| last >= identity) {
                    return Err(Error::Invalid("report observation order or duplicate draw"));
                }
                previous = Some(identity);
                let count = match outcome {
                    Outcome::Completed => &mut exposure.completed,
                    Outcome::Failed => &mut exposure.failed,
                    Outcome::Discarded => &mut exposure.discarded,
                };
                *count = add(*count, 1)?;
                exposure.observed_draws = add(exposure.observed_draws, 1)?;
            }
            Ok(exposure)
        })
        .transpose()
}

fn loss_window(kind: u8) -> usize {
    if kind == 6 { 2048 } else { 160 }
}

fn launch_work() -> Result<u128> {
    let config = Config::nacre();
    let cost = WorkCost::new(&config).map_err(|_| Error::Invalid("report scorer configuration"))?;
    let manifest = config
        .layout_stats()
        .map_err(|_| Error::Invalid("report model layout"))?;
    let cold = cost
        .cold(manifest.encoded_bytes)
        .map_err(|_| Error::Limit("report model load work"))?;
    let work = QUOTAS
        .into_iter()
        .enumerate()
        .try_fold(cold, |work, (kind, quota)| {
            let item = match kind {
                0..=6 => WorkItem::Loss {
                    length: loss_window(kind as u8),
                },
                7..=16 => WorkItem::Choice { length: 256 },
                _ => WorkItem::Generation {
                    input_allowance: if kind == 24 { 8192 } else { 256 },
                    output_allowance: 64,
                },
            };
            cost.item(item)
                .ok()
                .and_then(|item| item.checked_mul(u128::from(quota)))
                .and_then(|item| work.checked_add(item))
                .ok_or(Error::Limit("report panel work"))
        })?;
    if work != LAUNCH_RESERVATION {
        return Err(Error::Invalid("report launch reservation"));
    }
    Ok(work)
}

pub(super) fn full_context(kind: u8, ids: usize) -> bool {
    kind == 6 && ids >= T
}

/// Separate audit prerequisite. A small structurally valid catalog can still
/// be inspected and reported when this prerequisite has not been reached.
pub(super) fn require_full_context(families: u64) -> Result<()> {
    if families < FULL_CONTEXT_FAMILIES {
        return Err(Error::Invalid("report full-context family count"));
    }
    Ok(())
}

pub(super) struct Checked {
    pub(super) inventory: BTreeMap<ObjectKey, StagedObject>,
    pub(super) members: BTreeMap<Hash, Member>,
    coverage: [Coverage; QUOTAS.len()],
    usage: StageUsage,
    full_context: u64,
    policy: u16,
}

impl Checked {
    fn new(policy: u16) -> Self {
        let quotas = nacre_codec::exam::quotas(policy);
        Self {
            inventory: BTreeMap::new(),
            members: BTreeMap::new(),
            coverage: std::array::from_fn(|kind| Coverage {
                kind: kind as u8,
                draw_quota: quotas[kind],
                ..Coverage::default()
            }),
            usage: StageUsage::default(),
            full_context: 0,
            policy,
        }
    }

    fn join_review(&mut self, families: &[Family<Hash>], limits: &mut CatalogLimits) -> Result<()> {
        charge(
            &mut limits.rows,
            families.len(),
            1,
            "report reviewed families",
        )?;
        let mut selected = self.members.iter();
        for family in families {
            let Some(representative) = &family.representative else {
                continue;
            };
            let (kind, variants) = match representative {
                FamilyRepresentative::Loss { kind, .. } => (*kind, 0),
                FamilyRepresentative::Behavior { kind, variants } => (*kind, variants.len() as u64),
            };
            if !matches!(selected.next(), Some((label, member)) if *label == family.label && member.kind == kind)
            {
                return Err(Error::Invalid("report representative order or kind"));
            }
            let coverage = &mut self.coverage[usize::from(kind)];
            coverage.fresh_families = add(coverage.fresh_families, u64::from(family.fresh))?;
            coverage.suite_variants = add(coverage.suite_variants, variants)?;
        }
        if selected.next().is_some() {
            return Err(Error::Invalid("report unreviewed representative"));
        }
        Ok(())
    }

    pub(super) fn report(
        &mut self,
        commitments: PoolCommitments,
        observations: Observations<'_>,
        limits: &mut CatalogLimits,
    ) -> Result<Report> {
        let exposure = observed(observations, limits)?;
        let mut families = 0;
        let mut shards = 0;
        let mut loss_id_bytes = 0;
        let mut planned_families = 0;
        let mut planned_shards = 0;
        for coverage in &mut self.coverage {
            let target = product(100, u64::from(coverage.draw_quota))?;
            planned_families = add(planned_families, target)?;
            planned_shards = add(planned_shards, target.div_ceil(SHARD_ENTRIES as u64))?;
            families = add(families, coverage.families)?;
            shards = add(shards, coverage.shards)?;
            loss_id_bytes = add(loss_id_bytes, coverage.loss_id_bytes)?;
            coverage.meets_100x_quota = coverage.families >= target;
            coverage.expected_visits = match exposure.as_ref() {
                Some(found) => {
                    kind_visits(found.observed_draws, coverage.draw_quota, coverage.families)?
                }
                None => None,
            };
        }
        let example_bytes = example_loss_bytes(self.policy)?;
        let launch = ParameterTable::default();
        let within_staging = [
            ("StageBytes", self.usage.bytes),
            ("StageObjects", self.usage.objects),
            ("StageParts", self.usage.parts),
        ]
        .into_iter()
        .all(|(name, value)| {
            launch
                .value(10, name)
                .is_some_and(|allowance| u128::from(value) <= allowance)
        });
        Ok(Report {
            version: 1,
            pool: blake3::Hash::from_bytes(commitments.pool())
                .to_hex()
                .to_string(),
            suites: blake3::Hash::from_bytes(commitments.guards())
                .to_hex()
                .to_string(),
            typed_objects: self.usage.objects,
            content_parts: self.usage.parts,
            encoded_catalog_bytes: self.usage.bytes,
            genesis_additions: self.members.len() as u64,
            families,
            shards,
            loss_id_bytes,
            // Stored rows: the founding form adds the eight safety rows.
            draw_rows: nacre_codec::exam::stored_rows(self.policy),
            coverage: std::mem::take(&mut self.coverage),
            clean_room_inventory_review: "passed_for_the_authenticated_inventory",
            d3_replay: "passed_for_reviewed_documents_and_suite_prefixes",
            exposure,
            unseen_measurements: None,
            residual_risks: [
                "unknown upstream exposure",
                "relatedness outside the reviewed evidence and comparison profile",
                "unknown distinct draws seen outside available observation rosters",
            ],
            launch_work_per_model: launch_work()?,
            planning: Plan {
                families_target: planned_families,
                reaches_family_target: families >= planned_families,
                shards_at_100x_quota: planned_shards,
                reaches_shard_count: shards >= planned_shards,
                example_minimum_loss_id_bytes: example_bytes,
                reaches_example_loss_id_bytes: loss_id_bytes >= example_bytes,
                catalog_bytes_target: PLANNING_BYTES,
                reaches_catalog_bytes_target: self.usage.bytes >= PLANNING_BYTES,
                full_context_ids: T,
                full_context_families_required: FULL_CONTEXT_FAMILIES,
                full_context_families: self.full_context,
                full_context_audit_ready: require_full_context(self.full_context).is_ok(),
                catalog_within_launch_staging_allowances: within_staging,
            },
        })
    }
}

fn example_loss_bytes(policy: u16) -> Result<u64> {
    let quotas = nacre_codec::exam::quotas(policy);
    let short = quotas[..6].iter().map(|&quota| u64::from(quota)).sum();
    let long = product(100, u64::from(quotas[6]))?;
    let short_ids = product(product(100, short)?, loss_window(0) as u64)?;
    let long_ids = product(long - FULL_CONTEXT_FAMILIES, loss_window(6) as u64)?;
    let full_ids = product(FULL_CONTEXT_FAMILIES, T as u64)?;
    product(
        add(add(short_ids, long_ids)?, full_ids)?,
        size_of::<u32>() as u64,
    )
}

/// Walk the two packed roots using their typed edges and canonical bucket
/// order. Compare the reached inventory with every supplied preimage.
pub(super) fn inspect(built: &BuiltCatalog, limits: &mut CatalogLimits) -> Result<Checked> {
    let mut walk = Walk {
        built,
        limits,
        checked: Checked::new(built.policy),
    };
    let pool_key = ObjectKey::new(ObjectKind::Pool, built.commitments.pool());
    let suites_key = ObjectKey::new(ObjectKind::Suites, built.commitments.guards());
    let pool: Pool = walk.read(pool_key)?;
    let suites: Suites = walk.read(suites_key)?;
    let pool_raw = &built.objects[&pool_key];
    let suites_raw = &built.objects[&suites_key];
    // The commitment parser keeps a set of fixed-width shard IDs. The
    // canonical wire already includes at least that much logical storage.
    for raw in [pool_raw, suites_raw] {
        charge(
            &mut walk.limits.bytes,
            raw.len(),
            1,
            "report direct root bytes",
        )?;
        retain::<u8>(walk.limits, raw.len())?;
    }
    if pool.suites != suites_key.id
        || PoolCommitments::from_stored_raw(pool_raw, suites_raw, built.policy)?
            != built.commitments
    {
        return Err(Error::Invalid("report direct catalog pins"));
    }
    for bucket in pool.loss.as_slice().iter().chain(suites.buckets.as_slice()) {
        walk.bucket(bucket)?;
    }
    let mut reached = walk.checked.inventory.keys();
    for key in built.objects.keys() {
        charge(
            &mut walk.limits.source_visits,
            1,
            1,
            "report closure comparison",
        )?;
        if reached.next() != Some(key) {
            return Err(Error::Invalid(if key.kind == ObjectKind::Blob {
                "report unreachable Blob"
            } else {
                "report unreachable typed object"
            }));
        }
    }
    Ok(walk.checked)
}

struct Walk<'a> {
    built: &'a BuiltCatalog,
    limits: &'a mut CatalogLimits,
    checked: Checked,
}

impl Walk<'_> {
    fn read<D: Decode>(&mut self, key: ObjectKey) -> Result<D> {
        charge(&mut self.limits.source_visits, 1, 1, "report typed visits")?;
        let raw = self.built.objects.get(&key).ok_or(Error::Missing(key))?;
        forms::checked_wire_len(key.kind, raw.len())?;
        charge(&mut self.limits.bytes, raw.len(), 1, "report typed bytes")?;
        if ObjectKey::from_wire(key.kind, raw) != key {
            return Err(Error::WrongCopy(key));
        }
        if key.kind == ObjectKind::Source {
            retain::<u8>(self.limits, forms::source_normalization_scratch(raw)?)?;
        }
        // Matches the inventory's logical reservation for typed parsing and
        // indices.
        charge(
            &mut self.limits.retained_bytes,
            raw.len(),
            32,
            "report decode bytes",
        )?;
        retain::<StagedObject>(self.limits, 1)?;
        let bytes = raw.len() as u64;
        let parts = raw.len().div_ceil(PART_BYTES) as u64;
        let Entry::Vacant(slot) = self.checked.inventory.entry(key) else {
            return Err(Error::Invalid("report repeated typed read"));
        };
        charge(&mut self.limits.rows, 1, 1, "report typed rows")?;
        self.checked.usage.objects = add(self.checked.usage.objects, 1)?;
        self.checked.usage.bytes = add(self.checked.usage.bytes, bytes)?;
        self.checked.usage.parts = add(self.checked.usage.parts, parts)?;
        let value = D::decode_exact(raw)?;
        slot.insert(StagedObject { key, bytes, parts });
        Ok(value)
    }

    fn bucket(&mut self, bucket: &Bucket) -> Result<()> {
        let mut previous = None;
        let mut remaining = bucket.count as usize;
        for &id in bucket.shards.as_slice() {
            let shard: Shard = self.read(ObjectKey::new(ObjectKind::Shard, id))?;
            if shard.kind != bucket.kind
                || shard.entries.as_slice().len() != remaining.min(SHARD_ENTRIES)
            {
                return Err(Error::Invalid("report shard kind or count"));
            }
            remaining -= shard.entries.as_slice().len();
            for entry in shard.entries.as_slice() {
                if previous.is_some_and(|last| last >= entry.family) {
                    return Err(Error::Invalid("report shard family order"));
                }
                previous = Some(entry.family);
                let problem: Problem =
                    self.read(ObjectKey::new(ObjectKind::Problem, entry.problem))?;
                if problem.kind != bucket.kind || problem.family != entry.family {
                    return Err(Error::Invalid("report Problem kind or family"));
                }
                retain::<(Hash, Member)>(self.limits, 1)?;
                if self
                    .checked
                    .members
                    .insert(
                        entry.family,
                        Member {
                            problem: entry.problem,
                            kind: bucket.kind,
                        },
                    )
                    .is_some()
                {
                    return Err(Error::Invalid("report duplicate family"));
                }
                self.problem(problem)?;
            }
        }
        if remaining != 0 {
            return Err(Error::Invalid("report bucket family count"));
        }
        let coverage = &mut self.checked.coverage[usize::from(bucket.kind)];
        coverage.shards = bucket.shards.as_slice().len() as u64;
        coverage.families = u64::from(bucket.count);
        Ok(())
    }

    fn problem(&mut self, problem: Problem) -> Result<()> {
        if problem.sources.as_slice().is_empty() {
            return Err(Error::Invalid("report Problem sources"));
        }
        for &id in problem.sources.as_slice() {
            let key = ObjectKey::new(ObjectKind::Source, id);
            let source: Source = self.read(key)?;
            for blob in [source.original, source.notices, source.provenance] {
                self.blob(blob)?;
            }
        }
        let coverage = &mut self.checked.coverage[usize::from(problem.kind)];
        match problem.body {
            Body::Loss(id) => {
                let document: Document = self.read(ObjectKey::new(ObjectKind::Document, id))?;
                if document.sources != problem.sources {
                    return Err(Error::Invalid("report Document source edge"));
                }
                self.blob(document.rendered)?;
                let ids = document.tokens.as_slice().len();
                let windows = ids
                    .checked_sub(loss_window(problem.kind))
                    .and_then(|starts| starts.checked_add(1))
                    .ok_or(Error::Invalid("report loss window"))?;
                let coverage = &mut self.checked.coverage[usize::from(problem.kind)];
                coverage.loss_windows = add(coverage.loss_windows, windows as u64)?;
                coverage.loss_id_bytes = add(
                    coverage.loss_id_bytes,
                    product(ids as u64, size_of::<u32>() as u64)?,
                )?;
                self.checked.full_context = add(
                    self.checked.full_context,
                    u64::from(full_context(problem.kind, ids)),
                )?;
            }
            Body::Graded(body) => {
                coverage.graded_scenarios = add(
                    coverage.graded_scenarios,
                    body.scenarios.as_slice().len() as u64,
                )?;
            }
            Body::Guard(body) => {
                let count = match body.check {
                    Check::Exact(spellings) => spellings.as_slice().len(),
                    Check::Target(_) => 1,
                    Check::Tool(task) => task
                        .turns
                        .as_slice()
                        .iter()
                        .map(|turn| turn.edges.as_slice().len())
                        .sum(),
                };
                coverage.guard_witnesses = add(coverage.guard_witnesses, count as u64)?;
            }
        }
        Ok(())
    }

    fn blob(&mut self, id: Hash) -> Result<()> {
        let key = ObjectKey::new(ObjectKind::Blob, id);
        if self.checked.inventory.contains_key(&key) {
            charge(&mut self.limits.source_visits, 1, 1, "report typed visits")?;
        } else {
            let _: Blob = self.read(key)?;
        }
        Ok(())
    }
}

/// Merge the independently read, sorted family roster with the empty prior
/// roster. Match every byte before forwarding it to the caller's sink.
pub(super) struct AdditionCheck<I, W> {
    remaining: I,
    sink: W,
    expected: [u8; ADDITION_BYTES],
    position: usize,
}

impl<I: Iterator<Item = (Hash, Member)>, W: Write> AdditionCheck<I, W> {
    pub(super) fn new(remaining: I, sink: W) -> Self {
        Self {
            remaining,
            sink,
            expected: [0; ADDITION_BYTES],
            position: ADDITION_BYTES,
        }
    }

    pub(super) fn finish(mut self) -> io::Result<()> {
        if self.position != ADDITION_BYTES || self.remaining.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "missing catalog addition",
            ));
        }
        self.sink.flush()
    }
}

impl<I: Iterator<Item = (Hash, Member)>, W: Write> Write for AdditionCheck<I, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.position == ADDITION_BYTES {
            let (family, member) = self.remaining.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "extra catalog addition")
            })?;
            self.expected[..32].copy_from_slice(&family);
            self.expected[32..35].copy_from_slice(&[0, 1, member.kind]);
            self.expected[35..].copy_from_slice(&member.problem);
            self.position = 0;
        }
        let length = bytes.len().min(ADDITION_BYTES - self.position);
        if bytes[..length] != self.expected[self.position..self.position + length] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "different catalog addition",
            ));
        }
        self.sink.write_all(&bytes[..length])?;
        self.position += length;
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        // The adapter flushes the private sink after checking exhaustion.
        Ok(())
    }
}

pub(super) fn document_length(length: usize) -> Result<()> {
    if !(1..=DOCUMENT_BYTES).contains(&length) {
        return Err(Error::Invalid("report spec document length"));
    }
    Ok(())
}

struct Count(usize);

impl Write for Count {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| io::Error::other("report length"))?;
        document_length(self.0).map_err(io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn embed(spec: &str, report: &Report, limits: &mut CatalogLimits) -> Result<String> {
    document_length(spec.len())?;
    let mut size = Count(spec.len());
    size.write_all(REPORT_START.as_bytes())
        .map_err(|_| Error::Invalid("report spec document length"))?;
    serde_json::to_writer(&mut size, report)
        .map_err(|_| Error::Invalid("report spec document length"))?;
    size.write_all(REPORT_END.as_bytes())
        .map_err(|_| Error::Invalid("report spec document length"))?;
    charge(
        &mut limits.output_bytes,
        size.0,
        1,
        "report document output",
    )?;
    let mut document = reserved(size.0, limits)?;
    document.extend_from_slice(spec.as_bytes());
    document.extend_from_slice(REPORT_START.as_bytes());
    serde_json::to_writer(&mut document, report)
        .map_err(|_| Error::Invalid("report serialization"))?;
    document.extend_from_slice(REPORT_END.as_bytes());
    String::from_utf8(document).map_err(|_| Error::Invalid("report spec document UTF-8"))
}
