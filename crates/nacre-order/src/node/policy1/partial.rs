//! Policy-1 sampling under spec 12. The caller supplies a header whose work
//! and history it has authenticated, plus the configured archive identities.
//! A partial report is distinct from any node fork-choice or replay result.

use nacre_codec::{Error, Hash, List, exam::QUOTAS};
use nacre_p2p::{
    Find, Inv, Net,
    sample::{
        ActiveComparisonContext, ActiveSampleRow, COMPARISON_SAMPLE_BYTES, PART_SAMPLE_BYTES,
        PART_SAMPLES, SINGLE_ROW_BYTES, SINGLE_ROW_KEY, SampleHeader, SampleQuota,
        comparison_sample_bound, distinct_indices, uniform_index, verify_active_page, verify_part,
    },
    transfer::PART_BYTES,
};
use nacre_rules::{
    capacity::Exponents,
    outcome::{LayoutPrice, STORED_STRATA, SampleRate, Schedule},
};
use nacre_store::Manifest;

use super::super::{Failure, Result, capacity::MemoryAllowance};
use crate::{
    BlockVersion, HeaderEnvelope, OrderParameters,
    outcome_settlement::{ComparisonBinding, PairedStatistics, ScoreRow, paired_statistics},
};

const OVERFLOW: Error = Error::LengthOverflow;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) enum Coverage {
    PartsOnly,
    MembershipOnly,
    Comparison,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) enum Scores {
    Unchecked,
    Sampled(u64),
    Complete(u64),
    Mismatch(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct PartialStatistics {
    pub endpoints: [i64; 2],
    pub quality: i64,
    pub se: u64,
    pub threshold: u128,
    pub guards_pass: bool,
    pub quality_pass: bool,
}

impl PartialStatistics {
    fn for_comparison(mut pair: PairedStatistics, migration: bool) -> Self {
        if migration {
            pair.apply_migration_threshold();
        }
        Self {
            endpoints: pair.endpoints,
            quality: pair.quality,
            se: pair.se,
            threshold: pair.threshold,
            guards_pass: pair.guards_pass,
            quality_pass: pair.quality_pass,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::node) struct PartialReport<'a> {
    pub coverage: Coverage,
    pub context_checked: bool,
    pub statistics: Option<PartialStatistics>,
    pub scores: Scores,
    pub validating_archives: &'a [Hash],
    pub parts_checked: usize,
    pub response_bytes: u64,
    pub comparison_bytes: u64,
}

/// Local-only inputs for checking one target. The implementation binds these
/// methods to the same authenticated draw and model store as the supplied
/// context.
/// Each scoring call uses a reservation within the provided allowance.
/// No network source or node capability is needed.
pub(in crate::node) trait LocalChecks {
    /// Confirm support and capacity for the stored and generated history
    /// checkers before any comparison request. Missing inputs wait.
    fn admit_histories(
        &self,
        context: &ActiveComparisonContext<'_>,
        memory: MemoryAllowance,
    ) -> Result<()>;

    /// Independently reconstruct and check both committed histories, including
    /// terminal claims. A local failure is pending, a false claim is invalid.
    fn check_histories(&self, position: u64, row: &PairRow, memory: MemoryAllowance) -> Result<()>;

    fn local_model(&self, id: Hash) -> Option<&Manifest>;

    /// Exact lengths of the authenticated stored draw's graded prefixes.
    /// Loss windows and guard maxima are already part of LayoutPrice.
    fn graded_prefixes(&self) -> impl Iterator<Item = usize> + '_;

    /// Reproduce the named job on one endpoint, comparing value, checks and
    /// all history IDs. An objective mismatch is distinct from a local wait.
    fn forward(
        &self,
        model: &Manifest,
        position: u64,
        endpoint: &EndpointRow,
        memory: MemoryAllowance,
    ) -> Result<bool>;
}

pub(in crate::node) struct EndpointRow {
    pub score: ScoreRow,
    pub history: Vec<u32>,
}

pub(in crate::node) struct PairRow {
    pub kind: u8,
    pub endpoints: [EndpointRow; 2],
}

impl PairRow {
    fn copy(row: ActiveSampleRow<'_>) -> Result<Self> {
        let endpoint = |side: usize| -> Result<_> {
            let score = row.scores[side];
            let mut checks = Vec::new();
            checks
                .try_reserve_exact(score.checks().len())
                .map_err(|_| Error::AllocationFailed)?;
            checks.extend_from_slice(score.checks());
            let mut history = Vec::new();
            let ids = row.histories[side].ids();
            history
                .try_reserve_exact(ids.len())
                .map_err(|_| Error::AllocationFailed)?;
            history.extend(ids);
            Ok(EndpointRow {
                score: ScoreRow {
                    value: score.value,
                    checks: List::new(checks)?,
                },
                history,
            })
        };
        Ok(Self {
            kind: row.kind,
            endpoints: [endpoint(0)?, endpoint(1)?],
        })
    }
}

/// Both endpoints are charged, and each scheduled band uses its own factor.
/// Caller supplies the two fixed unit prices under the authenticated rules.
pub(in crate::node) fn history_units(
    schedule: &Schedule,
    build_unit: u128,
    check_unit: u128,
) -> Result<u128> {
    let factor_sum = schedule
        .bands()
        .iter()
        .map(|band| u128::from(band.quota()) * u128::from(band.factor()))
        .sum::<u128>();
    if factor_sum == 0 {
        return Ok(0);
    }
    build_unit
        .checked_add(check_unit)
        .and_then(|units| units.checked_mul(factor_sum))
        .and_then(|one_side| one_side.checked_mul(2))
        .ok_or(OVERFLOW.into())
}

#[derive(Clone, Copy)]
enum Route {
    PartsOnly,
    Leaf {
        index: u64,
    },
    Pair {
        index: u64,
        bytes: u64,
        history_units: u128,
    },
}

impl Route {
    fn coverage(self) -> Coverage {
        match self {
            Self::PartsOnly => Coverage::PartsOnly,
            Self::Leaf { .. } => Coverage::MembershipOnly,
            Self::Pair { .. } => Coverage::Comparison,
        }
    }

    fn comparison_limit(self) -> u64 {
        match self {
            Self::PartsOnly => 0,
            Self::Leaf { .. } => SINGLE_ROW_BYTES,
            Self::Pair { bytes, .. } => bytes,
        }
    }
}

enum ForwardSelection {
    Undrawn,
    DrawFailed,
    Ready(Vec<u64>),
}

/// Private state for one fixed target. Keep the same instance across source
/// disagreement, missing pages and local retries. Reusing the instance also
/// preserves any forward positions already drawn after receiving the pair.
pub(in crate::node) struct PartialSampler<'a> {
    header: SampleHeader,
    rules: &'a OrderParameters,
    context: Option<ActiveComparisonContext<'a>>,
    archives: &'a [Hash],
    parts: Vec<u64>,
    route: Route,
    zero_bond: bool,
    proof_units: u128,
    last_request: u64,
    forward: ForwardSelection,
}

/// Existing authenticated bulk transport provides the inventory and exact
/// bounded response, with the Find request already checked against Found.
/// The byte limit applies before any transfer or allocation. Other kinds,
/// including models and complete bodies, have no request path here.
pub(in crate::node) type ProofReply = Option<(Inv, Vec<u8>)>;

pub(in crate::node) struct SampleInputs<'a> {
    /// Rules of the measured pair. A scored migration uses its predecessor
    /// panel even when the target installs a different definition.
    pub rules: &'a OrderParameters,
    pub context: Option<ActiveComparisonContext<'a>>,
    pub archives: &'a [Hash],
    pub memory: MemoryAllowance,
    pub proof_units: u128,
}

fn sample_word() -> Option<u64> {
    nacre_crypto::private_sample_word().ok()
}

fn local_wait(error: &Failure) -> bool {
    error.is_pending()
        || matches!(
            error,
            Failure::MissingData | Failure::Unsupported | Failure::StagingCapacity(_)
        )
}

fn comparison_memory(bytes: u64, rows: u64) -> u128 {
    // Bulk receive scratch, the exact reply, owned histories and row storage.
    // The local backends and the caller charge any additional overlapping work.
    3 * u128::from(bytes) + u128::from(rows) * (size_of::<PairRow>() as u128 + 64) + 65_536
}

impl<'a> PartialSampler<'a> {
    pub fn new(
        header: &HeaderEnvelope,
        installed: &OrderParameters,
        inputs: SampleInputs<'a>,
        local: &impl LocalChecks,
    ) -> Result<Self> {
        BlockVersion::Active.check(header.version())?;
        BlockVersion::Active.check(BlockVersion::for_parameters(installed))?;
        BlockVersion::Active.check(BlockVersion::for_parameters(inputs.rules))?;
        let fields = header.fields();
        if fields.parameters != installed.hash() {
            return Err(Failure::Invalid("partial header parameters"));
        }
        if fields.encoded_len() as u128 > installed.value(6, "HeaderBytes") {
            return Err(Failure::Invalid("partial header length"));
        }
        inputs.memory.check(fields.encoded_len() as u128)?;
        Self::select(
            SampleHeader {
                net: Net {
                    network: fields.network,
                    fork: fields.fork,
                },
                block: header.id(),
                package_bytes: fields.package_bytes,
                part_root: fields.part_root,
                item_count: fields.item_count,
                item_root: fields.item_root,
            },
            fields.bond == 0,
            inputs,
            local,
            &mut sample_word,
        )
    }

    fn select(
        header: SampleHeader,
        zero_bond: bool,
        inputs: SampleInputs<'a>,
        local: &impl LocalChecks,
        word: &mut impl FnMut() -> Option<u64>,
    ) -> Result<Self> {
        let SampleInputs {
            rules,
            context,
            archives,
            memory,
            proof_units,
        } = inputs;
        if archives.is_empty() || header.package_bytes == 0 {
            return Err(Failure::Invalid("partial sample inputs"));
        }
        memory.check(65_536)?;
        let part_count = header.package_bytes.div_ceil(PART_BYTES as u64);
        let parts = distinct_indices(part_count, PART_SAMPLES.min(part_count), word)
            .ok_or(Failure::Pending)?;
        let mut pair = None;
        if let Some(context) = &context {
            context.check(&header)?;
            if zero_bond && header.item_count != context.schedule.rows() {
                return Err(Failure::Invalid("zero-bond partial shape"));
            }
            // The statistics reader assumes the stored selections are in
            // quota order. Check that invariant before drawing any pair.
            let expected = QUOTAS
                .into_iter()
                .enumerate()
                .flat_map(|(kind, count)| std::iter::repeat_n(kind as u8, count as usize));
            if !context.stored.iter().map(|&(kind, _)| kind).eq(expected) {
                return Err(Failure::Invalid("partial stored draw"));
            }
            let bytes = comparison_sample_bound(context.schedule, header.item_count)?;
            let units = history_units(
                context.schedule,
                rules.value(5, "OutcomeBuild"),
                rules.value(5, "OutcomeCheck"),
            )?;
            if bytes <= u128::from(COMPARISON_SAMPLE_BYTES)
                && units
                    .checked_add(proof_units)
                    .is_some_and(|total| total <= rules.value(6, "CheckBudget"))
            {
                let bytes = bytes as u64;
                let rows = context.schedule.rows();
                let admission = memory
                    .reserve(comparison_memory(bytes, rows))
                    .and_then(|reserved| local.admit_histories(context, reserved));
                match admission {
                    Ok(()) => pair = Some((rows, bytes, units)),
                    Err(error) if local_wait(&error) => (),
                    Err(error) => return Err(error),
                }
            }
        }
        let route = match (header.item_count, pair) {
            (0, _) => Route::PartsOnly,
            (count, Some((rows, bytes, history_units))) => {
                let offset = uniform_index(count / rows, word).ok_or(Failure::Pending)?;
                Route::Pair {
                    index: rows * offset,
                    bytes,
                    history_units,
                }
            }
            (count, None) => Route::Leaf {
                index: uniform_index(count, word).ok_or(Failure::Pending)?,
            },
        };
        Ok(Self {
            header,
            rules,
            context,
            archives,
            parts,
            route,
            zero_bond,
            proof_units,
            last_request: 0,
            forward: ForwardSelection::Undrawn,
        })
    }

    pub fn run(
        &mut self,
        memory: MemoryAllowance,
        local: &impl LocalChecks,
        fetch: impl FnMut(Find, u64) -> Result<ProofReply>,
    ) -> Result<PartialReport<'a>> {
        self.run_with_word(memory, local, fetch, &mut sample_word)
    }

    fn run_with_word(
        &mut self,
        memory: MemoryAllowance,
        local: &impl LocalChecks,
        mut fetch: impl FnMut(Find, u64) -> Result<ProofReply>,
        word: &mut impl FnMut() -> Option<u64>,
    ) -> Result<PartialReport<'a>> {
        if matches!(self.forward, ForwardSelection::DrawFailed) {
            return Err(Failure::Pending);
        }
        let mut quota = SampleQuota::new(self.route.comparison_limit());
        let mut get = |kind, key, index, quota: &mut SampleQuota| -> Result<_> {
            let remaining = quota.remaining(kind);
            if remaining == 0 {
                return Err(Failure::RateLimited);
            }
            self.last_request = self.last_request.checked_add(1).ok_or(OVERFLOW)?;
            let query = Find {
                request: self.last_request,
                kind,
                anchor: self.header.block,
                key,
                index,
            };
            let (inv, wire) = fetch(query, remaining)?.ok_or(Failure::Pending)?;
            if inv.length != wire.len() as u64 || !quota.charge(kind, inv.length) {
                return Err(Failure::RateLimited);
            }
            Ok((query, inv, wire))
        };
        let part_memory = comparison_memory(PART_SAMPLE_BYTES, 0);
        memory.check(part_memory)?;
        for &index in &self.parts {
            let (find, inv, wire) = get(71, [0; 32], index, &mut quota)?;
            verify_part(&self.header, find, inv, &wire)?;
        }
        let mut statistics = None;
        let mut scores = Scores::Unchecked;
        match self.route {
            Route::PartsOnly => (),
            Route::Leaf { index } => {
                memory.check(comparison_memory(SINGLE_ROW_BYTES, 1))?;
                let (find, inv, wire) = get(72, SINGLE_ROW_KEY, index, &mut quota)?;
                verify_active_page(&self.header, find, inv, &wire, self.context.as_ref())?;
            }
            Route::Pair {
                index,
                bytes,
                history_units,
            } => {
                let context = self
                    .context
                    .as_ref()
                    .expect("pair has authenticated context");
                let rows = context.schedule.rows();
                let reserved = memory.reserve(comparison_memory(bytes, rows))?;
                let mut pair = Vec::new();
                pair.try_reserve_exact(rows as usize)
                    .map_err(|_| Error::AllocationFailed)?;
                while (pair.len() as u64) < rows {
                    let (find, inv, wire) =
                        get(72, [0; 32], index + pair.len() as u64, &mut quota)?;
                    for row in verify_active_page(&self.header, find, inv, &wire, Some(context))? {
                        pair.push(PairRow::copy(row)?);
                    }
                }
                let offset = (index / rows) as usize;
                let binding = ComparisonBinding {
                    draw: context.draw,
                    before: context.endpoints[offset],
                    after: context.endpoints[offset + 1],
                };
                for (position, row) in pair.iter().enumerate().filter(|(_, row)| row.kind >= 17) {
                    local.check_histories(position as u64, row, reserved)?;
                }
                let measured = paired_statistics(
                    binding,
                    context.schedule,
                    self.rules,
                    pair.iter()
                        .map(|row| Ok(row.endpoints.each_ref().map(|side| side.score.clone()))),
                    |_| {},
                )?;
                statistics = Some(PartialStatistics::for_comparison(
                    measured,
                    context.migration,
                ));
                let remaining =
                    self.rules.value(6, "CheckBudget") - self.proof_units - history_units;
                let result = forward_scores(
                    self.rules,
                    self.zero_bond,
                    &mut self.forward,
                    (context.schedule, binding, &pair),
                    (remaining, reserved),
                    local,
                    word,
                );
                match result {
                    Ok(verdict) => scores = verdict,
                    Err(error)
                        if local_wait(&error)
                            && !matches!(self.forward, ForwardSelection::DrawFailed) => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(PartialReport {
            coverage: self.route.coverage(),
            context_checked: self.context.is_some(),
            statistics,
            scores,
            validating_archives: self.archives,
            parts_checked: self.parts.len(),
            response_bytes: quota.total(),
            comparison_bytes: quota.comparison(),
        })
    }
}

fn forward_scores(
    rules: &OrderParameters,
    zero_bond: bool,
    selection: &mut ForwardSelection,
    comparison: (&Schedule, ComparisonBinding, &[PairRow]),
    allowance: (u128, MemoryAllowance),
    local: &impl LocalChecks,
    word: &mut impl FnMut() -> Option<u64>,
) -> Result<Scores> {
    let (schedule, binding, rows) = comparison;
    let (budget, memory) = allowance;
    let [Some(before), Some(after)] = [
        local.local_model(binding.before),
        local.local_model(binding.after),
    ] else {
        return Ok(Scores::Unchecked);
    };
    if [before.model_hash(), after.model_hash()] != [binding.before, binding.after] {
        return Err(Failure::Invalid("partial local model binding"));
    }

    let models = [before, after];
    let mut work = 0u128;
    for model in models {
        let price = LayoutPrice::new(
            model.config(),
            schedule,
            rules.value(6, "RevealBytes"),
            rules.value(6, "ScoreUnit"),
            Exponents::default(),
        )?;
        let units = if zero_bond {
            price.actual(local.graded_prefixes())?
        } else {
            price.sample(SampleRate::POLICY_1, rules.value(6, "CheckLoad"))?
        };
        work = work.checked_add(units).ok_or(OVERFLOW)?;
    }
    if work > budget {
        return Ok(Scores::Unchecked);
    }
    if !zero_bond && matches!(selection, ForwardSelection::Undrawn) {
        // If entropy fails partway, do not draw again for this attempt.
        *selection = ForwardSelection::DrawFailed;
        let mut positions = Vec::new();
        let mut first = 0;
        let strata = STORED_STRATA
            .into_iter()
            .chain(schedule.bands().iter().map(|band| u64::from(band.quota())));
        for size in strata {
            let take = SampleRate::POLICY_1.quota(size)?;
            let draw = distinct_indices(size, take, word).ok_or(Failure::Pending)?;
            positions
                .try_reserve(draw.len())
                .map_err(|_| Error::AllocationFailed)?;
            positions.extend(draw.into_iter().map(|index| first + index));
            first += size;
        }
        *selection = ForwardSelection::Ready(positions);
    }

    let mut correct = true;
    let mut checks = 0;
    let mut check_position = |position: u64| -> Result<()> {
        let endpoints = &rows[position as usize].endpoints;
        let results = std::array::from_fn::<_, 2, _>(|side| {
            local.forward(models[side], position, &endpoints[side], memory)
        });
        for result in results {
            correct &= result?;
        }
        checks += 1;
        Ok(())
    };
    if zero_bond {
        for position in 0..schedule.rows() {
            check_position(position)?;
        }
    } else if let ForwardSelection::Ready(positions) = selection {
        for &position in positions.iter() {
            check_position(position)?;
        }
    } else {
        return Ok(Scores::Unchecked);
    }
    Ok(match (correct, zero_bond) {
        (false, _) => Scores::Mismatch(checks),
        (true, true) => Scores::Complete(checks),
        (true, false) => Scores::Sampled(checks),
    })
}

#[cfg(test)]
#[path = "../tests/suite/partial_verification.rs"]
mod r38;

#[cfg(test)]
#[test]
fn migration_partial_statistics_accept_equal_endpoints() {
    let pair = PairedStatistics {
        binding: ComparisonBinding {
            draw: [1; 32],
            before: [2; 32],
            after: [3; 32],
        },
        loss: [0; 2],
        graded: [0; 2],
        base: [0; 2],
        weight_divisor: 1,
        weighted_successes: [0; 2],
        variance: 0,
        endpoints: [0; 2],
        quality: 0,
        se: 0,
        threshold: 4295,
        guards_pass: true,
        quality_pass: false,
    };
    let migration = PartialStatistics::for_comparison(pair, true);
    assert_eq!((migration.threshold, migration.quality_pass), (0, true));
    let regular = PartialStatistics::for_comparison(pair, false);
    assert_eq!((regular.threshold, regular.quality_pass), (4295, false));
}
